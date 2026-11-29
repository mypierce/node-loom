package compiler

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"pulse-relay/internal/db"
)

func TestRealityKeygen(t *testing.T) {
	p, err := Generate(db.VLESSReality, "www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	id, err := uuid.Parse(p.UUID)
	if err != nil || id.Version() != 4 || id.Variant() != uuid.RFC4122 {
		t.Fatalf("invalid UUIDv4: %v", err)
	}
	privateKey, err := base64.RawURLEncoding.Strict().DecodeString(p.PrivateKey)
	if err != nil || len(privateKey) != 32 {
		t.Fatalf("invalid private key encoding: %v", err)
	}
	publicKey, err := base64.RawURLEncoding.Strict().DecodeString(p.PublicKey)
	if err != nil || len(publicKey) != 32 {
		t.Fatalf("invalid public key encoding: %v", err)
	}
	key, err := ecdh.X25519().NewPrivateKey(privateKey)
	if err != nil || !bytes.Equal(key.PublicKey().Bytes(), publicKey) {
		t.Fatalf("invalid X25519 key pair: %v", err)
	}
	if short, err := hex.DecodeString(p.ShortID); err != nil || len(short) != 4 {
		t.Fatalf("short_id must be eight hex characters: %v", err)
	}
	another, err := Generate(db.VLESSReality, "")
	if err != nil || p.UUID == another.UUID || p.PrivateKey == another.PrivateKey {
		t.Fatalf("second key generation reused credentials: %v", err)
	}
	if p.ServerName != "www.example.com" || p.HandshakeServer != p.ServerName ||
		p.HandshakePort != 443 || p.Flow != "xtls-rprx-vision" {
		t.Fatal("invalid Reality defaults")
	}
}

func TestTLSKeygen(t *testing.T) {
	for protocol, host := range map[string]string{db.Hysteria2: "2001:db8::1", db.Trojan: "tls.example.com"} {
		t.Run(protocol, func(t *testing.T) {
			p, err := Generate(protocol, host)
			if err != nil {
				t.Fatal(err)
			}
			pair, err := tls.X509KeyPair([]byte(p.Certificate), []byte(p.Key))
			if err != nil {
				t.Fatal(err)
			}
			if key, ok := pair.PrivateKey.(*ecdsa.PrivateKey); !ok || key.Params().BitSize != 256 {
				t.Fatal("expected an ECDSA P-256 key")
			}
			leaf := pair.Leaf
			if err := leaf.VerifyHostname(host); err != nil {
				t.Fatal(err)
			}
			if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			if !now.After(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
				!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
				t.Fatal("invalid TLS certificate validity or usage")
			}
			if _, err := base64.RawURLEncoding.DecodeString(p.Password); err != nil || len(p.Password) < 24 {
				t.Fatalf("invalid generated password: %v", err)
			}
		})
	}
}

func TestSS2022Keygen(t *testing.T) {
	p, err := Generate(db.Shadowsocks, "")
	if err != nil {
		t.Fatal(err)
	}
	key, err := base64.StdEncoding.Strict().DecodeString(p.Password)
	if err != nil || p.Method != defaultSSMethod || len(key) != 16 {
		t.Fatalf("invalid SS-2022 default method or key encoding: %v", err)
	}
	if _, err := Generate("unknown", ""); !errors.Is(err, db.ErrInboundProtocol) {
		t.Fatalf("unknown protocol: %v", err)
	}
	if _, err := Generate(db.Trojan, "https://invalid.example"); !errors.Is(err, ErrInvalidParameters) {
		t.Fatalf("invalid server name: %v", err)
	}
}

func TestCompileSingbox(t *testing.T) {
	inbounds := generatedInbounds(t)
	inbounds = append(inbounds, db.Inbound{ID: "disabled", InboundFields: db.InboundFields{Protocol: "broken"}})
	data, err := CompileSingbox(inbounds)
	if err != nil {
		t.Fatal(err)
	}
	var result singboxConfig
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Inbounds) != 4 || len(result.Outbounds) != 1 ||
		result.Outbounds[0] != (singboxOutbound{Type: "direct", Tag: "direct"}) || result.Route.Final != "direct" {
		t.Fatal("missing enabled inbounds or default outbound")
	}
	for i, want := range []string{"vless", "hysteria2", "shadowsocks", "trojan"} {
		got := result.Inbounds[i]
		if got.Type != want || got.Tag != inbounds[i].ID || got.Listen != "::" || got.ListenPort != inbounds[i].ListenPort {
			t.Fatalf("wrong type or listener for %s", want)
		}
	}
	vless, hy2, ss, trojan := result.Inbounds[0], result.Inbounds[1], result.Inbounds[2], result.Inbounds[3]
	reality := vless.TLS.Reality
	if !vless.TLS.Enabled || !reality.Enabled || reality.PrivateKey == "" || len(reality.ShortID) != 1 ||
		reality.Handshake.Server == "" || reality.Handshake.ServerPort != 443 || vless.Users[0].Flow != "xtls-rprx-vision" ||
		bytes.Contains(data, []byte("public_key")) {
		t.Fatal("incorrect Reality TLS, handshake, or user configuration")
	}
	for _, tlsInbound := range []singboxInbound{hy2, trojan} {
		cert, _ := pem.Decode([]byte(strings.Join(tlsInbound.TLS.Certificate, "\n")))
		if cert == nil || !tlsInbound.TLS.Enabled || len(tlsInbound.TLS.Key) == 0 || tlsInbound.Users[0].Password == "" {
			t.Fatalf("invalid TLS payload for %s", tlsInbound.Type)
		}
	}
	if ss.Method != defaultSSMethod || ss.Password == "" || len(ss.Users) != 0 {
		t.Fatal("invalid SS-2022 configuration")
	}
	again, err := CompileSingbox(inbounds)
	if err != nil || !bytes.Equal(data, again) {
		t.Fatal("compiler output changed for identical input")
	}
	empty, err := CompileSingbox(nil)
	if err != nil || !bytes.Contains(empty, []byte(`"inbounds":[]`)) {
		t.Fatalf("empty config: %s, %v", empty, err)
	}
	inbounds[0].ConfigJSON = json.RawMessage(`{"short_id":"bad"}`)
	if _, err := CompileSingbox(inbounds); !errors.Is(err, ErrInvalidParameters) {
		t.Fatalf("accepted invalid enabled inbound: %v", err)
	}
}

func TestCompiledConfigWithSingbox(t *testing.T) {
	binary := os.Getenv("PULSERELAY_TEST_SINGBOX")
	if binary == "" {
		t.Skip("set PULSERELAY_TEST_SINGBOX to check with a real binary")
	}
	for _, inbounds := range [][]db.Inbound{nil, generatedInbounds(t)} {
		data, err := CompileSingbox(inbounds)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.CommandContext(t.Context(), binary, "check", "-c", path).CombinedOutput(); err != nil {
			t.Fatalf("sing-box check: %v\n%s", err, output)
		}
	}
}

func generatedInbounds(t *testing.T) []db.Inbound {
	t.Helper()
	var result []db.Inbound
	for i, protocol := range []string{db.VLESSReality, db.Hysteria2, db.Shadowsocks, db.Trojan} {
		parameters, err := Generate(protocol, "")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(parameters)
		if err != nil {
			t.Fatal(err)
		}
		result = append(result, db.Inbound{ID: protocol + "-id", NodeID: "a-node",
			InboundFields: db.InboundFields{Name: protocol, Enabled: true, Protocol: protocol,
				ListenPort: 18443 + i, ConfigJSON: raw}})
	}
	return result
}
