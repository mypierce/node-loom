package compiler

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/google/uuid"

	"pulse-relay/internal/db"
)

const defaultSSMethod = "2022-blake3-aes-128-gcm"

var realitySNIs = []string{
	"www.microsoft.com",
	"www.apple.com",
	"itunes.apple.com",
	"swdist.apple.com",
	"updates.cdn-apple.com",
	"www.icloud.com",
	"aws.amazon.com",
	"dl.google.com",
	"www.cloudflare.com",
	"cdn.jsdelivr.net",
}

func randomRealitySNI() string {
	index, err := rand.Int(rand.Reader, big.NewInt(int64(len(realitySNIs))))
	if err != nil {
		return realitySNIs[0]
	}
	return realitySNIs[index.Int64()]
}

type Parameters struct {
	UUID            string `json:"uuid,omitempty"`
	Flow            string `json:"flow,omitempty"`
	PrivateKey      string `json:"private_key,omitempty"`
	PublicKey       string `json:"public_key,omitempty"`
	ShortID         string `json:"short_id,omitempty"`
	ServerName      string `json:"server_name,omitempty"`
	HandshakeServer string `json:"handshake_server,omitempty"`
	HandshakePort   int    `json:"handshake_port,omitempty"`
	Method          string `json:"method,omitempty"`
	Password        string `json:"password,omitempty"`
	Certificate     string `json:"certificate,omitempty"`
	Key             string `json:"key,omitempty"`
}

func Generate(protocol, serverName string) (Parameters, error) {
	serverName = strings.TrimSpace(serverName)
	switch protocol {
	case db.VLESSReality:
		if serverName == "" {
			serverName = randomRealitySNI()
		}
		if !validHost(serverName) {
			return Parameters{}, errServerName
		}
		id, err := uuid.NewRandom()
		if err != nil {
			return Parameters{}, err
		}
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return Parameters{}, err
		}
		encoding := base64.RawURLEncoding
		return Parameters{
			UUID: id.String(), Flow: "xtls-rprx-vision", ServerName: serverName,
			HandshakeServer: serverName, HandshakePort: 443,
			PrivateKey: encoding.EncodeToString(key.Bytes()),
			PublicKey:  encoding.EncodeToString(key.PublicKey().Bytes()),
			ShortID:    hex.EncodeToString(randomBytes(4)),
		}, nil
	case db.Hysteria2, db.Trojan:
		if serverName == "" {
			serverName = "localhost"
		}
		if !validHost(serverName) {
			return Parameters{}, errServerName
		}
		cert, key, err := selfSignedCertificate(serverName)
		if err != nil {
			return Parameters{}, err
		}
		return Parameters{ServerName: serverName, Certificate: cert, Key: key,
			Password: base64.RawURLEncoding.EncodeToString(randomBytes(24))}, nil
	case db.Shadowsocks:
		return Parameters{Method: defaultSSMethod,
			Password: base64.StdEncoding.EncodeToString(randomBytes(ssKeyLength(defaultSSMethod)))}, nil
	default:
		return Parameters{}, db.ErrInboundProtocol
	}
}

func randomBytes(size int) []byte {
	data := make([]byte, size)
	rand.Read(data)
	return data
}

func selfSignedCertificate(host string) (certificate, privateKey string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial := randomBytes(16)
	serial[0] |= 0x01
	now := time.Now()
	template := x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serial),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})), nil
}
