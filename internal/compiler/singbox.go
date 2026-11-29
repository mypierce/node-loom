package compiler

import (
	"bytes"
	"crypto/ecdh"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/google/uuid"

	"pulse-relay/internal/db"
)

var (
	ErrInvalidParameters = errors.New("invalid protocol parameters")
	errServerName        = parameterError("server_name must be a hostname or IP address")
)

type singboxConfig struct {
	Inbounds  []singboxInbound  `json:"inbounds"`
	Outbounds []singboxOutbound `json:"outbounds"`
	Route     struct {
		Final string             `json:"final"`
		Rules []singboxRouteRule `json:"rules,omitempty"`
	} `json:"route"`
	DNS *singboxDNS `json:"dns,omitempty"`
}

type singboxOutbound struct {
	Type           string            `json:"type"`
	Tag            string            `json:"tag"`
	Server         string            `json:"server,omitempty"`
	ServerPort     int               `json:"server_port,omitempty"`
	DomainResolver string            `json:"domain_resolver,omitempty"`
	UUID           string            `json:"uuid,omitempty"`
	Flow           string            `json:"flow,omitempty"`
	Method         string            `json:"method,omitempty"`
	Password       string            `json:"password,omitempty"`
	TLS            *singboxClientTLS `json:"tls,omitempty"`
}

type singboxClientTLS struct {
	Enabled    bool                  `json:"enabled"`
	ServerName string                `json:"server_name,omitempty"`
	Insecure   bool                  `json:"insecure,omitempty"`
	UTLS       *singboxUTLS          `json:"utls,omitempty"`
	Reality    *singboxClientReality `json:"reality,omitempty"`
}

type singboxUTLS struct {
	Enabled     bool   `json:"enabled"`
	Fingerprint string `json:"fingerprint"`
}

type singboxClientReality struct {
	Enabled   bool   `json:"enabled"`
	PublicKey string `json:"public_key"`
	ShortID   string `json:"short_id"`
}

type singboxRouteRule struct {
	Inbound  []string `json:"inbound"`
	Action   string   `json:"action"`
	Outbound string   `json:"outbound,omitempty"`
}

type singboxDNS struct {
	Servers []singboxDNSServer `json:"servers"`
}

type singboxDNSServer struct {
	Type string `json:"type"`
	Tag  string `json:"tag"`
}

type singboxInbound struct {
	Type       string        `json:"type"`
	Tag        string        `json:"tag"`
	Listen     string        `json:"listen"`
	ListenPort int           `json:"listen_port"`
	Users      []singboxUser `json:"users,omitempty"`
	TLS        *singboxTLS   `json:"tls,omitempty"`
	Method     string        `json:"method,omitempty"`
	Password   string        `json:"password,omitempty"`
}

type singboxUser struct {
	UUID     string `json:"uuid,omitempty"`
	Flow     string `json:"flow,omitempty"`
	Password string `json:"password,omitempty"`
}

type singboxTLS struct {
	Enabled     bool            `json:"enabled"`
	ServerName  string          `json:"server_name,omitempty"`
	Certificate []string        `json:"certificate,omitempty"`
	Key         []string        `json:"key,omitempty"`
	Reality     *singboxReality `json:"reality,omitempty"`
}

type singboxReality struct {
	publicKey  string
	Enabled    bool     `json:"enabled"`
	PrivateKey string   `json:"private_key"`
	ShortID    []string `json:"short_id"`
	Handshake  struct {
		Server     string `json:"server"`
		ServerPort int    `json:"server_port"`
	} `json:"handshake"`
}

// CompileSingbox expects the inbounds of one node in listen-port order.
func CompileSingbox(inbounds []db.Inbound) (json.RawMessage, error) {
	config, err := buildSingbox(inbounds)
	if err != nil {
		return nil, err
	}
	return json.Marshal(config)
}

func buildSingbox(inbounds []db.Inbound) (singboxConfig, error) {
	config := singboxConfig{
		Inbounds:  make([]singboxInbound, 0, len(inbounds)),
		Outbounds: []singboxOutbound{{Type: "direct", Tag: "direct"}},
	}
	config.Route.Final = "direct"
	for _, inbound := range inbounds {
		if !inbound.Enabled {
			continue
		}
		if inbound.ListenPort < 1 || inbound.ListenPort > 65535 {
			return singboxConfig{}, fmt.Errorf("inbound %q: %w", inbound.Name, db.ErrInboundPort)
		}
		entry, err := protocolOptions(inbound.Protocol, inbound.ConfigJSON)
		if err != nil {
			return singboxConfig{}, fmt.Errorf("inbound %q: %w", inbound.Name, err)
		}
		entry.Tag = inbound.ID
		entry.Listen = "::"
		entry.ListenPort = inbound.ListenPort
		config.Inbounds = append(config.Inbounds, entry)
	}
	return config, nil
}

func landingOutbound(tag, host string, inbound db.Inbound) (singboxOutbound, error) {
	server, err := protocolOptions(inbound.Protocol, inbound.ConfigJSON)
	if err != nil {
		return singboxOutbound{}, err
	}
	out := singboxOutbound{Type: server.Type, Tag: tag, Server: host, ServerPort: inbound.ListenPort}
	if net.ParseIP(host) == nil {
		out.DomainResolver = "local"
	}
	switch inbound.Protocol {
	case db.VLESSReality:
		reality := server.TLS.Reality
		out.UUID, out.Flow = server.Users[0].UUID, server.Users[0].Flow
		out.TLS = &singboxClientTLS{Enabled: true, ServerName: server.TLS.ServerName,
			UTLS: &singboxUTLS{Enabled: true, Fingerprint: "chrome"},
			Reality: &singboxClientReality{Enabled: true, ShortID: reality.ShortID[0],
				PublicKey: reality.publicKey}}
	case db.Hysteria2, db.Trojan:
		out.Password = server.Users[0].Password
		out.TLS = &singboxClientTLS{Enabled: true, ServerName: server.TLS.ServerName, Insecure: true}
	case db.Shadowsocks:
		out.Method, out.Password = server.Method, server.Password
	}
	return out, nil
}

func ValidateParameters(protocol string, raw json.RawMessage) error {
	_, err := protocolOptions(protocol, raw)
	return err
}

func protocolOptions(protocol string, raw json.RawMessage) (singboxInbound, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var p *Parameters
	if !json.Valid(raw) || decoder.Decode(&p) != nil || p == nil {
		return singboxInbound{}, parameterError("config_json must contain supported protocol fields")
	}
	switch protocol {
	case db.VLESSReality:
		return realityOptions(*p)
	case db.Hysteria2, db.Trojan:
		if strings.TrimSpace(p.Password) == "" {
			return singboxInbound{}, parameterError("password is required")
		}
		if p.ServerName != "" && !validHost(p.ServerName) {
			return singboxInbound{}, errServerName
		}
		if _, err := tls.X509KeyPair([]byte(p.Certificate), []byte(p.Key)); err != nil {
			return singboxInbound{}, parameterError("certificate and key must be a matching PEM pair")
		}
		inboundType := "trojan"
		if protocol == db.Hysteria2 {
			inboundType = "hysteria2"
		}
		return singboxInbound{Type: inboundType, Users: []singboxUser{{Password: p.Password}},
			TLS: &singboxTLS{Enabled: true, ServerName: p.ServerName,
				Certificate: pemLines(p.Certificate), Key: pemLines(p.Key)}}, nil
	case db.Shadowsocks:
		keyLength := ssKeyLength(p.Method)
		if keyLength == 0 {
			return singboxInbound{}, parameterError("method must be a supported SS-2022 cipher")
		}
		key, err := base64.StdEncoding.Strict().DecodeString(p.Password)
		if err != nil || len(key) != keyLength {
			return singboxInbound{}, parameterError("password must be a standard base64 key of %d bytes for method", keyLength)
		}
		return singboxInbound{Type: "shadowsocks", Method: p.Method, Password: base64.StdEncoding.EncodeToString(key)}, nil
	default:
		return singboxInbound{}, db.ErrInboundProtocol
	}
}

func realityOptions(p Parameters) (singboxInbound, error) {
	id, err := uuid.Parse(p.UUID)
	if err != nil || id == uuid.Nil {
		return singboxInbound{}, parameterError("uuid must be a valid, nonzero UUID")
	}
	keyBytes, err := base64.RawURLEncoding.Strict().DecodeString(p.PrivateKey)
	if err != nil {
		return singboxInbound{}, parameterError("private_key must be a raw base64url X25519 key")
	}
	privateKey, err := ecdh.X25519().NewPrivateKey(keyBytes)
	if err != nil {
		return singboxInbound{}, parameterError("private_key must be a raw base64url X25519 key")
	}
	publicKey := base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes())
	if p.PublicKey != "" && p.PublicKey != publicKey {
		return singboxInbound{}, parameterError("public_key must match private_key")
	}
	if _, err := hex.DecodeString(p.ShortID); err != nil || len(p.ShortID) < 2 || len(p.ShortID) > 16 {
		return singboxInbound{}, parameterError("short_id must contain 2 to 16 hex digits in pairs")
	}
	if !validHost(p.ServerName) {
		return singboxInbound{}, errServerName
	}
	if p.HandshakeServer == "" {
		p.HandshakeServer = p.ServerName
	}
	if !validHost(p.HandshakeServer) {
		return singboxInbound{}, parameterError("handshake_server must be a hostname or IP address")
	}
	if p.HandshakePort == 0 {
		p.HandshakePort = 443
	}
	if p.HandshakePort < 1 || p.HandshakePort > 65535 {
		return singboxInbound{}, parameterError("handshake_port must be between 1 and 65535")
	}
	if p.Flow != "" && p.Flow != "xtls-rprx-vision" {
		return singboxInbound{}, parameterError("flow must be empty or xtls-rprx-vision")
	}
	reality := &singboxReality{Enabled: true, PrivateKey: base64.RawURLEncoding.EncodeToString(keyBytes),
		ShortID: []string{p.ShortID}, publicKey: publicKey}
	reality.Handshake.Server = p.HandshakeServer
	reality.Handshake.ServerPort = p.HandshakePort
	return singboxInbound{Type: "vless", Users: []singboxUser{{UUID: id.String(), Flow: p.Flow}},
		TLS: &singboxTLS{Enabled: true, ServerName: p.ServerName, Reality: reality}}, nil
}

func ssKeyLength(method string) int {
	switch method {
	case defaultSSMethod:
		return 16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		return 32
	default:
		return 0
	}
}

func pemLines(value string) []string {
	return strings.Split(strings.TrimSpace(strings.ReplaceAll(value, "\r\n", "\n")), "\n")
}

func parameterError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidParameters, fmt.Sprintf(format, args...))
}

func validHost(value string) bool {
	if net.ParseIP(value) != nil {
		return true
	}
	value = strings.TrimSuffix(value, ".")
	if len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') && ch != '-' {
				return false
			}
		}
	}
	return true
}
