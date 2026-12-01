package compiler

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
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
	Username       string            `json:"username,omitempty"`
	Version        string            `json:"version,omitempty"`
	Network        string            `json:"network,omitempty"`
	Path           string            `json:"path,omitempty"`
	Plugin         string            `json:"plugin,omitempty"`
	PluginOptions  string            `json:"plugin_opts,omitempty"`
	Transport      *singboxTransport `json:"transport,omitempty"`
	Obfs           *singboxObfs      `json:"obfs,omitempty"`
	TLS            *singboxClientTLS `json:"tls,omitempty"`
}

type singboxTransport struct {
	Type                string            `json:"type"`
	Path                string            `json:"path,omitempty"`
	Headers             map[string]string `json:"headers,omitempty"`
	MaxEarlyData        int               `json:"max_early_data,omitempty"`
	EarlyDataHeaderName string            `json:"early_data_header_name,omitempty"`
	ServiceName         string            `json:"service_name,omitempty"`
}

type singboxObfs struct {
	Type     string `json:"type"`
	Password string `json:"password"`
	MinSize  int    `json:"min_packet_size,omitempty"`
	MaxSize  int    `json:"max_packet_size,omitempty"`
}

type singboxClientTLS struct {
	Enabled     bool                  `json:"enabled"`
	ServerName  string                `json:"server_name,omitempty"`
	Insecure    bool                  `json:"insecure,omitempty"`
	Certificate []string              `json:"certificate,omitempty"`
	ALPN        []string              `json:"alpn,omitempty"`
	UTLS        *singboxUTLS          `json:"utls,omitempty"`
	Reality     *singboxClientReality `json:"reality,omitempty"`

	certificateFingerprint string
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
	selfSigned  *x509.Certificate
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
		out.TLS = &singboxClientTLS{Enabled: true, ServerName: server.TLS.ServerName}
		if cert := server.TLS.selfSigned; cert != nil {
			anchor := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
			out.TLS.Certificate = pemLines(string(anchor))
			sum := sha256.Sum256(cert.Raw)
			out.TLS.certificateFingerprint = hex.EncodeToString(sum[:])
			if out.TLS.ServerName == "" && cert.VerifyHostname(host) != nil {
				if len(cert.DNSNames) > 0 {
					out.TLS.ServerName = cert.DNSNames[0]
				} else if len(cert.IPAddresses) > 0 {
					out.TLS.ServerName = cert.IPAddresses[0].String()
				}
			}
		}
	case db.Shadowsocks:
		out.Method, out.Password = server.Method, server.Password
	}
	return out, nil
}

func externalOutbound(tag, host string, port int, node db.ExternalNode) (singboxOutbound, error) {
	p, err := ExternalOptions(node.ExternalNodeFields)
	if err != nil {
		return singboxOutbound{}, err
	}
	out := singboxOutbound{Tag: tag, Server: host, ServerPort: port}
	if net.ParseIP(host) == nil {
		out.DomainResolver = "local"
	}
	switch node.Protocol {
	case db.VLESS, db.VLESSReality:
		out.Type, out.UUID, out.Flow = "vless", p.UUID, p.Flow
	case db.Hysteria2, db.Trojan:
		out.Type, out.Password = "hysteria2", p.Password
		if node.Protocol == db.Trojan {
			out.Type = "trojan"
		}
		if p.Obfs != "" {
			out.Obfs = &singboxObfs{Type: p.Obfs, Password: p.ObfsPassword, MinSize: p.ObfsMinSize, MaxSize: p.ObfsMaxSize}
		}
	case db.Shadowsocks, db.ShadowsocksAEAD:
		out.Type, out.Method, out.Password = "shadowsocks", p.Method, p.Password
		out.Plugin, out.PluginOptions = p.Plugin, encodePluginOptions(p.PluginOptions)
	case db.SOCKS5:
		out.Type, out.Version, out.Username, out.Password = "socks", "5", p.Username, p.Password
	case db.HTTPProxy:
		out.Type, out.Username, out.Password, out.Path = "http", p.Username, p.Password, p.HTTPPath
	}
	if p.UDP != nil && !*p.UDP && (out.Type == "socks" || out.Type == "shadowsocks") {
		out.Network = "tcp"
	}
	if p.TLS {
		if p.ServerName == "" && host != node.Server {
			p.ServerName = node.Server
		}
		out.TLS = &singboxClientTLS{Enabled: true, ServerName: p.ServerName, Insecure: p.Insecure, ALPN: p.ALPN}
		if p.Fingerprint != "" && node.Protocol != db.Hysteria2 {
			out.TLS.UTLS = &singboxUTLS{Enabled: true, Fingerprint: p.Fingerprint}
		}
		if p.PublicKey != "" {
			out.TLS.Reality = &singboxClientReality{Enabled: true, PublicKey: p.PublicKey, ShortID: p.ShortID}
		}
	}
	switch p.Network {
	case "ws":
		if (host != node.Server || port != node.Port) && !hasHostHeader(p.WSHeaders) {
			if p.WSHeaders == nil {
				p.WSHeaders = make(map[string]string)
			}
			authority := net.JoinHostPort(node.Server, strconv.Itoa(node.Port))
			if p.TLS && node.Port == 443 || !p.TLS && node.Port == 80 {
				authority = strings.TrimSuffix(authority, ":"+strconv.Itoa(node.Port))
			}
			p.WSHeaders["Host"] = authority
		}
		out.Transport = &singboxTransport{Type: "ws", Path: p.WSPath, Headers: p.WSHeaders,
			MaxEarlyData: p.WSEarlyData, EarlyDataHeaderName: p.WSEarlyHeader}
	case "grpc":
		out.Transport = &singboxTransport{Type: "grpc", ServiceName: p.GRPCService}
	}
	return out, nil
}

func hasHostHeader(headers map[string]string) bool {
	for name := range headers {
		if strings.EqualFold(name, "Host") {
			return true
		}
	}
	return false
}

func encodePluginOptions(options map[string]string) string {
	var parts []string
	for _, key := range slices.Sorted(maps.Keys(options)) {
		part := key
		if options[key] != "" {
			part += "=" + options[key]
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ";")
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
		pair, err := tls.X509KeyPair([]byte(p.Certificate), []byte(p.Key))
		if err != nil {
			return singboxInbound{}, parameterError("certificate and key must be a matching PEM pair")
		}
		var selfSigned *x509.Certificate
		leaf := pair.Leaf
		if leaf == nil {
			leaf, err = x509.ParseCertificate(pair.Certificate[0])
			if err != nil {
				return singboxInbound{}, parameterError("invalid TLS certificate")
			}
		}
		if bytes.Equal(leaf.RawSubject, leaf.RawIssuer) &&
			leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil {
			selfSigned = leaf
		}
		inboundType := "trojan"
		if protocol == db.Hysteria2 {
			inboundType = "hysteria2"
		}
		return singboxInbound{Type: inboundType, Users: []singboxUser{{Password: p.Password}},
			TLS: &singboxTLS{Enabled: true, ServerName: p.ServerName,
				Certificate: pemLines(p.Certificate), Key: pemLines(p.Key), selfSigned: selfSigned}}, nil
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
