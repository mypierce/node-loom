package compiler

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"pulse-relay/internal/db"
)

var errUnsupportedExternal = errors.New("unsupported external proxy protocol")

// ExternalParameters is the client-side configuration stored with an external node.
type ExternalParameters struct {
	UUID          string            `json:"uuid,omitempty"`
	Flow          string            `json:"flow,omitempty"`
	Username      string            `json:"username,omitempty"`
	Password      string            `json:"password,omitempty"`
	Method        string            `json:"method,omitempty"`
	TLS           bool              `json:"tls,omitempty"`
	ServerName    string            `json:"server_name,omitempty"`
	Insecure      bool              `json:"insecure,omitempty"`
	Fingerprint   string            `json:"fingerprint,omitempty"`
	PublicKey     string            `json:"public_key,omitempty"`
	ShortID       string            `json:"short_id,omitempty"`
	ALPN          []string          `json:"alpn,omitempty"`
	Network       string            `json:"network,omitempty"`
	WSPath        string            `json:"ws_path,omitempty"`
	WSHeaders     map[string]string `json:"ws_headers,omitempty"`
	WSEarlyData   int               `json:"ws_early_data,omitempty"`
	WSEarlyHeader string            `json:"ws_early_header,omitempty"`
	GRPCService   string            `json:"grpc_service,omitempty"`
	Obfs          string            `json:"obfs,omitempty"`
	ObfsPassword  string            `json:"obfs_password,omitempty"`
	ObfsMinSize   int               `json:"obfs_min_packet_size,omitempty"`
	ObfsMaxSize   int               `json:"obfs_max_packet_size,omitempty"`
	Plugin        string            `json:"plugin,omitempty"`
	PluginOptions map[string]string `json:"plugin_options,omitempty"`
	HTTPPath      string            `json:"http_path,omitempty"`
	UDP           *bool             `json:"udp,omitempty"`
}

func ParseExternalLinks(content string) ([]db.ExternalNodeFields, error) {
	return parseExternalLinks(content, false)
}

func parseExternalLinks(content string, skipUnsupported bool) ([]db.ExternalNodeFields, error) {
	nodes := make([]db.ExternalNodeFields, 0)
	for i, line := range strings.Split(strings.TrimPrefix(content, "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		node, err := ParseExternalLink(line)
		if skipUnsupported && errors.Is(err, errUnsupportedExternal) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		nodes = append(nodes, node)
	}
	if len(nodes) == 0 {
		return nil, errors.New("no supported proxy links found")
	}
	return nodes, nil
}

func ParseExternalLink(link string) (db.ExternalNodeFields, error) {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(link), "://")
	scheme = strings.ToLower(scheme)
	protocol := externalProtocol(scheme)
	if !ok {
		return db.ExternalNodeFields{}, errors.New("expected a proxy share link")
	}
	if protocol == "" {
		return db.ExternalNodeFields{}, errUnsupportedExternal
	}
	if protocol == db.ShadowsocksAEAD {
		rest, ok = normalizeSSAuthority(rest)
		if !ok {
			return db.ExternalNodeFields{}, errors.New("invalid Shadowsocks credentials or address")
		}
	}
	u, err := url.Parse(scheme + "://" + rest)
	if err != nil {
		return db.ExternalNodeFields{}, errors.New("invalid share link")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return db.ExternalNodeFields{}, errors.New("invalid share link parameters")
	}
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())
	if u.Port() == "" && !strings.HasSuffix(u.Host, ":") {
		switch scheme {
		case "socks", "socks5":
			port = 1080
		case "http":
			port = 80
		case "https", "trojan", "hy2", "hysteria2":
			port = 443
		}
	}
	var username, password, auth string
	if u.User != nil {
		username = u.User.Username()
		if value, found := u.User.Password(); found {
			password, auth = value, username+":"+value
		} else {
			auth = username
		}
	}
	p := ExternalParameters{
		ServerName: firstValue(q, "sni", "servername", "peer"), Insecure: boolValue(firstValue(q, "insecure", "allowInsecure", "skip-cert-verify")),
		Fingerprint: q.Get("fp"), ALPN: splitList(q.Get("alpn")),
	}
	switch protocol {
	case db.VLESS, db.Trojan:
		if protocol == db.VLESS {
			p.UUID, p.Flow = username, q.Get("flow")
			if encryption := q.Get("encryption"); encryption != "" && encryption != "none" {
				return db.ExternalNodeFields{}, errors.New("unsupported VLESS encryption")
			}
		} else {
			p.Password = auth
		}
		p.TLS = protocol == db.Trojan
		switch q.Get("security") {
		case "":
		case "none":
			p.TLS = false
		case "tls":
			p.TLS = true
		case "reality":
			p.TLS, p.PublicKey, p.ShortID = true, q.Get("pbk"), q.Get("sid")
			if protocol == db.VLESS {
				protocol = db.VLESSReality
			} else if p.PublicKey == "" {
				return db.ExternalNodeFields{}, errors.New("Reality requires a public key")
			}
		default:
			return db.ExternalNodeFields{}, errors.New("unsupported transport security")
		}
		p.Network, p.WSPath, p.GRPCService = firstValue(q, "type", "network"), q.Get("path"), firstValue(q, "serviceName", "service-name")
		if p.Network == "ws" {
			if hostHeader := q.Get("host"); hostHeader != "" {
				p.WSHeaders = map[string]string{"Host": hostHeader}
			}
			p.WSEarlyData, _ = strconv.Atoi(q.Get("ed"))
			p.WSEarlyHeader = q.Get("eh")
			if path, early, found := strings.Cut(p.WSPath, "?ed="); found && p.WSEarlyData == 0 {
				if n, err := strconv.Atoi(early); err == nil {
					p.WSPath, p.WSEarlyData, p.WSEarlyHeader = path, n, "Sec-WebSocket-Protocol"
				}
			}
		}
	case db.Hysteria2:
		p.Password, p.TLS, p.Obfs, p.ObfsPassword = auth, true, q.Get("obfs"), firstValue(q, "obfs-password", "obfsPassword")
		for key, size := range map[string]*int{"obfs-min-packet-size": &p.ObfsMinSize, "obfs-max-packet-size": &p.ObfsMaxSize} {
			if value := q.Get(key); value != "" {
				*size, err = strconv.Atoi(value)
				if err != nil {
					return db.ExternalNodeFields{}, errors.New("invalid Hysteria2 obfuscation packet size")
				}
			}
		}
	case db.ShadowsocksAEAD:
		p.Method, p.Password = username, password
		p.Plugin, p.PluginOptions = parsePlugin(q.Get("plugin"))
	case db.HTTPProxy, db.SOCKS5:
		p.Username, p.Password = username, password
		p.TLS = scheme == "https"
		if protocol == db.HTTPProxy && u.Path != "/" {
			p.HTTPPath = u.EscapedPath()
		}
	}
	return makeExternalNode(u.Fragment, protocol, host, port, p)
}

// Decode legacy whole-authority Base64 and SIP002 Base64 userinfo before URL
// parsing, since legacy encodings can contain slash and plus.
func normalizeSSAuthority(rest string) (string, bool) {
	end := len(rest)
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		end = i
	}
	authority, suffix := rest[:end], rest[end:]
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		data, err := decodeExternalBase64(authority)
		if err != nil {
			return "", false
		}
		authority = string(data)
		at = strings.LastIndexByte(authority, '@')
		if at < 0 {
			return "", false
		}
		method, password, ok := strings.Cut(authority[:at], ":")
		return url.UserPassword(method, password).String() + authority[at:] + suffix, ok
	}
	if strings.Contains(authority[:at], ":") {
		return rest, true
	}
	encoded, err := url.PathUnescape(authority[:at])
	if err != nil {
		return "", false
	}
	data, err := decodeExternalBase64(encoded)
	if err != nil {
		return "", false
	}
	method, password, ok := strings.Cut(string(data), ":")
	return url.UserPassword(method, password).String() + authority[at:] + suffix, ok
}

func ParseExternalSubscription(content []byte, format string) ([]db.ExternalNodeFields, error) {
	body := strings.TrimSpace(strings.TrimPrefix(string(content), "\ufeff"))
	switch format {
	case "auto", "clash", "":
		nodes, recognized, err := parseClashProxies(body)
		if recognized || format == "clash" {
			return nodes, err
		}
	case "v2ray":
	default:
		return nil, errors.New("unsupported subscription format")
	}
	if !strings.Contains(body, "://") {
		decoded, err := decodeExternalBase64(body)
		if err != nil {
			return nil, errors.New("expected a Clash proxies list or a URI subscription")
		}
		body = string(decoded)
	}
	return parseExternalLinks(body, true)
}

func decodeExternalBase64(value string) ([]byte, error) {
	value = strings.Join(strings.Fields(value), "")
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if data, err := enc.DecodeString(value); err == nil {
			return data, nil
		}
	}
	return nil, errors.New("invalid Base64")
}

type clashImportProxy struct {
	Name, Type, Server, UUID, Flow, Username, Password, Cipher, SNI, ServerName, Network, Obfs, Plugin string
	Port                                                                                               clashPort
	TLS                                                                                                bool
	UDP                                                                                                *bool
	ALPN                                                                                               []string
	SkipVerify                                                                                         bool              `yaml:"skip-cert-verify"`
	Fingerprint                                                                                        string            `yaml:"client-fingerprint"`
	ObfsPassword                                                                                       string            `yaml:"obfs-password"`
	ObfsMinSize                                                                                        int               `yaml:"obfs-min-packet-size"`
	ObfsMaxSize                                                                                        int               `yaml:"obfs-max-packet-size"`
	PluginOptions                                                                                      map[string]string `yaml:"plugin-opts"`
	Reality                                                                                            struct {
		PublicKey string `yaml:"public-key"`
		ShortID   string `yaml:"short-id"`
	} `yaml:"reality-opts"`
	WS struct {
		Path        string
		Headers     map[string]string
		EarlyData   int    `yaml:"max-early-data"`
		EarlyHeader string `yaml:"early-data-header-name"`
	} `yaml:"ws-opts"`
	GRPC struct {
		Service string `yaml:"grpc-service-name"`
	} `yaml:"grpc-opts"`
}

type clashPort int

func (port *clashPort) UnmarshalYAML(node *yaml.Node) error {
	value, err := strconv.Atoi(node.Value)
	if node.Kind != yaml.ScalarNode || err != nil {
		return errors.New("invalid proxy port")
	}
	*port = clashPort(value)
	return nil
}

func parseClashProxies(body string) ([]db.ExternalNodeFields, bool, error) {
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(body), &document); err != nil {
		return nil, false, errors.New("invalid Clash YAML")
	}
	if len(document.Content) != 0 && document.Content[0].Kind == yaml.MappingNode {
		mapping := document.Content[0].Content
		for i := 0; i < len(mapping); i += 2 {
			if mapping[i].Value == "proxies" {
				nodes, err := decodeClashProxies(mapping[i+1])
				return nodes, true, err
			}
		}
	}
	return nil, false, errors.New("missing Clash proxies array")
}

func decodeClashProxies(list *yaml.Node) ([]db.ExternalNodeFields, error) {
	if list.Kind == yaml.AliasNode {
		list = list.Alias
	}
	if list.Kind != yaml.SequenceNode {
		return nil, errors.New("Clash proxies must be an array")
	}
	nodes := make([]db.ExternalNodeFields, 0, len(list.Content))
	for i, item := range list.Content {
		var kind struct{ Type string }
		if err := item.Decode(&kind); err != nil || kind.Type == "" {
			return nil, fmt.Errorf("Clash proxy %d: missing or invalid type", i+1)
		}
		protocol := externalProtocol(kind.Type)
		if protocol == "" {
			continue
		}
		var proxy clashImportProxy
		if err := item.Decode(&proxy); err != nil {
			return nil, fmt.Errorf("Clash proxy %d: malformed proxy fields", i+1)
		}
		p := ExternalParameters{
			UUID: proxy.UUID, Flow: proxy.Flow, Username: proxy.Username, Password: proxy.Password, Method: proxy.Cipher,
			TLS:        proxy.TLS || protocol == db.Hysteria2 || protocol == db.Trojan || proxy.Type == "https",
			ServerName: proxy.ServerName, Insecure: proxy.SkipVerify, Fingerprint: proxy.Fingerprint, ALPN: proxy.ALPN,
			Network: proxy.Network, WSPath: proxy.WS.Path, WSHeaders: proxy.WS.Headers,
			WSEarlyData: proxy.WS.EarlyData, WSEarlyHeader: proxy.WS.EarlyHeader, GRPCService: proxy.GRPC.Service,
			Obfs: proxy.Obfs, ObfsPassword: proxy.ObfsPassword, ObfsMinSize: proxy.ObfsMinSize, ObfsMaxSize: proxy.ObfsMaxSize,
			Plugin: proxy.Plugin, PluginOptions: proxy.PluginOptions, UDP: proxy.UDP,
		}
		if p.ServerName == "" {
			p.ServerName = proxy.SNI
		}
		if (protocol == db.VLESS || protocol == db.Trojan) && proxy.Reality.PublicKey != "" {
			if protocol == db.VLESS {
				protocol = db.VLESSReality
			}
			p.TLS, p.PublicKey, p.ShortID = true, proxy.Reality.PublicKey, proxy.Reality.ShortID
		}
		if p.TLS && protocol == db.SOCKS5 {
			continue // TLS-wrapped SOCKS has no corresponding sing-box SOCKS outbound.
		}
		node, err := makeExternalNode(proxy.Name, protocol, proxy.Server, int(proxy.Port), p)
		if err != nil {
			return nil, fmt.Errorf("Clash proxy %d: %w", i+1, err)
		}
		nodes = append(nodes, node)
	}
	if len(nodes) == 0 && len(list.Content) != 0 {
		return nil, errors.New("no supported proxies in Clash subscription")
	}
	return nodes, nil
}

func makeExternalNode(name, protocol, host string, port int, p ExternalParameters) (db.ExternalNodeFields, error) {
	host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
	name = strings.TrimSpace(name)
	if name == "" {
		name = net.JoinHostPort(host, strconv.Itoa(port))
	}
	if protocol == db.ShadowsocksAEAD && ssKeyLength(p.Method) != 0 {
		protocol = db.Shadowsocks
	}
	if p.Network == "tcp" {
		p.Network = ""
	}
	if p.Plugin == "obfs" || p.Plugin == "simple-obfs" {
		p.Plugin = "obfs-local"
	}
	if err := validateExternal(protocol, host, port, &p); err != nil {
		return db.ExternalNodeFields{}, err
	}
	raw, err := json.Marshal(p)
	return db.ExternalNodeFields{Name: name, Role: "landing", Protocol: protocol, Server: host, Port: port, ConfigJSON: raw, Enabled: true}, err
}

// ExternalOptions is shared by the compilers and the active reachability probe.
func ExternalOptions(node db.ExternalNodeFields) (ExternalParameters, error) {
	var p ExternalParameters
	d := json.NewDecoder(strings.NewReader(string(node.ConfigJSON)))
	d.DisallowUnknownFields()
	if !json.Valid(node.ConfigJSON) || d.Decode(&p) != nil {
		return p, errors.New("invalid external config_json")
	}
	return p, validateExternal(node.Protocol, node.Server, node.Port, &p)
}

func validateExternal(protocol, host string, port int, p *ExternalParameters) error {
	if !validHost(host) || port < 1 || port > 65535 || (p.ServerName != "" && !validHost(p.ServerName)) {
		return errors.New("invalid proxy host, port, or server name")
	}
	if p.Network != "" && p.Network != "tcp" {
		if (protocol != db.VLESS && protocol != db.VLESSReality && protocol != db.Trojan) ||
			(p.Network != "ws" && p.Network != "grpc") {
			return errors.New("unsupported proxy transport")
		}
		if p.Network == "ws" {
			if p.WSEarlyData < 0 {
				return errors.New("invalid WebSocket early data size")
			}
			if p.WSPath == "" {
				p.WSPath = "/"
			}
		}
	}
	switch protocol {
	case db.VLESS, db.VLESSReality:
		id, err := uuid.Parse(p.UUID)
		if err != nil || id == uuid.Nil {
			return errors.New("VLESS requires a valid UUID")
		}
		p.UUID = id.String()
		if p.Flow != "" && (p.Flow != "xtls-rprx-vision" || p.Network == "ws" || p.Network == "grpc") {
			return errors.New("unsupported VLESS flow for this transport")
		}

	case db.Hysteria2, db.Trojan:
		if p.Password == "" {
			return errors.New("proxy requires a password")
		}
		if protocol == db.Trojan && !p.TLS {
			return errors.New("Trojan requires TLS")
		}
		if protocol == db.Hysteria2 {
			p.TLS = true
			if p.Obfs != "" && ((p.Obfs != "salamander" && p.Obfs != "gecko") || p.ObfsPassword == "") {
				return errors.New("Hysteria2 obfuscation requires salamander or gecko and a password")
			}
			if p.ObfsMinSize != 0 || p.ObfsMaxSize != 0 {
				minSize, maxSize := p.ObfsMinSize, p.ObfsMaxSize
				if minSize == 0 {
					minSize = 512
				}
				if maxSize == 0 {
					maxSize = 1200
				}
				if p.Obfs != "gecko" || minSize < 1 || maxSize < minSize || maxSize > 2048 {
					return errors.New("invalid Gecko obfuscation packet sizes")
				}
			}
		}
	case db.Shadowsocks, db.ShadowsocksAEAD:
		if err := validateSS(protocol, p); err != nil {
			return err
		}
	case db.SOCKS5:
		if p.TLS {
			return errors.New("TLS-wrapped SOCKS is unsupported")
		}
	case db.HTTPProxy:
	default:
		return errUnsupportedExternal
	}
	if protocol == db.VLESSReality || protocol == db.Trojan && p.PublicKey != "" {
		key, keyErr := decodeExternalBase64(p.PublicKey)
		_, shortErr := hex.DecodeString(p.ShortID)
		if keyErr != nil || len(key) != 32 || shortErr != nil || len(p.ShortID) > 16 {
			return errors.New("Reality requires a 32-byte public key and a valid hex short ID")
		}
		p.PublicKey = base64.RawURLEncoding.EncodeToString(key)
		p.TLS, p.Insecure = true, false
		if p.Fingerprint == "" {
			p.Fingerprint = "chrome"
		}
	}
	return nil
}

func validateSS(protocol string, p *ExternalParameters) error {
	switch {
	case protocol == db.Shadowsocks:
		size := ssKeyLength(p.Method)
		for _, password := range strings.Split(p.Password, ":") {
			key, err := base64.StdEncoding.DecodeString(password)
			if size == 0 || err != nil || len(key) != size {
				return errors.New("invalid Shadowsocks 2022 cipher or key")
			}
		}
	default:
		methods := []string{"none", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
			"aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20"}
		if !slices.Contains(methods, p.Method) || (p.Method != "none" && p.Password == "") {
			return errors.New("invalid Shadowsocks cipher or password")
		}
	}
	if p.Plugin != "" && p.Plugin != "obfs-local" && p.Plugin != "v2ray-plugin" {
		return errors.New("unsupported Shadowsocks plugin")
	}
	return nil
}

func externalProtocol(scheme string) string {
	switch strings.ToLower(scheme) {
	case "vless":
		return db.VLESS
	case "hysteria2", "hy2":
		return db.Hysteria2
	case "trojan":
		return db.Trojan
	case "ss":
		return db.ShadowsocksAEAD
	case "socks5", "socks":
		return db.SOCKS5
	case "http", "https":
		return db.HTTPProxy
	}
	return ""
}

func firstValue(q url.Values, keys ...string) string {
	for _, key := range keys {
		if value := q.Get(key); value != "" {
			return value
		}
	}
	return ""
}

func boolValue(value string) bool {
	result, _ := strconv.ParseBool(value)
	return result
}

func splitList(value string) []string {
	return strings.FieldsFunc(value, func(ch rune) bool { return ch == ',' || ch == ' ' })
}

func parsePlugin(value string) (string, map[string]string) {
	parts := strings.Split(value, ";")
	var options map[string]string
	if len(parts) > 1 {
		options = make(map[string]string)
		for _, option := range parts[1:] {
			key, value, _ := strings.Cut(option, "=")
			options[key] = value
		}
	}
	return parts[0], options
}
