package compiler

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"pulse-relay/internal/db"
)

var ErrRouteExportUnavailable = errors.New("route has no exportable endpoint")

type RouteExport struct {
	RouteID string            `json:"route_id"`
	Name    string            `json:"name"`
	Mode    string            `json:"mode"`
	Enabled bool              `json:"enabled"`
	Links   []RouteExportLink `json:"links"`
	Clash   string            `json:"clash"`
}

type RouteExportLink struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	URI     string `json:"uri,omitempty"`
}

const (
	selectGroup = "节点选择"
	testGroup   = "自动测速"
)

type SubscriptionMetadata struct {
	SkippedCount int
}

type PublishedRoute struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Mode     string `json:"mode"`
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	URI      bool   `json:"uri"`
}

type subscriptionEndpoint struct {
	host     string
	port     int
	inbound  db.Inbound
	external *db.ExternalNode
}

func managedEndpoint(node db.Node, inbound db.Inbound) subscriptionEndpoint {
	return subscriptionEndpoint{host: ConnectionHost(node), port: inbound.ListenPort, inbound: inbound}
}

func externalEndpoint(node db.ExternalNode) subscriptionEndpoint {
	return subscriptionEndpoint{host: node.Server, port: node.Port, external: &node}
}

func (e subscriptionEndpoint) usable() bool {
	return e.host != "" && e.port > 0 && (e.external != nil && e.external.Enabled || e.inbound.Enabled)
}

func (e subscriptionEndpoint) protocol() string {
	if e.external != nil {
		return e.external.Protocol
	}
	return e.inbound.Protocol
}

func (e subscriptionEndpoint) dialerKey() string {
	if e.external != nil {
		return "external:" + e.external.ID + "@" + e.address()
	}
	return "managed:" + e.inbound.ID + "@" + e.address()
}

func (e subscriptionEndpoint) outbound(tag string) (singboxOutbound, error) {
	if e.external != nil {
		return externalOutbound(tag, e.host, e.port, *e.external)
	}
	out, err := landingOutbound(tag, e.host, e.inbound)
	out.ServerPort = e.port
	return out, err
}

func (e subscriptionEndpoint) address() string {
	return net.JoinHostPort(e.host, strconv.Itoa(e.port))
}

func (e subscriptionEndpoint) supportsURI() bool {
	switch e.protocol() {
	case db.SOCKS5, db.HTTPProxy:
		return false
	case db.Hysteria2, db.Trojan:
		if e.external == nil {
			out, err := e.outbound("")
			// The URI format cannot reliably carry the required pin across clients.
			return err != nil || out.TLS.certificateFingerprint == ""
		}
	}
	return true
}

type subscriptionRoute struct {
	PublishedRoute
	endpoint subscriptionEndpoint
	upstream subscriptionEndpoint
}

func subscriptionRoutes(inputs db.SubscriptionInputs) ([]subscriptionRoute, proxyNames) {
	names := make(proxyNames)
	for _, reserved := range []string{"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL", selectGroup, testGroup} {
		names[reserved] = true
	}
	routes := make([]subscriptionRoute, 0, len(inputs.Routes))
	for _, route := range inputs.Routes {
		if !route.Enabled {
			continue
		}
		endpoint := managedEndpoint(inputs.Nodes[route.EntryNodeID], inputs.Inbounds[route.EntryInboundID])
		hosts := ConnectionHosts(inputs.Nodes[route.EntryNodeID])
		if route.EntryType == db.External {
			endpoint = externalEndpoint(inputs.ExternalNodes[route.EntryExternalID])
			hosts = []HostVariant{{Host: endpoint.host}}
		}
		if len(hosts) == 0 {
			continue
		}
		// Both server-side relay modes also need a reachable landing address.
		var upstream subscriptionEndpoint
		switch route.Mode {
		case db.Direct:
		case db.RelayRealm, db.RelaySingbox, db.ClientChain:
			remote := managedEndpoint(inputs.Nodes[route.LandingNodeID], inputs.Inbounds[route.LandingInboundID])
			if route.LandingType == db.External {
				remote = externalEndpoint(inputs.ExternalNodes[route.LandingExternalID])
			}
			if !remote.usable() {
				continue
			}
			switch route.Mode {
			case db.RelayRealm:
				endpoint = remote
				endpoint.port = route.EntryListenPort
			case db.ClientChain:
				upstream, endpoint = endpoint, remote
			}
		default:
			continue
		}
		for _, hv := range hosts {
			ep, up := endpoint, upstream
			if route.Mode == db.ClientChain {
				up.host = hv.Host
				if !up.usable() {
					continue
				}
			} else {
				ep.host = hv.Host
			}
			if !ep.usable() {
				continue
			}
			id, displayName := route.ID, route.Name
			if hv.Family != "" {
				id = route.ID + ":" + strings.ToLower(hv.Family)
				displayName = route.Name + " · " + hv.Family
			}
			routes = append(routes, subscriptionRoute{
				PublishedRoute: PublishedRoute{ID: id, Name: names.take(displayName), Mode: route.Mode,
					Protocol: ep.protocol(), Address: ep.address(),
					URI: route.Mode != db.ClientChain && ep.supportsURI()},
				endpoint: ep, upstream: up,
			})
		}
	}
	return routes, names
}

type proxyNames map[string]bool

func (names proxyNames) take(base string) string {
	name := base
	for i := 2; names[name]; i++ {
		name = fmt.Sprintf("%s (%d)", base, i)
	}
	names[name] = true
	return name
}

func PreviewSubscription(inputs db.SubscriptionInputs) []PublishedRoute {
	routes, _ := subscriptionRoutes(inputs)
	preview := make([]PublishedRoute, 0, len(routes))
	for _, route := range routes {
		preview = append(preview, route.PublishedRoute)
	}
	return preview
}

type clashSubscription struct {
	Mode          string                       `yaml:"mode,omitempty"`
	Proxies       []map[string]any             `yaml:"proxies"`
	Groups        []clashGroup                 `yaml:"proxy-groups"`
	RuleProviders map[string]clashRuleProvider `yaml:"rule-providers,omitempty"`
	Rules         []string                     `yaml:"rules"`
}

type clashGroup struct {
	Name     string   `yaml:"name"`
	Type     string   `yaml:"type"`
	Proxies  []string `yaml:"proxies"`
	URL      string   `yaml:"url,omitempty"`
	Interval int      `yaml:"interval,omitempty"`
}

type ClashRuleMode string

const (
	ClashBasicRules   ClashRuleMode = ""
	ClashCNSplitRules ClashRuleMode = "cn-split"
)

type clashRuleProvider struct {
	Type     string `yaml:"type"`
	Behavior string `yaml:"behavior"`
	Format   string `yaml:"format"`
	URL      string `yaml:"url"`
	Interval int    `yaml:"interval"`
	Proxy    string `yaml:"proxy"`
}

// CompileClashSubscription exports selectable routes and their Mihomo dialers.
func CompileClashSubscription(inputs db.SubscriptionInputs, ruleMode ClashRuleMode) ([]byte, error) {
	routes, names := subscriptionRoutes(inputs)
	proxies := make([]map[string]any, 0, len(routes))
	selectable := make([]string, 0, len(routes))
	dialers := make(map[string]string)
	for _, route := range routes {
		proxy, err := clashProxy(route.Name, route.endpoint)
		if err != nil {
			return nil, fmt.Errorf("route %q: %w", route.Name, err)
		}
		if route.Mode == db.ClientChain {
			id := route.upstream.dialerKey()
			dialer, exists := dialers[id]
			if !exists {
				dialer = names.take(route.Name + " · 线路")
				entry, err := clashProxy(dialer, route.upstream)
				if err != nil {
					return nil, fmt.Errorf("route %q upstream: %w", route.Name, err)
				}
				proxies = append(proxies, entry)
				dialers[id] = dialer
			}
			proxy["dialer-proxy"] = dialer
		}
		proxies = append(proxies, proxy)
		selectable = append(selectable, route.Name)
	}

	selection := clashGroup{Name: selectGroup, Type: "select", Proxies: []string{"DIRECT"}}
	groups := []clashGroup{selection}
	if len(selectable) > 0 {
		selection.Proxies = append([]string{testGroup}, selectable...)
		selection.Proxies = append(selection.Proxies, "DIRECT")
		groups = []clashGroup{selection, {Name: testGroup, Type: "url-test", Proxies: selectable,
			URL: "https://cp.cloudflare.com/generate_204", Interval: 300}}
	}
	profile := clashSubscription{Proxies: proxies, Groups: groups, Rules: []string{
		"DOMAIN,localhost,DIRECT", "DOMAIN-SUFFIX,local,DIRECT",
		"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve", "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
		"IP-CIDR6,::1/128,DIRECT,no-resolve", "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
	}}
	if ruleMode == ClashCNSplitRules && len(selectable) > 0 {
		const base = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/"
		provider := func(behavior, file string) clashRuleProvider {
			return clashRuleProvider{Type: "http", Behavior: behavior, Format: "mrs", URL: base + file, Interval: 86400, Proxy: selectGroup}
		}
		profile.Mode = "rule"
		profile.RuleProviders = map[string]clashRuleProvider{
			"nodeloom-non-cn-domains": provider("domain", "geosite/geolocation-!cn.mrs"),
			"nodeloom-cn-domains":     provider("domain", "geosite/cn.mrs"),
			"nodeloom-cn-ips":         provider("ipcidr", "geoip/cn.mrs"),
		}
		profile.Rules = append(profile.Rules,
			"DOMAIN-SUFFIX,home.arpa,DIRECT", "DOMAIN-SUFFIX,lan,DIRECT",
			"IP-CIDR,169.254.0.0/16,DIRECT,no-resolve", "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
			"RULE-SET,nodeloom-non-cn-domains,"+selectGroup,
			"RULE-SET,nodeloom-cn-domains,DIRECT",
			"RULE-SET,nodeloom-cn-ips,DIRECT,no-resolve",
		)
	}
	profile.Rules = append(profile.Rules, "MATCH,"+selectGroup)
	return yaml.Marshal(profile)
}

func clashProxy(name string, endpoint subscriptionEndpoint) (map[string]any, error) {
	out, err := endpoint.outbound(name)
	if err != nil {
		return nil, err
	}
	proxy := map[string]any{"name": name, "type": out.Type, "server": endpoint.host, "port": endpoint.port, "udp": true}
	if endpoint.external != nil {
		p, err := ExternalOptions(endpoint.external.ExternalNodeFields)
		if err != nil {
			return nil, err
		}
		if p.UDP != nil {
			proxy["udp"] = *p.UDP
		}
		if p.Plugin != "" {
			plugin := p.Plugin
			if plugin == "obfs-local" {
				plugin = "obfs"
			}
			proxy["plugin"], proxy["plugin-opts"] = plugin, p.PluginOptions
		}
		if out.Type == "hysteria2" && p.Fingerprint != "" {
			proxy["client-fingerprint"] = p.Fingerprint
		}
	}
	if out.TLS != nil {
		proxy["skip-cert-verify"] = out.TLS.Insecure
		if out.TLS.certificateFingerprint != "" {
			proxy["fingerprint"] = out.TLS.certificateFingerprint
		}
		if out.TLS.ServerName != "" {
			key := "sni"
			if out.Type == "vless" {
				key = "servername"
			}
			proxy[key] = out.TLS.ServerName
		}
		if out.TLS.UTLS != nil {
			proxy["client-fingerprint"] = out.TLS.UTLS.Fingerprint
		}
		if len(out.TLS.ALPN) > 0 {
			proxy["alpn"] = out.TLS.ALPN
		}
		if out.TLS.Reality != nil {
			proxy["reality-opts"] = map[string]string{"public-key": out.TLS.Reality.PublicKey, "short-id": out.TLS.Reality.ShortID}
		}
	}
	switch out.Type {
	case "vless":
		proxy["uuid"], proxy["tls"], proxy["network"] = out.UUID, out.TLS != nil, "tcp"
		if out.Flow != "" {
			proxy["flow"] = out.Flow
		}
	case "hysteria2", "trojan":
		proxy["password"] = out.Password
		if out.Obfs != nil {
			proxy["obfs"], proxy["obfs-password"] = out.Obfs.Type, out.Obfs.Password
			if out.Obfs.MinSize != 0 {
				proxy["obfs-min-packet-size"] = out.Obfs.MinSize
			}
			if out.Obfs.MaxSize != 0 {
				proxy["obfs-max-packet-size"] = out.Obfs.MaxSize
			}
		}
	case "shadowsocks":
		proxy["type"], proxy["cipher"], proxy["password"] = "ss", out.Method, out.Password
	case "socks", "http":
		if out.Type == "socks" {
			proxy["type"] = "socks5"
		} else {
			proxy["tls"], proxy["udp"] = out.TLS != nil, false
		}
		if out.Username != "" || out.Password != "" {
			proxy["username"], proxy["password"] = out.Username, out.Password
		}
	}
	if out.Transport != nil {
		transport := out.Transport
		proxy["network"] = transport.Type
		switch transport.Type {
		case "ws":
			opts := map[string]any{"path": transport.Path}
			if len(transport.Headers) != 0 {
				opts["headers"] = transport.Headers
			}
			if transport.MaxEarlyData != 0 {
				opts["max-early-data"] = transport.MaxEarlyData
			}
			if transport.EarlyDataHeaderName != "" {
				opts["early-data-header-name"] = transport.EarlyDataHeaderName
			}
			proxy["ws-opts"] = opts
		case "grpc":
			proxy["grpc-opts"] = map[string]string{"grpc-service-name": transport.ServiceName}
		}
	}
	return proxy, nil
}

// CompileURISubscription encodes newline-separated share links for single endpoints.
func CompileURISubscription(inputs db.SubscriptionInputs) ([]byte, SubscriptionMetadata, error) {
	routes, _ := subscriptionRoutes(inputs)
	var meta SubscriptionMetadata
	var links []string
	for _, route := range routes {
		if !route.URI {
			meta.SkippedCount++
			continue
		}
		link, err := shareLink(route.Name, route.endpoint)
		if err != nil {
			return nil, meta, fmt.Errorf("route %q: %w", route.Name, err)
		}
		links = append(links, link)
	}
	return []byte(base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))), meta, nil
}

// CompileRouteExport builds individual share links and a single-route Clash profile.
func CompileRouteExport(inputs db.SubscriptionInputs, routeID string) (RouteExport, error) {
	var selected db.Route
	found := false
	for _, route := range inputs.Routes {
		if route.ID == routeID {
			selected = route
			found = true
			break
		}
	}
	if !found {
		return RouteExport{}, db.ErrNotFound
	}
	enabled := selected.Enabled
	selected.Enabled = true
	single := inputs
	single.Routes = []db.Route{selected}

	routes, _ := subscriptionRoutes(single)
	if len(routes) == 0 {
		return RouteExport{}, ErrRouteExportUnavailable
	}
	links := make([]RouteExportLink, 0, len(routes))
	for _, route := range routes {
		item := RouteExportLink{Name: route.Name, Address: route.Address}
		if route.URI {
			uri, err := shareLink(route.Name, route.endpoint)
			if err != nil {
				return RouteExport{}, fmt.Errorf("route %q: %w", route.Name, err)
			}
			item.URI = uri
		}
		links = append(links, item)
	}
	clashYAML, err := CompileClashSubscription(single, ClashBasicRules)
	if err != nil {
		return RouteExport{}, err
	}
	return RouteExport{
		RouteID: selected.ID,
		Name:    selected.Name,
		Mode:    selected.Mode,
		Enabled: enabled,
		Links:   links,
		Clash:   string(clashYAML),
	}, nil
}

func shareLink(name string, endpoint subscriptionEndpoint) (string, error) {
	out, err := endpoint.outbound(name)
	if err != nil {
		return "", err
	}
	scheme := out.Type
	var userinfo string
	query := make(url.Values)
	switch out.Type {
	case "vless":
		userinfo = escapeShareComponent(out.UUID)
		query.Set("encryption", "none")
		if out.Flow != "" {
			query.Set("flow", out.Flow)
		}
	case "hysteria2", "trojan":
		userinfo = escapeShareComponent(out.Password)
		if out.Obfs != nil {
			query.Set("obfs", out.Obfs.Type)
			query.Set("obfs-password", out.Obfs.Password)
			if out.Obfs.MinSize != 0 {
				query.Set("obfs-min-packet-size", strconv.Itoa(out.Obfs.MinSize))
			}
			if out.Obfs.MaxSize != 0 {
				query.Set("obfs-max-packet-size", strconv.Itoa(out.Obfs.MaxSize))
			}
		}
	case "shadowsocks":
		scheme = "ss"
		if ssKeyLength(out.Method) == 0 {
			userinfo = base64.RawURLEncoding.EncodeToString([]byte(out.Method + ":" + out.Password))
		} else {
			// SIP002 requires percent-encoded userinfo for AEAD-2022.
			userinfo = escapeShareComponent(out.Method) + ":" + escapeShareComponent(out.Password)
		}
		if out.Plugin != "" {
			plugin := out.Plugin
			if out.PluginOptions != "" {
				plugin += ";" + out.PluginOptions
			}
			query.Set("plugin", plugin)
		}
	}
	if out.Type == "vless" || out.Type == "trojan" {
		query.Set("type", "tcp")
		query.Set("security", "none")
	}
	if tls := out.TLS; tls != nil {
		if out.Type != "hysteria2" {
			query.Set("security", "tls")
		}
		if tls.ServerName != "" {
			query.Set("sni", tls.ServerName)
		}
		if tls.UTLS != nil {
			query.Set("fp", tls.UTLS.Fingerprint)
		}
		if tls.Insecure {
			query.Set("insecure", "1")
			if out.Type != "hysteria2" {
				query.Set("allowInsecure", "1")
			}
		}
		if len(tls.ALPN) > 0 {
			query.Set("alpn", strings.Join(tls.ALPN, ","))
		}
		if tls.Reality != nil {
			query.Set("security", "reality")
			query.Set("pbk", tls.Reality.PublicKey)
			query.Set("sid", tls.Reality.ShortID)
		}
	}
	if transport := out.Transport; transport != nil {
		query.Set("type", transport.Type)
		switch transport.Type {
		case "ws":
			query.Set("path", transport.Path)
			for key, value := range transport.Headers {
				if strings.EqualFold(key, "Host") {
					query.Set("host", value)
				}
			}
			if transport.MaxEarlyData != 0 {
				query.Set("ed", strconv.Itoa(transport.MaxEarlyData))
				query.Set("eh", transport.EarlyDataHeaderName)
			}
		case "grpc":
			query.Set("serviceName", transport.ServiceName)
		}
	}
	link := scheme + "://" + userinfo + "@" + endpoint.address()
	if len(query) > 0 {
		if out.Type == "shadowsocks" {
			link += "/"
		}
		link += "?" + query.Encode()
	}
	return link + "#" + escapeShareComponent(name), nil
}

func escapeShareComponent(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}
