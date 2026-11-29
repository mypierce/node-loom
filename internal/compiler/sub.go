package compiler

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"pulse-relay/internal/db"
)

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
}

type subscriptionEndpoint struct {
	host    string
	port    int
	inbound db.Inbound
}

func (e subscriptionEndpoint) usable() bool {
	return e.host != "" && e.port > 0 && e.inbound.Enabled
}

func (e subscriptionEndpoint) address() string {
	return net.JoinHostPort(e.host, strconv.Itoa(e.port))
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
		entry := inputs.Inbounds[route.EntryInboundID]
		landing := inputs.Inbounds[route.LandingInboundID]
		entryHost := ConnectionHost(inputs.Nodes[route.EntryNodeID])
		// Both server-side relay modes also need a reachable landing address.
		var upstream subscriptionEndpoint
		endpoint := subscriptionEndpoint{entryHost, entry.ListenPort, entry}
		switch route.Mode {
		case db.Direct:
		case db.RelayRealm, db.RelaySingbox, db.ClientChain:
			remote := subscriptionEndpoint{ConnectionHost(inputs.Nodes[route.LandingNodeID]), landing.ListenPort, landing}
			if !remote.usable() {
				continue
			}
			switch route.Mode {
			case db.RelayRealm:
				endpoint = subscriptionEndpoint{entryHost, route.EntryListenPort, landing}
			case db.ClientChain:
				upstream, endpoint = endpoint, remote
				if !upstream.usable() {
					continue
				}
			}
		default:
			continue
		}
		if !endpoint.usable() {
			continue
		}
		routes = append(routes, subscriptionRoute{
			PublishedRoute: PublishedRoute{ID: route.ID, Name: names.take(route.Name), Mode: route.Mode,
				Protocol: endpoint.inbound.Protocol, Address: endpoint.address()},
			endpoint: endpoint, upstream: upstream,
		})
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
	Proxies []map[string]any `yaml:"proxies"`
	Groups  []clashGroup     `yaml:"proxy-groups"`
	Rules   []string         `yaml:"rules"`
}

type clashGroup struct {
	Name     string   `yaml:"name"`
	Type     string   `yaml:"type"`
	Proxies  []string `yaml:"proxies"`
	URL      string   `yaml:"url,omitempty"`
	Interval int      `yaml:"interval,omitempty"`
}

// CompileClashSubscription exports selectable routes and their Mihomo dialers.
func CompileClashSubscription(inputs db.SubscriptionInputs) ([]byte, error) {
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
			id := route.upstream.inbound.ID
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
	return yaml.Marshal(clashSubscription{Proxies: proxies, Groups: groups, Rules: []string{
		"DOMAIN,localhost,DIRECT", "DOMAIN-SUFFIX,local,DIRECT",
		"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve", "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
		"IP-CIDR6,::1/128,DIRECT,no-resolve", "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
		"MATCH," + selectGroup,
	}})
}

func clashProxy(name string, endpoint subscriptionEndpoint) (map[string]any, error) {
	out, err := landingOutbound(name, endpoint.host, endpoint.inbound)
	if err != nil {
		return nil, err
	}
	proxy := map[string]any{"name": name, "type": out.Type, "server": endpoint.host, "port": endpoint.port, "udp": true}
	switch out.Type {
	case "vless":
		proxy["uuid"], proxy["tls"], proxy["network"] = out.UUID, true, "tcp"
		proxy["servername"], proxy["client-fingerprint"] = out.TLS.ServerName, out.TLS.UTLS.Fingerprint
		proxy["reality-opts"] = map[string]string{"public-key": out.TLS.Reality.PublicKey, "short-id": out.TLS.Reality.ShortID}
		if out.Flow != "" {
			proxy["flow"] = out.Flow
		}
	case "hysteria2", "trojan":
		proxy["password"], proxy["skip-cert-verify"] = out.Password, out.TLS.Insecure
		if out.TLS.ServerName != "" {
			proxy["sni"] = out.TLS.ServerName
		}
	case "shadowsocks":
		proxy["type"], proxy["cipher"], proxy["password"] = "ss", out.Method, out.Password
	}
	return proxy, nil
}

// CompileURISubscription encodes newline-separated share links for single endpoints.
func CompileURISubscription(inputs db.SubscriptionInputs) ([]byte, SubscriptionMetadata, error) {
	routes, _ := subscriptionRoutes(inputs)
	var meta SubscriptionMetadata
	var links []string
	for _, route := range routes {
		if route.Mode == db.ClientChain {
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

func shareLink(name string, endpoint subscriptionEndpoint) (string, error) {
	out, err := landingOutbound(name, endpoint.host, endpoint.inbound)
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
		query.Set("type", "tcp")
		query.Set("security", "reality")
		query.Set("sni", out.TLS.ServerName)
		query.Set("fp", out.TLS.UTLS.Fingerprint)
		query.Set("pbk", out.TLS.Reality.PublicKey)
		query.Set("sid", out.TLS.Reality.ShortID)
		if out.Flow != "" {
			query.Set("flow", out.Flow)
		}
	case "hysteria2", "trojan":
		userinfo = escapeShareComponent(out.Password)
		if out.TLS.ServerName != "" {
			query.Set("sni", out.TLS.ServerName)
		}
		query.Set("insecure", "1")
		if out.Type == "trojan" {
			query.Set("security", "tls")
			query.Set("type", "tcp")
			query.Set("allowInsecure", "1")
		}
	case "shadowsocks":
		// SIP002 requires percent-encoded userinfo for AEAD-2022.
		scheme = "ss"
		userinfo = escapeShareComponent(out.Method) + ":" + escapeShareComponent(out.Password)
	}
	link := scheme + "://" + userinfo + "@" + endpoint.address()
	if len(query) > 0 {
		link += "?" + query.Encode()
	}
	return link + "#" + escapeShareComponent(name), nil
}

func escapeShareComponent(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}
