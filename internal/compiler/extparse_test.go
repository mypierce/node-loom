package compiler

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"pulse-relay/internal/db"
	"pulse-relay/internal/proto"
)

const externalUUID = "07af99a5-45bb-4eef-80b5-9ef9bf3fb1d7"

func externalShareFixtures(t *testing.T) []string {
	t.Helper()
	config, err := Generate(db.VLESSReality, "origin.example.org")
	if err != nil {
		t.Fatal(err)
	}
	reality := "vless://" + externalUUID + "@reality.example.org:443?security=reality&sni=origin.example.org&fp=firefox&flow=xtls-rprx-vision&pbk=" +
		config.PublicKey + "&sid=" + config.ShortID + "#Reality%20front"
	sip002 := base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:pass:@/word"))
	classic := base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:complex:password@[2001:db8::12]:3001"))
	key := url.PathEscape("AAECAwQFBgcICQoLDA0ODw==")
	return []string{
		reality,
		"vless://" + externalUUID + "@ws.example.org:443?security=tls&type=ws&sni=origin.example.org&host=cdn.example.org&path=%2Fsocket%3Fed%3D2048&alpn=http%2F1.1#Websocket",
		"vless://" + externalUUID + "@grpc.example.org:443?security=tls&type=grpc&serviceName=Service&alpn=h2#GRPC",
		"vless://" + externalUUID + "@clear.example.org:8080?security=none#Clear",
		"hy2://user:pass@hy.example.org:443?insecure=1&sni=sni.example.org&obfs=salamander&obfs-password=salt%2Bkey#QUIC",
		"hysteria2://pass@hy.example.org#Hy2",
		"trojan://t%40p%3A%2B@example.org:8443?sni=sni.example.org#Trojan",
		"ss://" + sip002 + "@ss.example.org:8388#SIP002",
		"ss://" + classic + "#Legacy",
		"ss://2022-blake3-aes-128-gcm:" + key + "@ss.example.org:8388#SS2022",
		"socks://my-user:secret%21@[2001:db8::10]:1080#Socks",
		"http://user:pass@http.example.org:3128#HTTP",
		"https://http.example.org?insecure=true#HTTPS",
		"hy2://pass@hy.example.org?obfs=gecko&obfs-password=gecko-key&obfs-min-packet-size=800&obfs-max-packet-size=1000#Gecko",
	}
}

func TestParseExternalShareLinks(t *testing.T) {
	links := externalShareFixtures(t)
	nodes, err := ParseExternalLinks("\ufeff# endpoints\r\n\r\n" + strings.Join(links, "\r\n"))
	if err != nil || len(nodes) != len(links) {
		t.Fatalf("parse %d links, %v", len(nodes), err)
	}
	want := []string{db.VLESSReality, db.VLESS, db.VLESS, db.VLESS, db.Hysteria2, db.Hysteria2, db.Trojan,
		db.ShadowsocksAEAD, db.ShadowsocksAEAD, db.Shadowsocks, db.SOCKS5, db.HTTPProxy, db.HTTPProxy, db.Hysteria2}
	for i, node := range nodes {
		if node.Protocol != want[i] || node.Role != "landing" || !node.Enabled || node.Server == "" || node.Port == 0 {
			t.Errorf("link %d parsed as %+v", i, node)
		}
	}
	options := func(i int) ExternalParameters {
		p, err := ExternalOptions(nodes[i])
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := options(0); nodes[0].Name != "Reality front" || p.PublicKey == "" || p.ShortID == "" || p.Flow != "xtls-rprx-vision" || p.Fingerprint != "firefox" {
		t.Errorf("Reality parameters: %+v", p)
	}
	if p := options(1); !p.TLS || p.Network != "ws" || p.ServerName != "origin.example.org" || p.WSHeaders["Host"] != "cdn.example.org" ||
		p.WSPath != "/socket" || p.WSEarlyData != 2048 || p.WSEarlyHeader != "Sec-WebSocket-Protocol" || !slices.Equal(p.ALPN, []string{"http/1.1"}) {
		t.Errorf("WebSocket TLS parameters: %+v", p)
	}
	if p := options(2); p.Network != "grpc" || p.GRPCService != "Service" || !slices.Equal(p.ALPN, []string{"h2"}) {
		t.Errorf("gRPC parameters: %+v", p)
	}
	if p := options(4); !p.Insecure || p.Password != "user:pass" || p.Obfs != "salamander" || p.ObfsPassword != "salt+key" {
		t.Errorf("Hysteria2 parameters: %+v", p)
	}
	if p := options(6); p.Password != "t@p:+" || !p.TLS {
		t.Errorf("Trojan parameters: %+v", p)
	}
	if p := options(7); p.Password != "pass:@/word" || p.Method != "chacha20-ietf-poly1305" {
		t.Errorf("SIP002 parameters: %+v", p)
	}
	if p := options(8); nodes[8].Server != "2001:db8::12" || p.Password != "complex:password" {
		t.Errorf("legacy SS parameters: %+v", p)
	}
	if p := options(10); p.Username != "my-user" || p.Password != "secret!" || nodes[10].Server != "2001:db8::10" {
		t.Errorf("SOCKS parameters: %+v", p)
	}
	if p := options(12); !p.TLS || !p.Insecure || nodes[12].Port != 443 {
		t.Errorf("HTTPS parameters: %+v", p)
	}
	if p := options(13); p.Obfs != "gecko" || p.ObfsPassword != "gecko-key" || p.ObfsMinSize != 800 || p.ObfsMaxSize != 1000 {
		t.Errorf("Gecko parameters: %+v", p)
	}
	for _, invalid := range []string{"file:///tmp/password", "hy2://pass@localhost:0", "ss://not-base64", "vless://bad@server:443", "http://[::1]:65536"} {
		if _, err := ParseExternalLinks(links[0] + "\n" + invalid); err == nil || !strings.HasPrefix(err.Error(), "line 2:") {
			t.Errorf("invalid second line was not identified: %v", err)
		}
	}
}

func TestParseExternalSubscriptions(t *testing.T) {
	const feed = `mixed-port: 7890
proxies:
  - name: Websocket
    type: vless
    server: ws.example.org
    port: "443"
    uuid: ` + externalUUID + `
    tls: true
    servername: origin.example.org
    client-fingerprint: safari
    network: ws
    ws-opts: {path: /path, headers: {Host: cdn.example.org}, max-early-data: 1024}
  - { name: "Hysteria", type: hysteria2, server: hy.example.org, port: 443, password: pw, obfs: salamander, obfs-password: 123, skip-cert-verify: true }
  - { name: "SS", type: ss, server: ss.example.org, port: 8388, cipher: aes-128-gcm, password: secret, plugin: obfs, plugin-opts: {mode: http, host: cdn.example.org} }
  - { name: "HTTP", type: http, server: "2001:db8::ff", port: 443, tls: true, sni: http.example.org }
  - { name: "Trojan", type: trojan, server: tr.example.org, port: 443, password: secret, network: grpc, grpc-opts: {grpc-service-name: Tunnel} }
  - { name: "SOCKS", type: socks5, server: so.example.org, port: 1080, username: user, password: pass, udp: false }
  - { name: "Unsupported", type: vmess, server: vm.example.org, port: 443 }
`
	for _, format := range []string{"auto", "clash"} {
		nodes, err := ParseExternalSubscription([]byte(feed), format)
		if err != nil || len(nodes) != 6 {
			t.Fatalf("%s: %v, nodes: %d", format, err, len(nodes))
		}
		var p ExternalParameters
		for i, verify := range []func(ExternalParameters) bool{
			func(p ExternalParameters) bool {
				return p.TLS && p.ServerName == "origin.example.org" && p.WSHeaders["Host"] == "cdn.example.org" && p.WSEarlyData == 1024 && p.Fingerprint == "safari"
			},
			func(p ExternalParameters) bool { return p.TLS && p.Insecure && p.ObfsPassword == "123" },
			func(p ExternalParameters) bool { return p.Plugin == "obfs-local" && p.PluginOptions["mode"] == "http" },
			func(p ExternalParameters) bool { return p.TLS && p.ServerName == "http.example.org" },
			func(p ExternalParameters) bool { return p.TLS && p.Network == "grpc" && p.GRPCService == "Tunnel" },
			func(p ExternalParameters) bool { return p.Username == "user" && p.UDP != nil && !*p.UDP },
		} {
			p, err = ExternalOptions(nodes[i])
			if err != nil || !verify(p) {
				t.Errorf("YAML proxy %d did not preserve its options: %+v, %v", i, p, err)
			}
		}
	}
	text := strings.Join(externalShareFixtures(t), "\n") + "\nvmess://unsupported"
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding} {
		encoded := enc.EncodeToString([]byte(text))
		wrapped := encoded[:50] + "\r\n" + encoded[50:]
		nodes, err := ParseExternalSubscription([]byte(wrapped), "auto")
		if err != nil || len(nodes) != 14 {
			t.Fatalf("Base64 subscription: nodes=%d, %v", len(nodes), err)
		}
	}
	for _, invalid := range []string{"<html>login</html>", "proxies: true", "proxies: [{type: unsupported}]", "proxies: [{type: ss}]"} {
		if _, err := ParseExternalSubscription([]byte(invalid), "auto"); err == nil {
			t.Errorf("accepted invalid feed %q", invalid)
		}
	}
	if nodes, err := ParseExternalSubscription([]byte("proxies: []"), "auto"); err != nil || len(nodes) != 0 {
		t.Fatalf("empty Clash subscription: %v, %v", nodes, err)
	}
}

func TestCompileExternalRelayNode(t *testing.T) {
	fields, err := ParseExternalLinks(strings.Join(externalShareFixtures(t), "\n"))
	if err != nil {
		t.Fatal(err)
	}
	local := generatedInbounds(t)[0]
	for i, node := range fields {
		t.Run(node.Name, func(t *testing.T) {
			remote := db.ExternalNode{ID: "external", ExternalNodeFields: node}
			relay := db.Route{ID: "singbox", RouteFields: db.RouteFields{Name: "Relay", Mode: db.RelaySingbox, EntryNodeID: local.NodeID,
				EntryInboundID: local.ID, LandingType: db.External, LandingExternalID: remote.ID, Enabled: true}}
			realm := db.Route{ID: "realm", RouteFields: relay.RouteFields}
			realm.Mode, realm.EntryInboundID, realm.EntryListenPort = db.RelayRealm, "", 40443
			config, err := CompileNode(local.NodeID, []db.Inbound{local}, []db.Route{relay, realm},
				map[string]db.RouteLanding{remote.ID: {External: &remote}})
			if err != nil {
				t.Fatal(err)
			}
			var singbox singboxConfig
			if err := json.Unmarshal(config.SingboxConfig, &singbox); err != nil {
				t.Fatal(err)
			}
			want := []string{"vless", "vless", "vless", "vless", "hysteria2", "hysteria2", "trojan", "shadowsocks",
				"shadowsocks", "shadowsocks", "socks", "http", "http", "hysteria2"}[i]
			endpoint := externalEndpoint(remote).address()
			if len(singbox.Outbounds) != 2 || singbox.Outbounds[1].Type != want || singbox.Outbounds[1].Server != node.Server ||
				singbox.Outbounds[1].ServerPort != node.Port || singbox.Route.Rules[0].Outbound != "relay-singbox" ||
				config.PingTargets[relay.ID] != endpoint || config.PingTargets[realm.ID] != endpoint ||
				!strings.Contains(config.RealmConfig, "remote = "+strconv.Quote(endpoint)) {
				t.Fatalf("incomplete relay: %s\n%+v", config.SingboxConfig, config)
			}
			if i == 4 && (!strings.Contains(config.RealmConfig, "no_tcp = true") ||
				config.PingProtocols[realm.ID] != proto.PingProtocolQUICObfsPrefix+"salamander:salt+key") {
				t.Fatalf("obfuscated UDP relay = %+v", config)
			}
			if binary := os.Getenv("PULSERELAY_TEST_SINGBOX"); binary != "" {
				path := filepath.Join(t.TempDir(), "config.json")
				if err := os.WriteFile(path, config.SingboxConfig, 0o600); err != nil {
					t.Fatal(err)
				}
				if output, err := exec.CommandContext(t.Context(), binary, "check", "-c", path).CombinedOutput(); err != nil {
					t.Fatalf("sing-box check: %v\n%s", err, output)
				}
			}
		})
	}
}

func TestMixedExternalSubscription(t *testing.T) {
	managed := generatedInbounds(t)[0]
	line := db.Node{ID: "line", PublicIPv4: "198.51.100.7"}
	managed.NodeID = line.ID
	fields, err := ParseExternalLinks(strings.Join(externalShareFixtures(t), "\n"))
	if err != nil {
		t.Fatal(err)
	}
	front := db.ExternalNode{ID: "front", ExternalNodeFields: fields[10]}
	landing := db.ExternalNode{ID: "landing", ExternalNodeFields: fields[1]}
	route := func(id, mode string, externalEntry, externalLanding bool) db.Route {
		r := db.Route{ID: id, RouteFields: db.RouteFields{Name: id, Mode: mode, Enabled: true}}
		if externalEntry {
			r.EntryType, r.EntryExternalID = db.External, front.ID
		} else {
			r.EntryNodeID, r.EntryInboundID = line.ID, managed.ID
		}
		if externalLanding {
			r.LandingType, r.LandingExternalID = db.External, landing.ID
		} else {
			r.LandingNodeID, r.LandingInboundID = line.ID, managed.ID
		}
		if mode == db.RelayRealm {
			r.EntryInboundID, r.EntryListenPort = "", 30443
		}
		return r
	}
	inputs := db.SubscriptionInputs{
		Nodes: map[string]db.Node{line.ID: line}, Inbounds: map[string]db.Inbound{managed.ID: managed},
		ExternalNodes: map[string]db.ExternalNode{front.ID: front, landing.ID: landing},
		Routes: []db.Route{
			route("Outside in", db.ClientChain, true, false),
			route("Inside out", db.ClientChain, false, true),
			route("Outside chain", db.ClientChain, true, true),
			route("SOCKS direct", db.Direct, true, false),
			route("Realm external", db.RelayRealm, false, true),
			route("Sing-box external", db.RelaySingbox, false, true),
		},
	}
	direct := inputs.Routes[3]
	direct.ID, direct.Name, direct.EntryExternalID = "direct", "VLESS direct", landing.ID
	inputs.Routes = append(inputs.Routes, direct)
	body, err := CompileClashSubscription(inputs, ClashBasicRules)
	if err != nil {
		t.Fatal(err)
	}
	var clash clashSubscription
	if err := yaml.Unmarshal(body, &clash); err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]map[string]any)
	for _, p := range clash.Proxies {
		byName[p["name"].(string)] = p
	}
	if len(byName) != 9 || byName["Outside in"]["server"] != line.PublicIPv4 ||
		byName["Outside chain"]["dialer-proxy"] != byName["Outside in"]["dialer-proxy"] ||
		byName["Outside in · 线路"]["type"] != "socks5" || byName["Outside in · 线路"]["username"] != "my-user" ||
		byName["Inside out · 线路"]["server"] != line.PublicIPv4 || byName["Inside out"]["dialer-proxy"] != "Inside out · 线路" ||
		byName["Realm external"]["server"] != line.PublicIPv4 || byName["Realm external"]["port"] != 30443 ||
		byName["VLESS direct"]["network"] != "ws" {
		t.Fatalf("mixed Clash subscription:\n%s", body)
	}
	encoded, meta, err := CompileURISubscription(inputs)
	if err != nil || meta.SkippedCount != 4 {
		t.Fatalf("URI skipped = %d, %v", meta.SkippedCount, err)
	}
	parsed, err := ParseExternalSubscription(encoded, "v2ray")
	if err != nil || len(parsed) != 3 || parsed[0].Server != line.PublicIPv4 || parsed[0].Port != 30443 ||
		parsed[1].Protocol != managed.Protocol || parsed[2].Server != landing.Server {
		t.Fatalf("mixed URI subscription: %+v, %v", parsed, err)
	}
	if p, err := ExternalOptions(parsed[2]); err != nil || p.WSPath != "/socket" || p.WSHeaders["Host"] != "cdn.example.org" {
		t.Fatalf("URI proxy lost transport options: %+v, %v", p, err)
	}
	front.Enabled = false
	inputs.ExternalNodes[front.ID] = front
	preview := PreviewSubscription(inputs)
	if len(preview) != 4 {
		t.Fatalf("disabled external entry still published: %+v", preview)
	}
}
