package compiler

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"pulse-relay/internal/db"
)

func TestCompileSubscriptionModesAndProtocols(t *testing.T) {
	entryInbounds, landingInbounds := generatedInbounds(t), generatedInbounds(t)
	type formatCheck struct{ clash, scheme string }
	protocols := []formatCheck{{"vless", "vless"}, {"hysteria2", "hysteria2"}, {"ss", "ss"}, {"trojan", "trojan"}}
	const name = "线路 + #1"
	for index, protocol := range protocols {
		entry, landing := entryInbounds[index], landingInbounds[index]
		landing.ID, landing.NodeID, landing.ListenPort = "landing-"+landing.ID, "landing", 24443+index
		entry = subscriptionTestCredentials(t, entry, "entry")
		landing = subscriptionTestCredentials(t, landing, "landing")

		for _, mode := range []string{db.Direct, db.RelayRealm, db.RelaySingbox, db.ClientChain} {
			t.Run(mode+"/"+protocol.scheme, func(t *testing.T) {
				fields := db.RouteFields{Name: name, Mode: mode, EntryNodeID: entry.NodeID, EntryInboundID: entry.ID, Enabled: true}
				if mode != db.Direct {
					fields.LandingNodeID, fields.LandingInboundID = landing.NodeID, landing.ID
				}
				if mode == db.RelayRealm {
					fields.EntryInboundID, fields.EntryListenPort = "", 30443
				}
				inputs := db.SubscriptionInputs{
					Routes: []db.Route{{ID: "route", RouteFields: fields}},
					Nodes: map[string]db.Node{
						entry.NodeID:   {NodeFields: db.NodeFields{OverrideHost: "[2001:db8::10]"}, PublicIPv4: "192.0.2.10"},
						landing.NodeID: {PublicIPv4: "192.0.2.20", PublicIPv6: "2001:db8::20"},
					},
					Inbounds: map[string]db.Inbound{entry.ID: entry, landing.ID: landing},
				}
				want := entry
				host, port := "2001:db8::10", entry.ListenPort
				if mode == db.RelayRealm {
					want, port = landing, 30443
				}
				if mode == db.ClientChain {
					want, host, port = landing, "192.0.2.20", landing.ListenPort
				}

				config := readClashSubscription(t, inputs)
				proxies := config.Proxies
				if mode == db.ClientChain {
					if len(proxies) != 2 || proxies[1]["dialer-proxy"] != proxies[0]["name"] {
						t.Fatalf("chain proxies = %+v", proxies)
					}
					checkClashProxy(t, proxies[0], protocol.clash, "2001:db8::10", entry.ListenPort, entry)
					proxies = proxies[1:]
				}
				if len(proxies) != 1 || proxies[0]["name"] != name {
					t.Fatalf("published proxies = %+v", proxies)
				}
				checkClashProxy(t, proxies[0], protocol.clash, host, port, want)
				if len(config.Groups) != 2 || config.Groups[0].Type != "select" || config.Groups[1].Type != "url-test" ||
					!slices.Equal(config.Groups[1].Proxies, []string{name}) || config.Groups[1].URL == "" ||
					!slices.Contains(config.Rules, "MATCH,"+config.Groups[0].Name) {
					t.Fatalf("unexpected profile groups or rules: %v %v", config.Groups, config.Rules)
				}
				preview := PreviewSubscription(inputs)
				if len(preview) != 1 || preview[0].Name != name || preview[0].Mode != mode || preview[0].Protocol != want.Protocol {
					t.Fatalf("preview = %+v", preview)
				}
				uri, meta, err := CompileURISubscription(inputs)
				if err != nil {
					t.Fatal(err)
				}
				if mode == db.ClientChain || want.Protocol == db.Hysteria2 || want.Protocol == db.Trojan {
					if meta.SkippedCount != 1 || len(uri) != 0 {
						t.Fatalf("URI export did not skip a chain or self-signed endpoint: %q, %+v", uri, meta)
					}
					return
				}
				if meta.SkippedCount != 0 {
					t.Fatalf("unexpected skipped count: %+v", meta)
				}
				decoded, err := base64.StdEncoding.DecodeString(string(uri))
				if err != nil {
					t.Fatal(err)
				}
				link, err := url.Parse(string(decoded))
				if err != nil {
					t.Fatal(err)
				}
				if link.Scheme != protocol.scheme || link.Host != "[2001:db8::10]:"+strconv.Itoa(port) || link.Fragment != name ||
					!strings.HasSuffix(string(decoded), "#%E7%BA%BF%E8%B7%AF%20%2B%20%231") ||
					strings.ContainsAny(string(decoded), "+ \n") {
					t.Fatalf("unexpected share link: %s", decoded)
				}
				checkShareLink(t, link, want)
			})
		}
	}
}

func TestClashSubscriptionDeduplicatesDialersAndDisambiguatesNames(t *testing.T) {
	entry := generatedInbounds(t)[0]
	other := entry
	other.ID, other.NodeID = "other", "other-host"
	landing := entry
	landing.ID, landing.NodeID = "landing", "landing-host"
	fields := db.RouteFields{Name: "主线路", Enabled: true, Mode: db.ClientChain,
		EntryNodeID: entry.NodeID, EntryInboundID: entry.ID, LandingNodeID: landing.NodeID, LandingInboundID: landing.ID}
	shared := fields
	unique := fields
	unique.EntryNodeID, unique.EntryInboundID = other.NodeID, other.ID
	direct := db.RouteFields{Name: "主线路 · 线路", Enabled: true, Mode: db.Direct, EntryNodeID: landing.NodeID, EntryInboundID: landing.ID}
	reserved := direct
	reserved.Name = "DIRECT"
	disabled := fields
	disabled.Name, disabled.Enabled = "disabled", false
	unreachable := fields
	unreachable.Name, unreachable.EntryNodeID = "unreachable", "missing"
	badEntry := entry
	badEntry.ID, badEntry.Enabled = "disabled-inbound", false
	bad := fields
	bad.Name, bad.EntryInboundID = "disabled-inbound", badEntry.ID
	inputs := db.SubscriptionInputs{
		Routes: []db.Route{
			{RouteFields: fields}, {RouteFields: shared}, {RouteFields: unique},
			{RouteFields: direct}, {RouteFields: reserved}, {RouteFields: disabled}, {RouteFields: unreachable}, {RouteFields: bad},
		},
		Nodes: map[string]db.Node{
			entry.NodeID: {PublicIPv6: "2001:db8::1"}, other.NodeID: {PublicIPv4: "192.0.2.2"}, landing.NodeID: {PublicIPv4: "192.0.2.3"},
		},
		Inbounds: map[string]db.Inbound{entry.ID: entry, other.ID: other, landing.ID: landing, badEntry.ID: badEntry},
	}
	config := readClashSubscription(t, inputs)
	byName := map[string]map[string]any{}
	for _, proxy := range config.Proxies {
		name := proxy["name"].(string)
		if _, exists := byName[name]; exists {
			t.Fatalf("duplicate proxy %q", name)
		}
		byName[name] = proxy
	}
	if len(byName) != 7 || byName["主线路 · 线路"]["server"] != "192.0.2.3" || byName["DIRECT (2)"] == nil {
		t.Fatalf("primary names were not preserved or disambiguated: %+v", byName)
	}
	first := byName["主线路"]["dialer-proxy"].(string)
	second := byName["主线路 (2)"]["dialer-proxy"].(string)
	third := byName["主线路 (3)"]["dialer-proxy"].(string)
	if first != second || third == first || byName[first]["server"] != "2001:db8::1" || byName[third]["server"] != "192.0.2.2" {
		t.Fatalf("dialer references are inconsistent: %+v", byName)
	}
	data, meta, err := CompileURISubscription(inputs)
	if err != nil || meta.SkippedCount != 3 {
		t.Fatalf("URI metadata = %+v, %v", meta, err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(data))
	if err != nil || len(bytes.Split(decoded, []byte("\n"))) != 2 {
		t.Fatalf("expected two single-hop links, got %s (%v)", decoded, err)
	}

	empty := readClashSubscription(t, db.SubscriptionInputs{})
	if len(empty.Proxies) != 0 || len(empty.Groups) != 1 || !slices.Equal(empty.Groups[0].Proxies, []string{"DIRECT"}) {
		t.Fatalf("empty profile has invalid groups: %+v", empty)
	}
}

func readClashSubscription(t *testing.T, inputs db.SubscriptionInputs) clashSubscription {
	t.Helper()
	data, err := CompileClashSubscription(inputs, ClashBasicRules)
	if err != nil {
		t.Fatal(err)
	}
	var config clashSubscription
	if err := yaml.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("PRIVATE KEY")) || bytes.Contains(data, []byte("private-key:")) {
		t.Fatal("subscription leaked private key")
	}
	return config
}

func subscriptionTestCredentials(t *testing.T, inbound db.Inbound, side string) db.Inbound {
	t.Helper()
	params := subscriptionTestParameters(t, inbound)
	switch inbound.Protocol {
	case db.VLESSReality:
		params.ShortID = "00123456"
	case db.Hysteria2, db.Trojan:
		params.Password = side + ":+/@% #节点"
	case db.Shadowsocks:
		keyByte := byte(0xff)
		if side == "landing" {
			keyByte = 0xfb
		}
		params.Password = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{keyByte}, 16))
	}
	var err error
	inbound.ConfigJSON, err = json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	return inbound
}

func subscriptionTestParameters(t *testing.T, inbound db.Inbound) Parameters {
	t.Helper()
	var params Parameters
	if err := json.Unmarshal(inbound.ConfigJSON, &params); err != nil {
		t.Fatal(err)
	}
	return params
}

func checkClashProxy(t *testing.T, proxy map[string]any, kind, host string, port int, inbound db.Inbound) {
	t.Helper()
	params := subscriptionTestParameters(t, inbound)
	if proxy["type"] != kind || proxy["server"] != host || proxy["port"] != port || proxy["udp"] != true {
		t.Fatalf("Clash proxy endpoint = %+v", proxy)
	}
	switch inbound.Protocol {
	case db.VLESSReality:
		reality, ok := proxy["reality-opts"].(map[string]any)
		if !ok || reality["public-key"] != params.PublicKey || reality["short-id"] != params.ShortID ||
			proxy["uuid"] != params.UUID || proxy["flow"] != params.Flow || proxy["servername"] != params.ServerName ||
			proxy["client-fingerprint"] != "chrome" || proxy["tls"] != true || proxy["network"] != "tcp" {
			t.Fatalf("Clash Reality fields = %+v", proxy)
		}
	case db.Hysteria2, db.Trojan:
		block, _ := pem.Decode([]byte(params.Certificate))
		pin := fmt.Sprintf("%x", sha256.Sum256(block.Bytes))
		if proxy["password"] != params.Password || proxy["sni"] != params.ServerName ||
			proxy["skip-cert-verify"] != false || proxy["fingerprint"] != pin {
			t.Fatalf("Clash TLS fields = %+v", proxy)
		}
	case db.Shadowsocks:
		if proxy["cipher"] != params.Method || proxy["password"] != params.Password {
			t.Fatalf("Clash SS-2022 fields = %+v", proxy)
		}
	}
}

func checkShareLink(t *testing.T, link *url.URL, inbound db.Inbound) {
	t.Helper()
	params := subscriptionTestParameters(t, inbound)
	query := link.Query()
	switch inbound.Protocol {
	case db.VLESSReality:
		if link.User.Username() != params.UUID || query.Get("flow") != params.Flow ||
			query.Get("sni") != params.ServerName || query.Get("security") != "reality" ||
			query.Get("pbk") != params.PublicKey || query.Get("sid") != params.ShortID ||
			query.Get("fp") != "chrome" || query.Get("type") != "tcp" || query.Get("encryption") != "none" {
			t.Fatalf("VLESS link = %s", link)
		}
	case db.Hysteria2, db.Trojan:
		if link.User.Username() != params.Password || query.Get("sni") != params.ServerName ||
			query.Has("insecure") || query.Has("allowInsecure") {
			t.Fatalf("TLS share link = %s", link)
		}
		if inbound.Protocol == db.Trojan && query.Get("security") != "tls" {
			t.Fatalf("Trojan share link = %s", link)
		}
	case db.Shadowsocks:
		password, ok := link.User.Password()
		if !ok || link.User.Username() != params.Method || password != params.Password {
			t.Fatalf("non-SIP002 SS-2022 link = %s", link)
		}
	}
}

func TestCASignedManagedTLSUsesNormalVerification(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{Subject: pkix.Name{CommonName: "test CA"}}
	for _, inbound := range generatedInbounds(t) {
		if inbound.Protocol != db.Hysteria2 && inbound.Protocol != db.Trojan {
			continue
		}
		params := subscriptionTestParameters(t, inbound)
		pair, err := tls.X509KeyPair([]byte(params.Certificate), []byte(params.Key))
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pair.Leaf.Subject,
			DNSNames: []string{params.ServerName}, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pair.Leaf.PublicKey, privateKey)
		if err != nil {
			t.Fatal(err)
		}
		params.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		inbound.ConfigJSON, err = json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		endpoint := subscriptionEndpoint{host: "192.0.2.10", port: inbound.ListenPort, inbound: inbound}
		out, err := endpoint.outbound("relay")
		if err != nil || out.TLS == nil || out.TLS.Insecure || len(out.TLS.Certificate) != 0 || !endpoint.supportsURI() {
			t.Fatalf("CA-signed TLS did not use default certificate verification: %+v, %v", out.TLS, err)
		}
		proxy, err := clashProxy("relay", endpoint)
		if err != nil || proxy["fingerprint"] != nil || proxy["skip-cert-verify"] != false {
			t.Fatalf("CA-signed Clash configuration = %+v, %v", proxy, err)
		}
		uri, err := shareLink("relay", endpoint)
		if err != nil {
			t.Fatal(err)
		}
		link, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		checkShareLink(t, link, inbound)
	}
}

func TestDualStackSubscriptionExportsIPv4AndIPv6(t *testing.T) {
	inbound := subscriptionTestCredentials(t, generatedInbounds(t)[0], "dual")
	inbound.ID, inbound.NodeID = "in-dual", "node-dual"
	landing := subscriptionTestCredentials(t, generatedInbounds(t)[0], "landing")
	landing.ID, landing.NodeID = "in-landing", "node-landing"
	inputs := db.SubscriptionInputs{
		Routes: []db.Route{
			{ID: "r-direct", RouteFields: db.RouteFields{Name: "双栈直连", Mode: db.Direct, Enabled: true, EntryNodeID: inbound.NodeID, EntryInboundID: inbound.ID}},
			{ID: "r-realm", RouteFields: db.RouteFields{Name: "双栈转发", Mode: db.RelayRealm, Enabled: true, EntryNodeID: inbound.NodeID, EntryListenPort: 30443, LandingNodeID: landing.NodeID, LandingInboundID: landing.ID}},
			{ID: "r-chain", RouteFields: db.RouteFields{Name: "双栈链式", Mode: db.ClientChain, Enabled: true, EntryNodeID: inbound.NodeID, EntryInboundID: inbound.ID, LandingNodeID: landing.NodeID, LandingInboundID: landing.ID}},
		},
		Nodes: map[string]db.Node{
			inbound.NodeID: {PublicIPv4: "198.51.100.10", PublicIPv6: "2001:db8::10"},
			landing.NodeID: {PublicIPv4: "203.0.113.20"},
		},
		Inbounds: map[string]db.Inbound{inbound.ID: inbound, landing.ID: landing},
	}

	preview := PreviewSubscription(inputs)
	if len(preview) != 6 {
		t.Fatalf("expected 6 preview routes (IPv4 + IPv6 for each route), got %d: %+v", len(preview), preview)
	}
	wantNames := []string{"双栈直连 · IPv4", "双栈直连 · IPv6", "双栈转发 · IPv4", "双栈转发 · IPv6", "双栈链式 · IPv4", "双栈链式 · IPv6"}
	for i, want := range wantNames {
		if preview[i].Name != want {
			t.Fatalf("preview[%d].Name = %q, want %q", i, preview[i].Name, want)
		}
	}

	clash := readClashSubscription(t, inputs)
	byName := map[string]map[string]any{}
	for _, p := range clash.Proxies {
		byName[p["name"].(string)] = p
	}
	if byName["双栈直连 · IPv4"]["server"] != "198.51.100.10" || byName["双栈直连 · IPv6"]["server"] != "2001:db8::10" ||
		byName["双栈转发 · IPv4"]["server"] != "198.51.100.10" || byName["双栈转发 · IPv6"]["server"] != "2001:db8::10" {
		t.Fatalf("unexpected Clash dual-stack servers: %+v", byName)
	}
	d4 := byName["双栈链式 · IPv4"]["dialer-proxy"].(string)
	d6 := byName["双栈链式 · IPv6"]["dialer-proxy"].(string)
	if d4 == d6 || byName[d4]["server"] != "198.51.100.10" || byName[d6]["server"] != "2001:db8::10" {
		t.Fatalf("unexpected ClientChain dialer-proxy servers: d4=%q(%v) d6=%q(%v)", d4, byName[d4], d6, byName[d6])
	}

	uriBytes, meta, err := CompileURISubscription(inputs)
	if err != nil || meta.SkippedCount != 2 {
		t.Fatalf("unexpected URI result: err=%v meta=%+v", err, meta)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(uriBytes))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(decoded)), "\n")
	if len(lines) != 4 || !strings.Contains(lines[0], "@198.51.100.10:") || !strings.Contains(lines[1], "@[2001:db8::10]:") ||
		!strings.Contains(lines[2], "@198.51.100.10:30443") || !strings.Contains(lines[3], "@[2001:db8::10]:30443") {
		t.Fatalf("unexpected dual-stack share links: %v", lines)
	}

	exported, err := CompileRouteExport(inputs, "r-direct")
	if err != nil || len(exported.Links) != 2 || !strings.Contains(exported.Links[0].URI, "@198.51.100.10:") ||
		!strings.Contains(exported.Links[1].URI, "@[2001:db8::10]:") || !strings.Contains(exported.Clash, "双栈直连 · IPv6") {
		t.Fatalf("unexpected single-route export: %+v, err=%v", exported, err)
	}
	if _, err := CompileRouteExport(inputs, "missing"); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing route, got %v", err)
	}
}
