package compiler

import (
	"bytes"
	"encoding/json"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"pulse-relay/internal/db"
	"pulse-relay/internal/proto"
)

func TestCompileRelayNode(t *testing.T) {
	local, routes, landings := relayFixture(t)
	config, err := CompileNode(local[0].NodeID, local, routes, landings)
	if err != nil {
		t.Fatal(err)
	}
	var singbox singboxConfig
	if err := json.Unmarshal(config.SingboxConfig, &singbox); err != nil {
		t.Fatal(err)
	}
	if len(singbox.Inbounds) != 5 || len(singbox.Outbounds) != 5 ||
		singbox.Outbounds[0].Tag != "direct" || singbox.Route.Final != "direct" || len(singbox.Route.Rules) != 4 {
		t.Fatalf("unexpected dual-role config: %s", config.SingboxConfig)
	}
	for i, want := range []string{"vless", "hysteria2", "shadowsocks", "trojan"} {
		route := routes[i]
		out := singbox.Outbounds[i+1]
		rule := singbox.Route.Rules[i]
		landing := landings[route.LandingInboundID]
		host := ConnectionHost(landing.Node)
		remote := net.JoinHostPort(host, strconv.Itoa(landing.Inbound.ListenPort))
		if out.Type != want || out.Server != host || out.ServerPort != landing.Inbound.ListenPort ||
			!slices.Equal(rule.Inbound, []string{local[i].ID}) || rule.Outbound != out.Tag || rule.Action != "route" ||
			config.PingTargets[route.ID] != remote {
			t.Errorf("outbound and route for %s: %+v, %+v, target %q", want, out, rule, config.PingTargets[route.ID])
		}
		var p Parameters
		if err := json.Unmarshal(landing.Inbound.ConfigJSON, &p); err != nil {
			t.Fatal(err)
		}
		switch want {
		case "vless":
			if out.UUID != p.UUID || out.Flow != p.Flow || out.TLS == nil || !out.TLS.Enabled ||
				!out.TLS.UTLS.Enabled || out.TLS.Reality.PublicKey != p.PublicKey || out.TLS.Reality.ShortID != p.ShortID ||
				out.TLS.ServerName != p.ServerName || out.DomainResolver != "local" || singbox.DNS == nil {
				t.Fatal("incorrect Reality client fields or DNS resolver")
			}
		case "hysteria2", "trojan":
			if out.Password != p.Password || out.TLS == nil || out.TLS.Insecure || out.TLS.ServerName != p.ServerName ||
				!slices.Equal(out.TLS.Certificate, pemLines(p.Certificate)) {
				t.Fatalf("incorrect self-signed TLS client fields for %s", want)
			}
		case "shadowsocks":
			if out.Password != p.Password || out.Method != p.Method || out.TLS != nil {
				t.Fatal("incorrect SS-2022 client fields")
			}
		}
	}
	if bytes.Contains(config.SingboxConfig, []byte(`"tag":"relay-realm"`)) ||
		bytes.Contains(config.SingboxConfig, []byte(`"tag":"relay-chain"`)) ||
		bytes.Contains(config.SingboxConfig, []byte(`"tag":"relay-direct"`)) {
		t.Fatal("non-sing-box routes configured an outbound")
	}
	const realm = "[[endpoints]]\nlisten = \"[::]:40443\"\nremote = \"[2001:db8::2]:18444\"\n" +
		"[endpoints.network]\nuse_udp = true\nno_tcp = true\n\n" +
		"[[endpoints]]\nlisten = \"[::]:40444\"\nremote = \"198.51.100.3:18445\"\n[endpoints.network]\nuse_udp = true\n"
	if config.RealmConfig != realm {
		t.Fatalf("realm config = %q\nwant %q", config.RealmConfig, realm)
	}
	if len(config.PingTargets) != 7 || config.PingTargets["chain"] != "relay.example.test:18443" ||
		config.PingTargets["realm"] != "[2001:db8::2]:18444" ||
		config.PingProtocols["realm"] != proto.PingProtocolQUIC || config.PingProtocols[routes[1].ID] != proto.PingProtocolQUIC {
		t.Fatalf("unexpected ping targets: %+v (%+v)", config.PingTargets, config.PingProtocols)
	}

	disabled := landings[routes[0].LandingInboundID]
	disabled.Inbound.Enabled = false
	landings[routes[0].LandingInboundID] = disabled
	recompiled, err := CompileNode(local[0].NodeID, local, routes, landings)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(recompiled.SingboxConfig, []byte(`"action":"reject"`)) ||
		bytes.Contains(recompiled.SingboxConfig, []byte(`"tag":"relay-`+routes[0].ID+`"`)) ||
		recompiled.PingTargets[routes[0].ID] != "" || recompiled.PingTargets["chain"] != "" {
		t.Fatalf("unavailable landing didn't remove its outbound and probe: %+v", recompiled)
	}
}

func TestRealityOutboundDerivesPublicKey(t *testing.T) {
	inbound := generatedInbounds(t)[0]
	var parameters Parameters
	if err := json.Unmarshal(inbound.ConfigJSON, &parameters); err != nil {
		t.Fatal(err)
	}
	publicKey := parameters.PublicKey
	parameters.PublicKey = ""
	raw, err := json.Marshal(parameters)
	if err != nil {
		t.Fatal(err)
	}
	inbound.ConfigJSON = raw
	outbound, err := landingOutbound("relay", "127.0.0.1", inbound)
	if err != nil || outbound.TLS.Reality.PublicKey != publicKey {
		t.Fatalf("outbound did not derive the expected public key: %v", err)
	}
}

func TestCompiledRelayNodeWithSingbox(t *testing.T) {
	binary := os.Getenv("PULSERELAY_TEST_SINGBOX")
	if binary == "" {
		t.Skip("set PULSERELAY_TEST_SINGBOX to check with a real binary")
	}
	local, routes, landings := relayFixture(t)
	unavailable := maps.Clone(landings)
	landingID := routes[0].LandingInboundID
	landing := unavailable[landingID]
	landing.Node = db.Node{}
	unavailable[landingID] = landing
	for _, test := range []struct {
		name     string
		routes   []db.Route
		landings map[string]db.RouteLanding
	}{
		{"all outbounds", routes, landings},
		{"unavailable landing", routes, unavailable},
		{"client chain and direct only", routes[6:8], landings},
	} {
		t.Run(test.name, func(t *testing.T) {
			config, err := CompileNode(local[0].NodeID, local, test.routes, test.landings)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, config.SingboxConfig, 0o600); err != nil {
				t.Fatal(err)
			}
			if output, err := exec.CommandContext(t.Context(), binary, "check", "-c", path).CombinedOutput(); err != nil {
				t.Fatalf("sing-box check: %v\n%s", err, output)
			}
		})
	}
}

func relayFixture(t *testing.T) ([]db.Inbound, []db.Route, map[string]db.RouteLanding) {
	t.Helper()
	local := generatedInbounds(t)
	landingInbounds := generatedInbounds(t)
	landings := make(map[string]db.RouteLanding)
	var routes []db.Route
	for i, host := range []db.Node{
		{NodeFields: db.NodeFields{OverrideHost: "relay.example.test"}, PublicIPv4: "198.51.100.1"},
		{NodeFields: db.NodeFields{OverrideHost: "[2001:db8::2]"}},
		{PublicIPv4: "198.51.100.3", PublicIPv6: "2001:db8::3"},
		{PublicIPv6: "2001:db8::4"},
	} {
		inbound := landingInbounds[i]
		inbound.ID += "-landing"
		inbound.NodeID = "landing-" + strconv.Itoa(i)
		host.ID = inbound.NodeID
		landings[inbound.ID] = db.RouteLanding{Node: host, Inbound: inbound}
		routes = append(routes, db.Route{ID: strconv.Itoa(i + 1),
			RouteFields: db.RouteFields{Name: inbound.Name, Mode: db.RelaySingbox, Enabled: true,
				EntryNodeID: local[i].NodeID, EntryInboundID: local[i].ID,
				LandingNodeID: host.ID, LandingInboundID: inbound.ID}})
	}
	direct := local[3]
	direct.ID, direct.ListenPort = "direct-inbound", 28443
	local = append(local, direct)

	realm := routes[1]
	realm.ID, realm.Mode, realm.EntryInboundID, realm.EntryListenPort = "realm", db.RelayRealm, "", 40443
	realmSS := routes[2]
	realmSS.ID, realmSS.Mode, realmSS.EntryInboundID, realmSS.EntryListenPort = "realm-ss", db.RelayRealm, "", 40444
	chain := routes[0]
	chain.ID, chain.Mode, chain.EntryInboundID = "chain", db.ClientChain, direct.ID
	directRoute := db.Route{ID: "direct", RouteFields: db.RouteFields{Mode: db.Direct, Enabled: true,
		EntryNodeID: direct.NodeID, EntryInboundID: direct.ID}}
	disabled := realm
	disabled.ID, disabled.Enabled = "disabled", false
	otherEntry := realm
	otherEntry.ID, otherEntry.EntryNodeID = "other", "other-entry"
	routes = append(routes, realm, realmSS, chain, directRoute, disabled, otherEntry)
	return local, routes, landings
}
