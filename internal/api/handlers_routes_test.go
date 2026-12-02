package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"pulse-relay/internal/agent"
	"pulse-relay/internal/compiler"
	"pulse-relay/internal/db"
	"pulse-relay/internal/hub"
	"pulse-relay/internal/proto"
)

func TestRoutesAPIRepushesAffectedAgents(t *testing.T) {
	panel, store, _ := startTestServer(t)
	session := loginCookie(t, panel)
	line, first := createRouteNode(t, store, "Line", 3443)
	other, second := createRouteNode(t, store, "Other line", 4443)
	landing, endpoint := createRouteNode(t, store, "Landing", 8443)
	remote, _ := connectRouteAgent(t, panel, landing, "192.0.2.10")
	entry, baseline := connectRouteAgent(t, panel, line, "192.0.2.20")
	otherEntry, otherBaseline := connectRouteAgent(t, panel, other, "192.0.2.30")

	const routesPath = "/api/routes"
	doRequest(t, panel, "GET", routesPath, "", nil, 401).Body.Close()
	doRequest(t, panel, "POST", routesPath, "{}", nil, 401).Body.Close()
	realm := db.RouteFields{Name: "Realm", Mode: db.RelayRealm, EntryNodeID: line.ID, EntryListenPort: first.ListenPort,
		LandingNodeID: landing.ID, LandingInboundID: endpoint.ID, Enabled: true}
	doRequest(t, panel, "POST", routesPath, jsonBody(t, realm), session, 409).Body.Close()
	relay := db.RouteFields{Name: "Relay", Mode: db.RelaySingbox, EntryNodeID: line.ID, EntryInboundID: first.ID,
		LandingNodeID: landing.ID, LandingInboundID: endpoint.ID, Enabled: true}
	invalid := relay
	invalid.LandingInboundID = second.ID
	doRequest(t, panel, "POST", routesPath, jsonBody(t, invalid), session, 400).Body.Close()

	route := decodeBody[db.Route](t, doRequest(t, panel, "POST", routesPath, jsonBody(t, relay), session, 201))
	path := routesPath + "/" + route.ID
	afterCreate := readAndAckRouteConfig(t, entry)
	if afterCreate.Version == baseline.Version || afterCreate.PingTargets[route.ID] != "192.0.2.10:8443" ||
		!bytes.Contains(afterCreate.SingboxConfig, []byte(`"server":"192.0.2.10"`)) {
		t.Fatalf("creating relay did not change sing-box and probes: %+v", afterCreate)
	}
	direct := db.RouteFields{Name: "Direct", Mode: db.Direct, EntryNodeID: line.ID, EntryInboundID: first.ID, Enabled: true}
	doRequest(t, panel, "POST", routesPath, jsonBody(t, direct), session, 409).Body.Close()
	topology := decodeBody[[]db.RouteTopology](t, doRequest(t, panel, "GET", routesPath, "", session, 200))
	if len(topology) != 1 || topology[0].ID != route.ID || topology[0].EntryPort != 3443 || topology[0].LandingPort != 8443 {
		t.Fatalf("invalid topology in route list: %+v", topology)
	}

	relay.EntryNodeID, relay.EntryInboundID, relay.Mode = other.ID, second.ID, db.ClientChain
	doRequest(t, panel, "PUT", path, jsonBody(t, relay), session, 200).Body.Close()
	if removed := readAndAckRouteConfig(t, entry); removed.Version != baseline.Version {
		t.Fatal("moving a route did not clear its previous entry")
	}
	chain := readAndAckRouteConfig(t, otherEntry)
	if chain.Version == otherBaseline.Version || !bytes.Equal(chain.SingboxConfig, otherBaseline.SingboxConfig) ||
		chain.RealmConfig != "" || chain.PingTargets[route.ID] != "192.0.2.10:8443" {
		t.Fatal("client-chain move did not change the destination Agent's probe-only version")
	}

	remote.Close()
	_, _ = connectRouteAgent(t, panel, landing, "192.0.2.11")
	onIP := readAndAckRouteConfig(t, otherEntry)
	if onIP.Version == chain.Version || onIP.PingTargets[route.ID] != "192.0.2.11:8443" {
		t.Fatal("landing registration with a changed IP did not update the entry Agent")
	}

	fields := landing.NodeFields
	fields.OverrideHost = "[2001:db8::2]"
	doRequest(t, panel, "PUT", "/api/nodes/"+landing.ID, jsonBody(t, fields), session, 200).Body.Close()
	onHost := readAndAckRouteConfig(t, otherEntry)
	if onHost.Version == onIP.Version || onHost.PingTargets[route.ID] != "[2001:db8::2]:8443" {
		t.Fatal("landing override did not change the entry Agent's probe")
	}
	endpoint.ListenPort = 9443
	doRequest(t, panel, "PUT", "/api/inbounds/"+endpoint.ID, jsonBody(t, endpoint.InboundFields), session, 200).Body.Close()
	onPort := readAndAckRouteConfig(t, otherEntry)
	if onPort.Version == onHost.Version || onPort.PingTargets[route.ID] != "[2001:db8::2]:9443" {
		t.Fatal("landing inbound update did not change the entry Agent's probe")
	}

	relay.Mode, relay.EntryInboundID, relay.EntryListenPort = db.RelayRealm, "", 10800
	doRequest(t, panel, "PUT", path, jsonBody(t, relay), session, 200).Body.Close()
	onRealm := readAndAckRouteConfig(t, otherEntry)
	if onRealm.Version == onPort.Version || !bytes.Equal(onRealm.SingboxConfig, onPort.SingboxConfig) ||
		!strings.Contains(onRealm.RealmConfig, `remote = "[2001:db8::2]:9443"`) ||
		onRealm.PingTargets[route.ID] != onPort.PingTargets[route.ID] {
		t.Fatal("Realm-only update did not change the version and Realm configuration")
	}
	relay.Enabled = false
	doRequest(t, panel, "PUT", path, jsonBody(t, relay), session, 200).Body.Close()
	if stopped := readAndAckRouteConfig(t, otherEntry); stopped.Version != otherBaseline.Version {
		t.Fatal("disabled route left a Realm listener or a probe")
	}
	relay.Enabled = true
	doRequest(t, panel, "PUT", path, jsonBody(t, relay), session, 200).Body.Close()
	if restarted := readAndAckRouteConfig(t, otherEntry); restarted.Version != onRealm.Version {
		t.Fatal("enabled route did not restore the Realm listener and probe")
	}
	doRequest(t, panel, "DELETE", path, "", session, 204).Body.Close()
	if deleted := readAndAckRouteConfig(t, otherEntry); deleted.Version != otherBaseline.Version {
		t.Fatal("route deletion did not clear the Realm config")
	}
	doRequest(t, panel, "DELETE", path, "", session, 404).Body.Close()

	recreated := decodeBody[db.Route](t, doRequest(t, panel, "POST", routesPath, jsonBody(t, relay), session, 201))
	readAndAckRouteConfig(t, otherEntry)
	doRequest(t, panel, "DELETE", "/api/inbounds/"+endpoint.ID, "", session, 204).Body.Close()
	if deleted := readAndAckRouteConfig(t, otherEntry); deleted.Version != otherBaseline.Version {
		t.Fatal("landing inbound deletion did not clear the dependent route config")
	}
	if _, err := store.Route(t.Context(), recreated.ID); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("landing inbound deletion left a route: %v", err)
	}
}

func TestBatchRouteMutation(t *testing.T) {
	panel, store, _ := startTestServer(t)
	session := loginCookie(t, panel)
	ctx := t.Context()
	first, _ := createRouteNode(t, store, "First entry", 3443)
	second, _ := createRouteNode(t, store, "Second entry", 4443)
	landing, inbound := createRouteNode(t, store, "Landing", 8443)
	connectRouteAgent(t, panel, landing, "192.0.2.10")
	agents := make([]*websocket.Conn, 0, 2)
	baselines := make([]string, 0, 2)
	ids := make([]string, 0, 2)
	for _, node := range []db.Node{first, second} {
		conn, baseline := connectRouteAgent(t, panel, node, "192.0.2.20")
		agents = append(agents, conn)
		baselines = append(baselines, baseline.Version)
		fields := db.RouteFields{Name: node.Name, Mode: db.RelayRealm, EntryNodeID: node.ID, EntryListenPort: 10800,
			LandingNodeID: landing.ID, LandingInboundID: inbound.ID, Enabled: true}
		route := decodeBody[db.Route](t, doRequest(t, panel, "POST", "/api/routes", jsonBody(t, fields), session, 201))
		ids = append(ids, route.ID)
		if config := readAndAckRouteConfig(t, conn); !strings.Contains(config.RealmConfig, "192.0.2.10:8443") {
			t.Fatal("missing Realm listener before batch mutation")
		}
	}
	untouched, err := store.CreateRoute(ctx, db.RouteFields{Name: "Untouched", Mode: db.Direct,
		EntryNodeID: landing.ID, EntryInboundID: inbound.ID, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	share, err := store.SaveSubscriptionShare(ctx, "", db.SubscriptionShareFields{Name: "Batch share", Enabled: true,
		RouteIDs: []string{ids[0], ids[1], untouched.ID}})
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.SubscriptionShareToken(ctx, share.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	batch := func(action string, selection []string, cookie *http.Cookie, status int) {
		t.Helper()
		body := jsonBody(t, map[string]any{"action": action, "route_ids": selection})
		doRequest(t, panel, "POST", "/api/routes/batch", body, cookie, status).Body.Close()
	}
	assertShareCount := func(assigned, published int) {
		t.Helper()
		shares, err := store.ListSubscriptionShares(ctx)
		if err != nil || len(shares) != 1 || len(shares[0].RouteIDs) != assigned {
			t.Fatalf("expected %d share assignments, got %+v (%v)", assigned, shares, err)
		}
		inputs, _, err := store.SharedSubscriptionInputs(ctx, token)
		if err != nil || len(inputs.Routes) != published {
			t.Fatalf("expected %d published routes, got %d (%v)", published, len(inputs.Routes), err)
		}
	}
	batch("delete", ids, nil, 401)
	batch("enable", ids, session, 400)
	batch("disable", []string{}, session, 400)
	for _, action := range []string{"disable", "delete"} {
		batch(action, []string{ids[0], "missing"}, session, 404)
		assertShareCount(3, 3)
	}
	batch("disable", []string{ids[0], ids[1], ids[0]}, session, 204)
	assertShareCount(3, 1)
	for i, conn := range agents {
		if config := readAndAckRouteConfig(t, conn); config.Version != baselines[i] || config.RealmConfig != "" {
			t.Fatalf("batch disable left configuration on entry %d", i)
		}
	}
	batch("delete", ids, session, 204)
	assertShareCount(1, 1)
	for _, id := range ids {
		if _, err := store.Route(ctx, id); !errors.Is(err, db.ErrNotFound) {
			t.Fatalf("expected route %s to be deleted, got %v", id, err)
		}
	}
	if _, err := store.Inbound(ctx, inbound.ID); err != nil {
		t.Fatalf("batch delete removed the landing inbound: %v", err)
	}
}

func TestAgentAcknowledgesMissingRealmAndStillProbes(t *testing.T) {
	panel, store, agents := startTestServer(t)
	session := loginCookie(t, panel)
	line, _ := createRouteNode(t, store, "Line", 8443)
	landing, endpoint := createRouteNode(t, store, "Landing", 9443)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	landing.OverrideHost = "127.0.0.1"
	if _, err := store.UpdateNode(t.Context(), landing.ID, landing.NodeFields); err != nil {
		t.Fatal(err)
	}
	endpoint.ListenPort = listener.Addr().(*net.TCPAddr).Port
	if _, err := store.UpdateInbound(t.Context(), endpoint.ID, endpoint.InboundFields); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "mock-sing-box")
	script := "#!/bin/sh\n[ \"$1\" != check ] || exit 0\ntrap 'exit 0' TERM\nwhile :; do sleep 0.05; done\n"
	if err := os.WriteFile(binary, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- agent.Run(ctx, panel.URL, line.Token, "realm-test", true, 0, "", agent.SupervisorOptions{
			StateDir: dir, SingboxBin: binary, RealmBin: filepath.Join(dir, "missing-realm"),
		})
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("agent did not exit")
		}
	}()

	waitFor(t, func() bool { return agents.Snapshots()[line.ID].SyncStatus == hub.SyncSynced })
	configPath := filepath.Join(dir, "config.json")
	initial, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	fields := db.RouteFields{Name: "Realm", Mode: db.RelayRealm, EntryNodeID: line.ID, EntryListenPort: 20843,
		LandingNodeID: landing.ID, LandingInboundID: endpoint.ID, Enabled: true}
	route := decodeBody[db.Route](t, doRequest(t, panel, "POST", "/api/routes", jsonBody(t, fields), session, 201))
	waitFor(t, func() bool {
		snapshot := agents.Snapshots()[line.ID]
		return snapshot.SyncStatus == hub.SyncError && strings.Contains(snapshot.SyncError, "start realm") &&
			strings.Contains(snapshot.SyncError, "missing-realm")
	})
	deadline := time.Now().Add(8 * time.Second)
	for {
		snapshot := agents.Snapshots()[line.ID]
		if snapshot.Metrics != nil && snapshot.Metrics.PingVersion == snapshot.SyncVersion {
			if latency, ok := snapshot.Metrics.Pings[route.ID]; !ok || latency < 0 {
				t.Fatalf("missing measured landing latency: %+v", snapshot.Metrics)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("agent did not report the landing probe after the Realm error")
		}
		time.Sleep(25 * time.Millisecond)
	}
	if current, err := os.Stat(configPath); err != nil || !os.SameFile(current, initial) {
		t.Fatalf("missing Realm binary interrupted the active sing-box config: %v", err)
	}
	doRequest(t, panel, "DELETE", "/api/routes/"+route.ID, "", session, 204).Body.Close()
	waitFor(t, func() bool { return agents.Snapshots()[line.ID].SyncStatus == hub.SyncSynced })
	if _, err := os.Stat(filepath.Join(dir, "realm.toml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("clearing the failed Realm config left its file: %v", err)
	}
}

func createRouteNode(t *testing.T, store *db.Store, name string, port int) (db.Node, db.Inbound) {
	t.Helper()
	node, err := store.CreateNode(t.Context(), db.NodeFields{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	parameters, err := compiler.Generate(db.Shadowsocks, "")
	if err != nil {
		t.Fatal(err)
	}
	fields := db.InboundFields{Name: name, Protocol: db.Shadowsocks, ListenPort: port, Enabled: true,
		ConfigJSON: json.RawMessage(jsonBody(t, parameters))}
	inbound, err := store.CreateInbound(t.Context(), node.ID, fields)
	if err != nil {
		t.Fatal(err)
	}
	return node, inbound
}

func connectRouteAgent(t *testing.T, panel *httptest.Server, node db.Node, ipv4 string) (*websocket.Conn, proto.ApplyConfig) {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.DialContext(t.Context(), "ws"+strings.TrimPrefix(panel.URL, "http")+proto.AgentPath,
		http.Header{"Authorization": {"Bearer " + node.Token}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	sendWS(t, conn, proto.Message[proto.Register]{Type: proto.TypeRegister,
		Data: proto.Register{Hostname: node.Name, OS: "linux", Arch: "amd64", IPv4: ipv4}})
	return conn, readAndAckRouteConfig(t, conn)
}

func readAndAckRouteConfig(t *testing.T, conn *websocket.Conn) proto.ApplyConfig {
	t.Helper()
	config := readApply(t, conn)
	sendAck(t, conn, config.Version, true, "")
	return config
}
