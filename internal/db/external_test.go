package db

import (
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"testing"
)

func TestMigratePhaseFiveRoutes(t *testing.T) {
	const legacy = `
		CREATE TABLE routes (
			id TEXT PRIMARY KEY, name TEXT NOT NULL, mode TEXT NOT NULL,
			entry_node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
			entry_listen_port INTEGER DEFAULT 0, entry_inbound_id TEXT DEFAULT '',
			landing_node_id TEXT DEFAULT '', landing_inbound_id TEXT DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1, sort_order INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
		);
		CREATE INDEX routes_entry_node ON routes(entry_node_id);
		CREATE TRIGGER routes_delete_inbound AFTER DELETE ON inbounds BEGIN
			DELETE FROM routes WHERE entry_inbound_id = OLD.id OR landing_inbound_id = OLD.id;
		END;
		INSERT INTO nodes (id, name, token, created_at) VALUES ('node', 'Managed', 'old-token', 1);
		INSERT INTO inbounds (id, node_id, name, protocol, listen_port, config_json, created_at)
			VALUES ('old-inbound', 'node', 'Entry', 'trojan', 443, '{}', 2);
		INSERT INTO routes (id, name, mode, entry_node_id, entry_inbound_id, created_at)
			VALUES ('old-route', 'Legacy', 'direct', 'node', 'old-inbound', 3);
		INSERT INTO settings (key, value) VALUES ('sub_token', 'old-sub');
	`
	path := filepath.Join(t.TempDir(), "phase-five.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(schema + legacy); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for range 2 {
		store, err := openTestStore(t, path)
		if err != nil {
			t.Fatal(err)
		}
		route, err := store.Route(ctx, "old-route")
		if err != nil || route.EntryType != Managed || route.LandingType != Managed ||
			route.EntryExternalID != "" || route.LandingExternalID != "" ||
			route.EntryNodeID != "node" || route.CreatedAt != 3 || !route.Enabled {
			store.Close()
			t.Fatalf("legacy route: %+v, %v", route, err)
		}
		sub, err := store.Setting(ctx, SubToken)
		if err != nil || sub.Value != "old-sub" {
			store.Close()
			t.Fatalf("subscription token changed: %v, %v", sub, err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	}
	store, err := openTestStore(t, path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	node := importTestExternal(t, store, "External")
	direct := RouteFields{Name: "External direct", Mode: Direct, EntryType: External, EntryExternalID: node.ID, Enabled: true}
	if _, err := store.CreateRoute(ctx, direct); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DeleteInbound(ctx, "old-inbound"); err != nil {
		t.Fatal(err)
	}
	routes, err := store.ListRoutes(ctx)
	if err != nil || len(routes) != 1 || routes[0].EntryExternalID != node.ID {
		t.Fatalf("legacy trigger or new route failed: %+v, %v", routes, err)
	}
}

func TestExternalRouteCombinationsAndCleanup(t *testing.T) {
	store, line, landing := routeFixtures(t)
	ctx := t.Context()
	first := importTestExternal(t, store, "Front")
	second := importTestExternal(t, store, "Exit")
	tests := []RouteFields{
		{Mode: Direct, EntryType: External, EntryExternalID: first.ID},
		{Mode: RelayRealm, EntryNodeID: line[0].NodeID, EntryListenPort: 30303, LandingType: External, LandingExternalID: second.ID},
		{Mode: RelaySingbox, EntryNodeID: line[0].NodeID, EntryInboundID: line[0].ID, LandingType: External, LandingExternalID: second.ID},
		{Mode: ClientChain, EntryType: External, EntryExternalID: first.ID, LandingNodeID: landing.NodeID, LandingInboundID: landing.ID},
		{Mode: ClientChain, EntryNodeID: line[0].NodeID, EntryInboundID: line[0].ID, LandingType: External, LandingExternalID: second.ID},
		{Mode: ClientChain, EntryType: External, EntryExternalID: first.ID, LandingType: External, LandingExternalID: second.ID},
	}
	for i, f := range tests {
		f.Name, f.Enabled, f.SortOrder = "External route", true, i
		if _, err := store.CreateRoute(ctx, f); err != nil {
			t.Fatalf("route %d: %v", i, err)
		}
	}
	missing := tests[0]
	missing.Name, missing.EntryExternalID = "missing", "bad"
	if _, err := store.CreateRoute(ctx, missing); !errors.Is(err, ErrRouteReference) {
		t.Fatalf("missing external reference: %v", err)
	}
	invalid := tests[5]
	invalid.Name, invalid.LandingExternalID = "loop", first.ID
	if _, err := store.CreateRoute(ctx, invalid); !errors.Is(err, ErrRouteFields) {
		t.Fatalf("external loop: %v", err)
	}
	for _, mode := range []string{RelayRealm, RelaySingbox} {
		invalid = tests[5]
		invalid.Name, invalid.Mode = "invalid external relay", mode
		if mode == RelayRealm {
			invalid.EntryListenPort = 30304
		}
		if _, err := store.CreateRoute(ctx, invalid); !errors.Is(err, ErrRouteFields) {
			t.Fatalf("external server-side relay entry: %v", err)
		}
	}
	routes, err := store.ListRouteTopology(ctx)
	if err != nil || len(routes) != len(tests) || routes[0].EntryPort != first.Port ||
		routes[1].LandingProtocol != second.Protocol || !routes[5].LandingEnabled || routes[5].LandingPort != second.Port {
		t.Fatalf("external route topology = %+v, %v", routes, err)
	}
	inputs, err := store.SubscriptionInputs(ctx)
	if err != nil || len(inputs.ExternalNodes) != 2 || len(inputs.Routes) != len(tests) {
		t.Fatalf("subscription snapshot = %+v, %v", inputs, err)
	}
	_, ingress, endpoints, err := store.NodeConfigInputs(ctx, line[0].NodeID)
	if err != nil || len(ingress) != 3 || endpoints[second.ID].External == nil {
		t.Fatalf("agent snapshot = %+v, %+v, %v", ingress, endpoints, err)
	}
	entries, err := store.DeleteExternalNode(ctx, second.ID)
	if err != nil || !slices.Equal(entries, []string{line[0].NodeID}) {
		t.Fatalf("affected agent IDs = %v, %v", entries, err)
	}
	entries, err = store.DeleteExternalNode(ctx, first.ID)
	if err != nil || len(entries) != 0 {
		t.Fatalf("affected agent IDs for a client-side entry = %v, %v", entries, err)
	}
	if routes, err := store.ListRoutes(ctx); err != nil || len(routes) != 0 {
		t.Fatalf("stale routes: %+v, %v", routes, err)
	}
}

func TestExternalSourceReplacement(t *testing.T) {
	store, line, _ := routeFixtures(t)
	ctx := t.Context()
	source, err := store.CreateExternalSource(ctx, ExternalSourceFields{Name: "Feed", URL: "https://example.test/feed"})
	if err != nil {
		t.Fatal(err)
	}
	f := externalTestNode("Remote")
	if _, err := store.ReplaceExternalNodes(ctx, source, []ExternalNodeFields{f}); err != nil {
		t.Fatal(err)
	}
	nodes, err := store.ListExternalNodes(ctx)
	if err != nil || len(nodes) != 1 || nodes[0].SourceID != source.ID {
		t.Fatalf("source nodes: %+v, %v", nodes, err)
	}
	original := nodes[0]
	if _, err := store.UpdateExternalNodeProbe(ctx, original, 12.5, ""); err != nil {
		t.Fatal(err)
	}
	custom := original.ExternalNodeFields
	custom.Role, custom.Enabled = "both", false
	if _, _, err := store.UpdateExternalNode(ctx, original.ID, custom); err != nil {
		t.Fatal(err)
	}
	route, err := store.CreateRoute(ctx, RouteFields{Name: "Relay", Mode: RelaySingbox, EntryNodeID: line[0].NodeID,
		EntryInboundID: line[0].ID, LandingType: External, LandingExternalID: original.ID, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateExternalSourceError(ctx, source, "feed unavailable"); err != nil {
		t.Fatal(err)
	}
	f.Name = "Remote renamed"
	if entries, err := store.ReplaceExternalNodes(ctx, source, []ExternalNodeFields{f}); err != nil || len(entries) != 0 {
		t.Fatalf("rename triggered a config push: %v, %v", entries, err)
	}
	node, err := store.ExternalNode(ctx, original.ID)
	if err != nil || node.Name != f.Name || node.Enabled || node.Role != "both" || node.LatencyMS != 12.5 {
		t.Fatalf("refreshed node did not preserve local fields: %+v, %v", node, err)
	}
	f.Port++
	if entries, err := store.ReplaceExternalNodes(ctx, source, []ExternalNodeFields{f}); err != nil || !slices.Equal(entries, []string{line[0].NodeID}) {
		t.Fatalf("connection update affected entries: %v, %v", entries, err)
	}
	node, err = store.ExternalNode(ctx, original.ID)
	if err != nil || node.Port != f.Port || node.LastCheckedAt != 0 || node.LatencyMS != -1 {
		t.Fatalf("connection update kept stale probe: %+v, %v", node, err)
	}
	if _, err := store.ReplaceExternalNodes(ctx, source, []ExternalNodeFields{{}}); !errors.Is(err, ErrExternalNode) {
		t.Fatalf("invalid refresh: %v", err)
	}
	fetched, err := store.ExternalSource(ctx, source.ID)
	if err != nil || fetched.LastSyncedAt == 0 || fetched.LastError != "" {
		t.Fatalf("successful source status: %+v, %v", fetched, err)
	}
	if _, err := store.Route(ctx, route.ID); err != nil {
		t.Fatalf("failed refresh removed route: %v", err)
	}
	if entries, err := store.DeleteExternalSource(ctx, source.ID); err != nil || !slices.Equal(entries, []string{line[0].NodeID}) {
		t.Fatalf("source deletion affected entries: %v, %v", entries, err)
	}
	if _, err := store.Route(ctx, route.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("source deletion left a route: %v", err)
	}
}

func externalTestNode(name string) ExternalNodeFields {
	return ExternalNodeFields{Name: name, Protocol: SOCKS5, Server: "example.test", Port: 1080, ConfigJSON: []byte("{}"), Enabled: true}
}

func importTestExternal(t *testing.T, store *Store, name string) ExternalNode {
	t.Helper()
	nodes, err := store.ImportExternalNodes(t.Context(), []ExternalNodeFields{externalTestNode(name)})
	if err != nil {
		t.Fatal(err)
	}
	return nodes[0]
}
