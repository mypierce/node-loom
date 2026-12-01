package db

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
)

func TestRouteCRUDAndReferences(t *testing.T) {
	store, lines, land := routeFixtures(t)
	ctx := t.Context()
	line, another := lines[0], lines[1]
	direct := RouteFields{Name: " Direct ", Mode: Direct, EntryNodeID: line.NodeID, EntryInboundID: line.ID, Enabled: true, SortOrder: 20}
	relay := RouteFields{Name: "Bridge", Mode: RelaySingbox, EntryNodeID: line.NodeID, EntryInboundID: line.ID,
		LandingNodeID: land.NodeID, LandingInboundID: land.ID, Enabled: true, SortOrder: 10}

	for _, test := range []struct {
		name string
		edit func(*RouteFields)
		want error
	}{
		{"name", func(f *RouteFields) { f.Name = " " }, ErrRouteName},
		{"mode", func(f *RouteFields) { f.Mode = "DIRECT" }, ErrRouteMode},
		{"missing entry node", func(f *RouteFields) { f.EntryNodeID = "missing" }, ErrRouteReference},
		{"missing entry inbound", func(f *RouteFields) { f.EntryInboundID = "missing" }, ErrRouteReference},
		{"wrong entry owner", func(f *RouteFields) { f.EntryInboundID = land.ID }, ErrRouteReference},
		{"missing landing node", func(f *RouteFields) { f.LandingNodeID = "missing" }, ErrRouteReference},
		{"missing landing inbound", func(f *RouteFields) { f.LandingInboundID = "" }, ErrRouteReference},
		{"wrong landing owner", func(f *RouteFields) { f.LandingInboundID = another.ID }, ErrRouteReference},
		{"port mismatch", func(f *RouteFields) { f.EntryListenPort = 65535 }, ErrRouteFields},
		{"loop to self", func(f *RouteFields) { f.LandingNodeID, f.LandingInboundID = line.NodeID, line.ID }, ErrRouteFields},
		{"realm with inbound", func(f *RouteFields) { f.Mode, f.EntryListenPort = RelayRealm, 5 }, ErrRouteFields},
		{"realm without port", func(f *RouteFields) { f.Mode, f.EntryInboundID = RelayRealm, "" }, ErrRouteFields},
		{"direct with landing", func(f *RouteFields) { f.Mode = Direct }, ErrRouteFields},
	} {
		t.Run(test.name, func(t *testing.T) {
			fields := relay
			test.edit(&fields)
			if _, err := store.CreateRoute(ctx, fields); !errors.Is(err, test.want) {
				t.Fatalf("create invalid route: %v, want %v", err, test.want)
			}
		})
	}

	first, err := store.CreateRoute(ctx, direct)
	if err != nil || first.Name != "Direct" || first.ID == "" || first.CreatedAt == 0 {
		t.Fatalf("create direct: %+v, %v", first, err)
	}
	if _, err := store.CreateRoute(ctx, relay); !errors.Is(err, ErrRouteInboundConflict) {
		t.Fatalf("direct and relay reserved the same ingress: %v", err)
	}
	relay.Enabled = false
	draft, err := store.CreateRoute(ctx, relay)
	if err != nil || draft.Enabled {
		t.Fatalf("create disabled relay: %+v, %v", draft, err)
	}
	relay.Enabled = true
	if _, err := store.UpdateRoute(ctx, draft.ID, relay); !errors.Is(err, ErrRouteInboundConflict) {
		t.Fatalf("enable conflicting relay: %v", err)
	}
	if _, err := store.DeleteRoute(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Route(ctx, first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get deleted route: %v", err)
	}
	if _, err := store.DeleteRoute(ctx, first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing route: %v", err)
	}
	if _, err := store.UpdateRoute(ctx, first.ID, direct); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update missing route: %v", err)
	}
	relay.EntryListenPort = line.ListenPort
	saved, err := store.UpdateRoute(ctx, draft.ID, relay)
	if err != nil || !saved.Enabled || saved.CreatedAt != draft.CreatedAt || saved.ID != draft.ID {
		t.Fatalf("enable relay: %+v, %v", saved, err)
	}
	chain := relay
	chain.Mode, chain.EntryListenPort, chain.SortOrder = ClientChain, 0, 0
	if _, err := store.CreateRoute(ctx, chain); err != nil {
		t.Fatalf("client chain should not reserve exclusively: %v", err)
	}
	if _, err := store.CreateRoute(ctx, relay); !errors.Is(err, ErrRouteInboundConflict) {
		t.Fatalf("duplicate enabled sing-box inbound: %v", err)
	}

	fields := line.InboundFields
	fields.ListenPort++
	if _, err := store.UpdateInbound(ctx, line.ID, fields); err != nil {
		t.Fatal(err)
	}
	routes, err := store.ListRoutes(ctx)
	if err != nil || len(routes) != 2 || routes[0].Mode != ClientChain || routes[1].ID != saved.ID ||
		routes[1].EntryListenPort != fields.ListenPort {
		t.Fatalf("sorted list with updated inbound port: %+v, %v", routes, err)
	}
	topology, err := store.ListRouteTopology(ctx)
	if err != nil || len(topology) != 2 || topology[0].EntryPort != fields.ListenPort ||
		topology[0].LandingPort != land.ListenPort || !topology[0].LandingEnabled {
		t.Fatalf("route topology: %+v, %v", topology, err)
	}
	if _, err := store.DeleteInbound(ctx, land.ID); err != nil {
		t.Fatal(err)
	}
	if routes, err := store.ListRoutes(ctx); err != nil || len(routes) != 0 {
		t.Fatalf("landing inbound deletion left routes: %+v, %v", routes, err)
	}
}

func TestRealmPortConflictsAndConcurrentReservations(t *testing.T) {
	store, lines, land := routeFixtures(t)
	ctx := t.Context()
	line := lines[0]
	realm := RouteFields{Name: "Realm", Mode: RelayRealm, EntryNodeID: line.NodeID,
		LandingNodeID: land.NodeID, LandingInboundID: land.ID, EntryListenPort: line.ListenPort}
	if _, err := store.CreateRoute(ctx, realm); !errors.Is(err, ErrPortConflict) {
		t.Fatalf("Realm occupied an inbound port: %v", err)
	}
	realm.EntryListenPort = 9998
	saved, err := store.CreateRoute(ctx, realm)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRoute(ctx, realm); !errors.Is(err, ErrPortConflict) {
		t.Fatalf("Realm occupied another route's port: %v", err)
	}
	if _, err := store.UpdateRoute(ctx, saved.ID, realm); err != nil {
		t.Fatalf("Realm conflicted with itself: %v", err)
	}
	fields := line.InboundFields
	fields.ListenPort = realm.EntryListenPort
	if _, err := store.CreateInbound(ctx, line.NodeID, fields); !errors.Is(err, ErrPortConflict) {
		t.Fatalf("inbound create on a Realm port: %v", err)
	}
	if _, err := store.UpdateInbound(ctx, line.ID, fields); !errors.Is(err, ErrPortConflict) {
		t.Fatalf("inbound update to a Realm port: %v", err)
	}
	if _, err := store.CreateInbound(ctx, land.NodeID, fields); err != nil {
		t.Fatalf("same port on another host should work: %v", err)
	}

	realm.EntryListenPort++
	fields.ListenPort++
	results := make(chan error, 2)
	var group sync.WaitGroup
	group.Go(func() { _, err := store.CreateRoute(ctx, realm); results <- err })
	group.Go(func() { _, err := store.CreateInbound(ctx, line.NodeID, fields); results <- err })
	group.Wait()
	first, second := <-results, <-results
	if first != nil || !errors.Is(second, ErrPortConflict) {
		t.Fatalf("concurrent reservation should produce success then conflict: %v, %v", first, second)
	}
	if err := store.DeleteNode(ctx, land.NodeID); err != nil {
		t.Fatal(err)
	}
	if routes, err := store.ListRoutes(ctx); err != nil || len(routes) != 0 {
		t.Fatalf("landing node deletion left routes: %+v, %v", routes, err)
	}
}

func routeFixtures(t *testing.T) (*Store, []Inbound, Inbound) {
	t.Helper()
	store, err := openTestStore(t, filepath.Join(t.TempDir(), "routes.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	ctx := t.Context()
	line, err := store.CreateNode(ctx, NodeFields{Name: "Line"})
	if err != nil {
		t.Fatal(err)
	}
	landing, err := store.CreateNode(ctx, NodeFields{Name: "Landing"})
	if err != nil {
		t.Fatal(err)
	}
	fields := InboundFields{Name: "Entry", Protocol: Shadowsocks, ListenPort: 443, Enabled: true, ConfigJSON: json.RawMessage("{}")}
	create := func(nodeID string, port int) Inbound {
		t.Helper()
		fields.ListenPort = port
		inbound, err := store.CreateInbound(ctx, nodeID, fields)
		if err != nil {
			t.Fatal(err)
		}
		return inbound
	}
	return store, []Inbound{create(line.ID, 443), create(line.ID, 8443)}, create(landing.ID, 443)
}
