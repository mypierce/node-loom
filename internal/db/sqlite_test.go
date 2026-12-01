package db

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

const testAdminPassword = "test administrator password"

func openTestStore(t *testing.T, path string) (*Store, error) {
	t.Helper()
	t.Setenv("NODELOOM_ADMIN_PASS", testAdminPassword)
	return Open(path)
}

func TestNodeCRUDAndSchema(t *testing.T) {
	ctx := context.Background()
	store, err := openTestStore(t, filepath.Join(t.TempDir(), "probe data.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var mode string
	if err := store.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal mode = %q, err = %v", mode, err)
	}
	var foreignKeys int
	if err := store.QueryRow("PRAGMA foreign_keys").Scan(&foreignKeys); err != nil || foreignKeys != 1 {
		t.Fatalf("foreign_keys = %d, err = %v", foreignKeys, err)
	}
	hash, err := store.Setting(ctx, AdminPasswordHash)
	if err != nil || !VerifyPassword(hash.Value, testAdminPassword) || VerifyPassword(hash.Value, "admin") {
		t.Fatalf("configured password verification failed: %v", err)
	}
	sub, err := store.Setting(ctx, SubToken)
	if err != nil || len(sub.Value) < 32 {
		t.Fatalf("subscription token initialization failed: %v", err)
	}
	external, err := store.Setting(ctx, PanelExternalURL)
	if err != nil || external.Value != "" {
		t.Fatalf("external URL = %q, err = %v", external.Value, err)
	}
	nodes, err := store.ListNodes(ctx)
	if err != nil || len(nodes) != 0 {
		t.Fatalf("initial node list: %+v, err = %v", nodes, err)
	}
	first, err := store.CreateNode(ctx, NodeFields{Name: " Seoul ", Region: " KR ", Tags: "CN2"})
	if err != nil || first.Name != "Seoul" || first.Role != "both" || first.Region != "KR" || first.ID == "" || first.Token == "" || first.CreatedAt <= 0 {
		t.Fatalf("created node = %+v, err = %v", first, err)
	}
	second, err := store.CreateNode(ctx, NodeFields{Name: "Tokyo", Role: "landing"})
	if err != nil || second.Token == first.Token || second.Token == sub.Value {
		t.Fatalf("node token creation failed: %v", err)
	}
	if got, err := store.NodeByToken(ctx, first.Token); err != nil || got != first {
		t.Fatalf("lookup by token = %+v, err = %v", got, err)
	}
	nodes, err = store.ListNodes(ctx)
	if err != nil || len(nodes) != 2 {
		t.Fatalf("node list: %+v, err = %v", nodes, err)
	}
	if _, err := store.UpdateNode(ctx, first.ID, NodeFields{Name: "Seoul", Role: "other"}); !errors.Is(err, ErrNodeRole) {
		t.Fatalf("update invalid role: %v", err)
	}
	if err := store.UpdateRegistration(ctx, first.ID, first.Token, "arm64", "", "2001:db8::7", "10.0.0.7"); err != nil {
		t.Fatal(err)
	}
	got, err := store.UpdateNode(ctx, first.ID, NodeFields{Name: "Seoul 2", Role: "line", OverrideHost: "probe.example"})
	if err != nil || got.Token != first.Token || got.Role != "line" || got.OverrideHost != "probe.example" ||
		got.Name != "Seoul 2" || got.Arch != "arm64" || got.PublicIPv6 != "2001:db8::7" ||
		got.LocalIPv4 != "10.0.0.7" || !got.IsNAT || got.CreatedAt != first.CreatedAt {
		t.Fatalf("updated node = %+v, err = %v", got, err)
	}
	if IsNAT("203.0.113.5", "203.0.113.5") || !IsNAT("192.168.1.5", "203.0.113.5") || !IsNAT("100.64.1.2", "") || IsNAT("", "203.0.113.5") {
		t.Fatal("unexpected IsNAT classification")
	}
	direct, err := store.UpdateNode(ctx, first.ID, NodeFields{Name: "Seoul 2", Role: "line", OverrideHost: "probe.example", NATMode: "direct"})
	if err != nil || direct.IsNAT || direct.NATMode != "direct" {
		t.Fatalf("expected direct nat_mode override to clear IsNAT, got %+v, %v", direct, err)
	}

	const insertInbound = `INSERT INTO inbounds (id, node_id, name, protocol, listen_port, config_json, created_at)
		VALUES (?, ?, 'test', 'trojan', 443, '{}', 1)`
	if _, err := store.Exec(insertInbound, "missing", "missing"); err == nil {
		t.Fatal("foreign key accepted a non-existent node")
	}
	if _, err := store.Exec(insertInbound, "inbound", first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(insertInbound, "duplicate-port", first.ID); err == nil {
		t.Fatal("unique constraint accepted a duplicate port")
	}
	if _, err := store.Exec("INSERT INTO routes (id, name, mode, entry_node_id, created_at) VALUES ('route', 'test', 'direct', ?, 1)", first.ID); err != nil {
		t.Fatal(err)
	}

	totals := map[string]Traffic{first.ID: {RXTotal: 1<<63 + 5, TXTotal: 200}}
	if err := store.SaveTraffic(ctx, totals); err != nil {
		t.Fatal(err)
	}
	if saved, err := store.LoadTraffic(ctx); err != nil || len(saved) != 1 || saved[first.ID] != totals[first.ID] {
		t.Fatalf("stored traffic = %v, err = %v", saved, err)
	}
	if err := store.DeleteNode(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Node(ctx, first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("lookup deleted node: %v", err)
	}
	if err := store.DeleteNode(ctx, first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing node: %v", err)
	}
	var inboundCount, routeCount int
	if err := store.QueryRow("SELECT (SELECT COUNT(*) FROM inbounds), (SELECT COUNT(*) FROM routes)").Scan(&inboundCount, &routeCount); err != nil ||
		inboundCount != 0 || routeCount != 0 {
		t.Fatalf("rows after cascade delete: inbounds=%d routes=%d err=%v", inboundCount, routeCount, err)
	}
	if err := store.SaveTraffic(ctx, totals); err != nil {
		t.Fatal(err)
	}
	if saved, err := store.LoadTraffic(ctx); err != nil || len(saved) != 0 {
		t.Fatalf("traffic for deleted node was retained or recreated: %v, %v", saved, err)
	}
}

func TestSettingsAreInitializedOnce(t *testing.T) {
	t.Setenv("NODELOOM_ADMIN_PASS", "")
	t.Setenv("PULSERELAY_ADMIN_PASS", "initial password")
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "settings.db")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.Setting(ctx, SubToken)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PULSERELAY_ADMIN_PASS", "replacement password")
	store, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	after, err := store.Setting(ctx, SubToken)
	if err != nil || before != after {
		t.Fatalf("subscription token changed: %v", err)
	}
	hash, err := store.Setting(ctx, AdminPasswordHash)
	if err != nil || !VerifyPassword(hash.Value, "initial password") || VerifyPassword(hash.Value, "replacement password") {
		t.Fatalf("password initialization was not preserved: %v", err)
	}
}

func TestAdminPasswordBootstrapAndDefaultMigration(t *testing.T) {
	t.Setenv("PULSERELAY_ADMIN_PASS", "")
	path := filepath.Join(t.TempDir(), "legacy.db")
	for _, password := range []string{"", "admin", "change_me_please"} {
		t.Setenv("NODELOOM_ADMIN_PASS", password)
		if store, err := Open(path); err == nil {
			store.Close()
			t.Fatalf("opened a fresh database with default or missing password %q", password)
		}
	}
	for _, password := range []string{"admin", "change_me_please"} {
		store, err := openTestStore(t, path)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := hashPassword(password)
		if err != nil {
			store.Close()
			t.Fatal(err)
		}
		err = store.SetSetting(t.Context(), AdminPasswordHash, hash)
		store.Close()
		if err != nil {
			t.Fatal(err)
		}

		t.Setenv("NODELOOM_ADMIN_PASS", "")
		if store, err := Open(path); err == nil {
			store.Close()
			t.Fatal("accepted a legacy default without a replacement")
		}
		store, err = openTestStore(t, path)
		if err != nil {
			t.Fatal(err)
		}
		setting, err := store.Setting(t.Context(), AdminPasswordHash)
		store.Close()
		if err != nil || !VerifyPassword(setting.Value, testAdminPassword) || VerifyPassword(setting.Value, password) {
			t.Fatalf("legacy password migration failed: %v", err)
		}
	}
}
