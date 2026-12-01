package db

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestMigrateLegacyNodesForEnrollment(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "legacy.db")
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = old.ExecContext(ctx, `CREATE TABLE nodes (
		id TEXT PRIMARY KEY, name TEXT NOT NULL, token TEXT NOT NULL UNIQUE, role TEXT NOT NULL DEFAULT 'both',
		region TEXT DEFAULT '', tags TEXT DEFAULT '', public_ipv4 TEXT DEFAULT '', public_ipv6 TEXT DEFAULT '',
		arch TEXT DEFAULT '', override_host TEXT DEFAULT '', created_at INTEGER NOT NULL
	);
	CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
	INSERT INTO nodes (id, name, token, role, public_ipv4, created_at) VALUES
		('legacy', 'Legacy', 'legacy-token', 'line', '8.8.8.8', 42),
		('other', 'Other', 'other-token', 'both', '', 43);
	INSERT INTO settings (key, value) VALUES ('sub_token', 'previous-subscription');`)
	old.Close()
	if err != nil {
		t.Fatal(err)
	}
	var previous string
	for range 2 {
		store, err := openTestStore(t, path)
		if err != nil {
			t.Fatal(err)
		}
		node, err := store.NodeByToken(ctx, "legacy-token")
		if err != nil || node.ID != "legacy" || node.Role != "line" || node.CreatedAt != 42 ||
			node.PublicIPv4 != "8.8.8.8" || node.MachineID != "" || node.NodeGeoIP != (NodeGeoIP{}) {
			t.Fatalf("legacy node after reopening = %+v, %v", node, err)
		}
		subscription, err := store.Setting(ctx, SubToken)
		if err != nil || subscription.Value != "previous-subscription" {
			t.Fatalf("subscription token = %+v, %v", subscription, err)
		}
		token, err := store.EnrollmentToken(ctx)
		if err != nil || token == "" || previous != "" && token != previous {
			t.Fatalf("enrollment token missing or changed on reopening: %v", err)
		}
		previous = token
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
