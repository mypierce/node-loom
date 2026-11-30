package db

import (
	"context"
	"database/sql"
	"errors"
)

const routeTable = ` (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    mode TEXT NOT NULL,
    entry_node_id TEXT REFERENCES nodes(id) ON DELETE CASCADE,
    entry_listen_port INTEGER DEFAULT 0,
    entry_inbound_id TEXT DEFAULT '',
    landing_node_id TEXT DEFAULT '',
    landing_inbound_id TEXT DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    entry_type TEXT NOT NULL DEFAULT 'managed',
    entry_external_id TEXT NOT NULL DEFAULT '',
    landing_type TEXT NOT NULL DEFAULT 'managed',
    landing_external_id TEXT NOT NULL DEFAULT ''
);`

const externalSchema = `
CREATE TABLE IF NOT EXISTS external_sources (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'auto',
    auto_sync_hours INTEGER NOT NULL DEFAULT 0,
    last_synced_at INTEGER NOT NULL DEFAULT 0,
    last_attempt_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS external_nodes (
    id TEXT PRIMARY KEY,
    source_id TEXT REFERENCES external_sources(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'landing',
    protocol TEXT NOT NULL,
    server TEXT NOT NULL,
    port INTEGER NOT NULL,
    config_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    latency_ms REAL NOT NULL DEFAULT -1,
    last_checked_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS external_nodes_source ON external_nodes(source_id);
CREATE INDEX IF NOT EXISTS routes_entry_node ON routes(entry_node_id);
CREATE INDEX IF NOT EXISTS routes_landing_node ON routes(landing_node_id);
CREATE INDEX IF NOT EXISTS routes_entry_inbound ON routes(entry_inbound_id);
CREATE INDEX IF NOT EXISTS routes_landing_inbound ON routes(landing_inbound_id);
CREATE INDEX IF NOT EXISTS routes_entry_external ON routes(entry_external_id);
CREATE INDEX IF NOT EXISTS routes_landing_external ON routes(landing_external_id);

CREATE TRIGGER IF NOT EXISTS routes_delete_landing_node AFTER DELETE ON nodes
BEGIN
    DELETE FROM routes WHERE landing_node_id = OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS routes_delete_inbound AFTER DELETE ON inbounds
BEGIN
    DELETE FROM routes WHERE entry_inbound_id = OLD.id OR landing_inbound_id = OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS routes_update_entry_port AFTER UPDATE OF listen_port ON inbounds
WHEN OLD.listen_port <> NEW.listen_port
BEGIN
    UPDATE routes SET entry_listen_port = NEW.listen_port
    WHERE entry_inbound_id = NEW.id AND mode = 'relay_singbox' AND entry_listen_port <> 0;
END;
CREATE TRIGGER IF NOT EXISTS routes_delete_external AFTER DELETE ON external_nodes
BEGIN
    DELETE FROM routes WHERE entry_external_id = OLD.id OR landing_external_id = OLD.id;
END;
`

func migrateExternalResources(ctx context.Context, tx *sql.Tx) error {
	var required bool
	err := tx.QueryRowContext(ctx, `SELECT "notnull" FROM pragma_table_info('routes') WHERE name = 'entry_node_id'`).Scan(&required)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = tx.ExecContext(ctx, "CREATE TABLE routes"+routeTable)
	case err == nil && required:
		// A foreign-key NULL represents an external entry. Keep the existing
		// foreign key and recreate the managed-route triggers within this tx.
		_, err = tx.ExecContext(ctx, "CREATE TABLE routes_new"+routeTable+`
			INSERT INTO routes_new (id, name, mode, entry_node_id, entry_listen_port, entry_inbound_id,
				landing_node_id, landing_inbound_id, enabled, sort_order, created_at)
			SELECT id, name, mode, entry_node_id, entry_listen_port, entry_inbound_id,
				landing_node_id, landing_inbound_id, enabled, sort_order, created_at FROM routes;
			DROP TRIGGER IF EXISTS routes_delete_landing_node;
			DROP TRIGGER IF EXISTS routes_delete_inbound;
			DROP TRIGGER IF EXISTS routes_update_entry_port;
			DROP TABLE routes;
			ALTER TABLE routes_new RENAME TO routes;`)
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, externalSchema)
	return err
}
