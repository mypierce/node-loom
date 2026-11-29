package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'both',
    region TEXT DEFAULT '',
    tags TEXT DEFAULT '',
    public_ipv4 TEXT DEFAULT '',
    public_ipv6 TEXT DEFAULT '',
    arch TEXT DEFAULT '',
    override_host TEXT DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inbounds (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    listen_port INTEGER NOT NULL,
    config_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    UNIQUE(node_id, listen_port)
);

CREATE TABLE IF NOT EXISTS routes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    mode TEXT NOT NULL,
    entry_node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    entry_listen_port INTEGER DEFAULT 0,
    entry_inbound_id TEXT DEFAULT '',
    landing_node_id TEXT DEFAULT '',
    landing_inbound_id TEXT DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS routes_entry_node ON routes(entry_node_id);
CREATE INDEX IF NOT EXISTS routes_landing_node ON routes(landing_node_id);
CREATE INDEX IF NOT EXISTS routes_entry_inbound ON routes(entry_inbound_id);
CREATE INDEX IF NOT EXISTS routes_landing_inbound ON routes(landing_inbound_id);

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

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
`

const (
	AdminPasswordHash = "admin_password_hash"
	SubToken          = "sub_token"
	PanelExternalURL  = "panel_external_url"
)

type Store struct {
	*sql.DB
}

func Open(path string) (*Store, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(absolute, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open SQLite file: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	params := url.Values{"_pragma": {"busy_timeout(5000)", "foreign_keys(ON)"}}
	dsn := url.URL{Scheme: "file", Path: absolute, RawQuery: params.Encode()}
	conn, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(1)
	store := &Store{conn}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := store.initialize(ctx); err != nil {
		conn.Close()
		return nil, fmt.Errorf("initialize SQLite: %w", err)
	}
	return store, nil
}

func (s *Store) initialize(ctx context.Context) error {
	var journalMode string
	if err := s.QueryRowContext(ctx, "PRAGMA journal_mode = WAL").Scan(&journalMode); err != nil {
		return err
	}
	if !strings.EqualFold(journalMode, "wal") {
		return fmt.Errorf("SQLite returned journal mode %q", journalMode)
	}
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return err
	}
	var hash string
	err = tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", AdminPasswordHash).Scan(&hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if hash == "" {
		password := os.Getenv("PULSERELAY_ADMIN_PASS")
		if password == "" {
			password = "admin"
		}
		hash, err = hashPassword(password)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value`, AdminPasswordHash, hash); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?), (?, '')
		ON CONFLICT(key) DO NOTHING`, SubToken, NewToken(), PanelExternalURL)
	if err != nil {
		return err
	}
	return tx.Commit()
}
