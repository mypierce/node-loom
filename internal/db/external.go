package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	VLESS           = "vless"
	ShadowsocksAEAD = "ss"
	SOCKS5          = "socks5"
	HTTPProxy       = "http"
)

var (
	ErrExternalSource = errors.New("invalid external source")
	ErrExternalNode   = errors.New("invalid external node")
	ErrExternalStale  = errors.New("external resource changed during the request")
)

type ExternalSourceFields struct {
	Name          string `json:"name"`
	URL           string `json:"url"`
	Format        string `json:"format"`
	AutoSyncHours int    `json:"auto_sync_hours"`
}

type ExternalSource struct {
	ID string `json:"id"`
	ExternalSourceFields
	LastSyncedAt  int64  `json:"last_synced_at"`
	LastAttemptAt int64  `json:"-"`
	LastError     string `json:"last_error"`
	CreatedAt     int64  `json:"created_at"`
}

func (f *ExternalSourceFields) normalize() error {
	f.Name, f.URL, f.Format = strings.TrimSpace(f.Name), strings.TrimSpace(f.URL), strings.TrimSpace(f.Format)
	if f.Format == "" {
		f.Format = "auto"
	}
	u, err := url.Parse(f.URL)
	if f.Name == "" || err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%w: a name and HTTP(S) URL without userinfo or fragment are required", ErrExternalSource)
	}
	switch f.Format {
	case "auto", "clash", "v2ray":
	default:
		return fmt.Errorf("%w: format must be auto, clash, or v2ray", ErrExternalSource)
	}
	if f.AutoSyncHours < 0 || f.AutoSyncHours > 8760 {
		return fmt.Errorf("%w: auto_sync_hours must be between 0 and 8760", ErrExternalSource)
	}
	return nil
}

const externalSourceColumns = "id, name, url, format, auto_sync_hours, last_synced_at, last_attempt_at, last_error, created_at"

func scanExternalSource(row interface{ Scan(...any) error }) (ExternalSource, error) {
	var source ExternalSource
	err := row.Scan(&source.ID, &source.Name, &source.URL, &source.Format, &source.AutoSyncHours,
		&source.LastSyncedAt, &source.LastAttemptAt, &source.LastError, &source.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return source, err
}

func (s *Store) ExternalSource(ctx context.Context, id string) (ExternalSource, error) {
	return scanExternalSource(s.QueryRowContext(ctx, "SELECT "+externalSourceColumns+" FROM external_sources WHERE id = ?", id))
}

func (s *Store) ListExternalSources(ctx context.Context) ([]ExternalSource, error) {
	rows, err := s.QueryContext(ctx, "SELECT "+externalSourceColumns+" FROM external_sources ORDER BY created_at, name, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sources := make([]ExternalSource, 0)
	for rows.Next() {
		source, err := scanExternalSource(rows)
		if err != nil {
			return nil, err
		}
		sources = append(sources, source)
	}
	return sources, rows.Err()
}

func (s *Store) CreateExternalSource(ctx context.Context, fields ExternalSourceFields) (ExternalSource, error) {
	if err := fields.normalize(); err != nil {
		return ExternalSource{}, err
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return ExternalSource{}, err
	}
	return scanExternalSource(s.QueryRowContext(ctx, `INSERT INTO external_sources (id, name, url, format, auto_sync_hours, created_at)
		VALUES (?, ?, ?, ?, ?, ?) RETURNING `+externalSourceColumns, id.String(), fields.Name, fields.URL, fields.Format,
		fields.AutoSyncHours, time.Now().Unix()))
}

func (s *Store) UpdateExternalSource(ctx context.Context, id string, fields ExternalSourceFields) (ExternalSource, error) {
	if err := fields.normalize(); err != nil {
		return ExternalSource{}, err
	}
	return scanExternalSource(s.QueryRowContext(ctx, `UPDATE external_sources SET name = ?, auto_sync_hours = ?,
		last_synced_at = CASE WHEN url = ? AND format = ? THEN last_synced_at ELSE 0 END,
		last_attempt_at = CASE WHEN url = ? AND format = ? THEN last_attempt_at ELSE 0 END,
		last_error = CASE WHEN url = ? AND format = ? THEN last_error ELSE '' END, url = ?, format = ?
		WHERE id = ? RETURNING `+externalSourceColumns, fields.Name, fields.AutoSyncHours,
		fields.URL, fields.Format, fields.URL, fields.Format, fields.URL, fields.Format, fields.URL, fields.Format, id))
}

func (s *Store) UpdateExternalSourceError(ctx context.Context, source ExternalSource, message string) error {
	return requireRow(s.ExecContext(ctx, `UPDATE external_sources SET last_attempt_at = ?, last_error = ?
		WHERE id = ? AND url = ? AND format = ?`, time.Now().Unix(), message, source.ID, source.URL, source.Format))
}

type ExternalNodeFields struct {
	Name       string          `json:"name"`
	Role       string          `json:"role"`
	Protocol   string          `json:"protocol"`
	Server     string          `json:"server"`
	Port       int             `json:"port"`
	ConfigJSON json.RawMessage `json:"config_json"`
	Enabled    bool            `json:"enabled"`
}

type ExternalNode struct {
	ID       string `json:"id"`
	SourceID string `json:"source_id"`
	ExternalNodeFields
	LatencyMS     float64 `json:"latency_ms"`
	LastCheckedAt int64   `json:"last_checked_at"`
	LastError     string  `json:"last_error"`
	CreatedAt     int64   `json:"created_at"`
}

func (f *ExternalNodeFields) normalize() error {
	f.Name, f.Role, f.Server = strings.TrimSpace(f.Name), strings.TrimSpace(f.Role), strings.TrimSpace(f.Server)
	if f.Role == "" {
		f.Role = "landing"
	}
	switch f.Role {
	case "line", "landing", "both":
	default:
		return ErrNodeRole
	}
	switch f.Protocol {
	case VLESSReality, VLESS, Hysteria2, Shadowsocks, ShadowsocksAEAD, Trojan, SOCKS5, HTTPProxy:
	default:
		return fmt.Errorf("%w: unsupported protocol", ErrExternalNode)
	}
	config := bytes.TrimSpace(f.ConfigJSON)
	if f.Name == "" || f.Server == "" || f.Port < 1 || f.Port > 65535 || len(config) == 0 || config[0] != '{' || !json.Valid(config) {
		return fmt.Errorf("%w: name, server, port and config_json are required", ErrExternalNode)
	}
	f.ConfigJSON = config
	return nil
}

const externalNodeColumns = "id, COALESCE(source_id, ''), name, role, protocol, server, port, config_json, enabled, latency_ms, last_checked_at, last_error, created_at"

func scanExternalNode(row interface{ Scan(...any) error }) (ExternalNode, error) {
	var node ExternalNode
	var config string
	err := row.Scan(&node.ID, &node.SourceID, &node.Name, &node.Role, &node.Protocol, &node.Server, &node.Port,
		&config, &node.Enabled, &node.LatencyMS, &node.LastCheckedAt, &node.LastError, &node.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	node.ConfigJSON = json.RawMessage(config)
	return node, err
}

type rowGetter interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func getExternalNode(ctx context.Context, q rowGetter, id string) (ExternalNode, error) {
	return scanExternalNode(q.QueryRowContext(ctx, "SELECT "+externalNodeColumns+" FROM external_nodes WHERE id = ?", id))
}

func (s *Store) ExternalNode(ctx context.Context, id string) (ExternalNode, error) {
	return getExternalNode(ctx, s.DB, id)
}

func (s *Store) ListExternalNodes(ctx context.Context) ([]ExternalNode, error) {
	return listExternalNodes(ctx, s.DB, "", nil)
}

func listExternalNodes(ctx context.Context, q rowQuerier, where string, args []any) ([]ExternalNode, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+externalNodeColumns+" FROM external_nodes "+where+" ORDER BY created_at, name, id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	nodes := make([]ExternalNode, 0)
	for rows.Next() {
		node, err := scanExternalNode(rows)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, node)
	}
	return nodes, rows.Err()
}

func insertExternalNode(ctx context.Context, tx *sql.Tx, sourceID string, f ExternalNodeFields) (ExternalNode, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return ExternalNode{}, err
	}
	return scanExternalNode(tx.QueryRowContext(ctx, `INSERT INTO external_nodes
		(id, source_id, name, role, protocol, server, port, config_json, enabled, created_at)
		VALUES (?, NULLIF(?, ''), ?, ?, ?, ?, ?, ?, ?, ?) RETURNING `+externalNodeColumns,
		id.String(), sourceID, f.Name, f.Role, f.Protocol, f.Server, f.Port, string(f.ConfigJSON), f.Enabled, time.Now().Unix()))
}

func (s *Store) ImportExternalNodes(ctx context.Context, batch []ExternalNodeFields) ([]ExternalNode, error) {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	nodes := make([]ExternalNode, 0, len(batch))
	for _, fields := range batch {
		if err := fields.normalize(); err != nil {
			return nil, err
		}
		node, err := insertExternalNode(ctx, tx, "", fields)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, node)
	}
	return nodes, tx.Commit()
}

func updateExternalNode(ctx context.Context, tx *sql.Tx, previous ExternalNode, f ExternalNodeFields) (ExternalNode, error) {
	latency, checked, lastError := previous.LatencyMS, previous.LastCheckedAt, previous.LastError
	if nodeConnection(previous.ExternalNodeFields) != nodeConnection(f) {
		latency, checked, lastError = -1, 0, ""
	}
	return scanExternalNode(tx.QueryRowContext(ctx, `UPDATE external_nodes SET name = ?, role = ?, protocol = ?,
		server = ?, port = ?, config_json = ?, enabled = ?, latency_ms = ?, last_checked_at = ?, last_error = ?
		WHERE id = ? RETURNING `+externalNodeColumns, f.Name, f.Role, f.Protocol, f.Server, f.Port, string(f.ConfigJSON),
		f.Enabled, latency, checked, lastError, previous.ID))
}

func (s *Store) UpdateExternalNode(ctx context.Context, id string, f ExternalNodeFields) (ExternalNode, []string, error) {
	if err := f.normalize(); err != nil {
		return ExternalNode{}, nil, err
	}
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return ExternalNode{}, nil, err
	}
	defer tx.Rollback()
	previous, err := getExternalNode(ctx, tx, id)
	if err != nil {
		return ExternalNode{}, nil, err
	}
	node, err := updateExternalNode(ctx, tx, previous, f)
	if err != nil {
		return ExternalNode{}, nil, err
	}
	var entries []string
	if previous.Enabled != f.Enabled || nodeConnection(previous.ExternalNodeFields) != nodeConnection(f) {
		entries, err = externalDependentEntries(ctx, tx, id, false)
		if err != nil {
			return ExternalNode{}, nil, err
		}
	}
	return node, entries, tx.Commit()
}

func (s *Store) UpdateExternalNodeProbe(ctx context.Context, node ExternalNode, latency float64, message string) (ExternalNode, error) {
	result, err := scanExternalNode(s.QueryRowContext(ctx, `UPDATE external_nodes
		SET latency_ms = ?, last_checked_at = ?, last_error = ?
		WHERE id = ? AND protocol = ? AND server = ? AND port = ? AND config_json = ? RETURNING `+externalNodeColumns,
		latency, time.Now().Unix(), message, node.ID, node.Protocol, node.Server, node.Port, string(node.ConfigJSON)))
	return result, err
}

func (s *Store) DeleteExternalSource(ctx context.Context, id string) ([]string, error) {
	return s.deleteExternalResource(ctx, id, true)
}

func (s *Store) DeleteExternalNode(ctx context.Context, id string) ([]string, error) {
	return s.deleteExternalResource(ctx, id, false)
}

func (s *Store) deleteExternalResource(ctx context.Context, id string, source bool) ([]string, error) {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	entries, err := externalDependentEntries(ctx, tx, id, source)
	if err != nil {
		return nil, err
	}
	query := "DELETE FROM external_nodes WHERE id = ?"
	if source {
		query = "DELETE FROM external_sources WHERE id = ?"
	}
	if err := requireRow(tx.ExecContext(ctx, query, id)); err != nil {
		return nil, err
	}
	return entries, tx.Commit()
}

func externalDependentEntries(ctx context.Context, tx *sql.Tx, id string, source bool) ([]string, error) {
	// Agent configs can only depend on external nodes on their landing side.
	query := `SELECT DISTINCT entry_node_id FROM routes WHERE entry_node_id IS NOT NULL
		AND enabled = 1 AND landing_type = 'external' AND landing_external_id `
	if source {
		query += "IN (SELECT id FROM external_nodes WHERE source_id = ?)"
	} else {
		query += "= ?"
	}
	rows, err := tx.QueryContext(ctx, query, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []string
	for rows.Next() {
		var entry string
		if err := rows.Scan(&entry); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

type externalConnection struct {
	protocol, server, config string
	port                     int
}

func nodeConnection(f ExternalNodeFields) externalConnection {
	return externalConnection{f.Protocol, f.Server, string(f.ConfigJSON), f.Port}
}

// ReplaceExternalNodes reconciles one feed in a transaction. Existing endpoints
// retain their IDs and operator settings. Removed endpoints cascade to routes.
func (s *Store) ReplaceExternalNodes(ctx context.Context, source ExternalSource, batch []ExternalNodeFields) ([]string, error) {
	for i := range batch {
		if err := batch[i].normalize(); err != nil {
			return nil, err
		}
	}
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	err = requireRow(tx.ExecContext(ctx, `UPDATE external_sources SET last_synced_at = ?, last_attempt_at = ?, last_error = ''
		WHERE id = ? AND url = ? AND format = ?`, now, now, source.ID, source.URL, source.Format))
	if err != nil {
		return nil, err
	}
	old, err := listExternalNodes(ctx, tx, "WHERE source_id = ?", []any{source.ID})
	if err != nil {
		return nil, err
	}

	matches, used := matchExternalNodes(old, batch)
	var entries []string
	track := func(id string) error {
		affected, err := externalDependentEntries(ctx, tx, id, false)
		entries = append(entries, affected...)
		return err
	}
	for i, f := range batch {
		previous, ok := matches[i]
		if !ok {
			if _, err := insertExternalNode(ctx, tx, source.ID, f); err != nil {
				return nil, err
			}
			continue
		}
		changed := nodeConnection(previous.ExternalNodeFields) != nodeConnection(f)
		if changed {
			if err := track(previous.ID); err != nil {
				return nil, err
			}
		}
		if changed || f.Name != previous.Name {
			f.Role, f.Enabled = previous.Role, previous.Enabled
			if _, err := updateExternalNode(ctx, tx, previous, f); err != nil {
				return nil, err
			}
		}
	}
	for _, node := range old {
		if used[node.ID] {
			continue
		}
		if err := track(node.ID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM external_nodes WHERE id = ?", node.ID); err != nil {
			return nil, err
		}
	}
	return entries, tx.Commit()
}

func matchExternalNodes(old []ExternalNode, batch []ExternalNodeFields) (map[int]ExternalNode, map[string]bool) {
	matches, used := make(map[int]ExternalNode), make(map[string]bool)
	type identity struct {
		name       string
		connection externalConnection
	}
	// In priority order, match exact records, unambiguous renames, and
	// unambiguous connection changes under a stable name and protocol.
	for _, key := range []func(ExternalNodeFields) identity{
		func(f ExternalNodeFields) identity { return identity{f.Name, nodeConnection(f)} },
		func(f ExternalNodeFields) identity { return identity{connection: nodeConnection(f)} },
		func(f ExternalNodeFields) identity { return identity{f.Name, externalConnection{protocol: f.Protocol}} },
	} {
		candidates, counts := make(map[identity][]ExternalNode), make(map[identity]int)
		for _, node := range old {
			if !used[node.ID] {
				k := key(node.ExternalNodeFields)
				candidates[k] = append(candidates[k], node)
			}
		}
		for i, f := range batch {
			if _, ok := matches[i]; !ok {
				counts[key(f)]++
			}
		}
		for i, f := range batch {
			if _, ok := matches[i]; ok {
				continue
			}
			k := key(f)
			group := candidates[k]
			if len(group) == 0 || (k.name == "" || k.connection.server == "") && (len(group) != 1 || counts[k] != 1) {
				continue
			}
			matches[i], used[group[0].ID] = group[0], true
			candidates[k] = group[1:]
		}
	}
	return matches, used
}
