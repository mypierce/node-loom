package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

const (
	VLESSReality = "vless-reality"
	Hysteria2    = "hy2"
	Shadowsocks  = "ss2022"
	Trojan       = "trojan"
)

var (
	ErrInboundName     = errors.New("inbound name is required")
	ErrInboundProtocol = errors.New("protocol must be vless-reality, hy2, or ss2022")
	ErrLegacyTrojan    = errors.New("Trojan is only available for existing inbounds")
	ErrInboundPort     = errors.New("listen_port must be between 1 and 65535")
	ErrInboundConfig   = errors.New("config_json must be a JSON object")
	ErrPortConflict    = errors.New("listen_port already in use on this node")
)

type Inbound struct {
	ID        string `json:"id"`
	NodeID    string `json:"node_id"`
	CreatedAt int64  `json:"created_at"`
	InboundFields
}

type InboundFields struct {
	Name       string          `json:"name"`
	Protocol   string          `json:"protocol"`
	ListenPort int             `json:"listen_port"`
	ConfigJSON json.RawMessage `json:"config_json"`
	Enabled    bool            `json:"enabled"`
}

const inboundColumns = "id, node_id, name, protocol, listen_port, config_json, enabled, created_at"

func (f InboundFields) Validate() error {
	if strings.TrimSpace(f.Name) == "" {
		return ErrInboundName
	}
	switch f.Protocol {
	case VLESSReality, Hysteria2, Shadowsocks, Trojan:
	default:
		return ErrInboundProtocol
	}
	if f.ListenPort < 1 || f.ListenPort > 65535 {
		return ErrInboundPort
	}
	config := bytes.TrimSpace(f.ConfigJSON)
	if len(config) == 0 || config[0] != '{' || !json.Valid(config) {
		return ErrInboundConfig
	}
	return nil
}

func scanInbound(row interface{ Scan(...any) error }) (Inbound, error) {
	var inbound Inbound
	var config string
	err := row.Scan(&inbound.ID, &inbound.NodeID, &inbound.Name, &inbound.Protocol,
		&inbound.ListenPort, &config, &inbound.Enabled, &inbound.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Inbound{}, ErrNotFound
	}
	var sqliteErr *sqlite.Error
	if errors.As(err, &sqliteErr) {
		switch sqliteErr.Code() {
		case sqlite3.SQLITE_CONSTRAINT_UNIQUE:
			return Inbound{}, ErrPortConflict
		case sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
			return Inbound{}, ErrNotFound
		}
	}
	inbound.ConfigJSON = json.RawMessage(config)
	return inbound, err
}

func (s *Store) Inbound(ctx context.Context, id string) (Inbound, error) {
	return scanInbound(s.QueryRowContext(ctx, "SELECT "+inboundColumns+" FROM inbounds WHERE id = ?", id))
}

func (s *Store) ListInbounds(ctx context.Context, nodeID string) ([]Inbound, error) {
	return listInbounds(ctx, s.DB, nodeID)
}

func listInbounds(ctx context.Context, q rowQuerier, nodeID string) ([]Inbound, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+inboundColumns+" FROM inbounds WHERE node_id = ? ORDER BY listen_port, id", nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	inbounds := make([]Inbound, 0)
	for rows.Next() {
		inbound, err := scanInbound(rows)
		if err != nil {
			return nil, err
		}
		inbounds = append(inbounds, inbound)
	}
	return inbounds, rows.Err()
}

func (s *Store) CreateInbound(ctx context.Context, nodeID string, fields InboundFields) (Inbound, error) {
	if err := fields.Validate(); err != nil {
		return Inbound{}, err
	}
	if fields.Protocol == Trojan {
		return Inbound{}, ErrLegacyTrojan
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return Inbound{}, err
	}
	return s.saveInbound(ctx, id.String(), nodeID, fields, true)
}

func (s *Store) UpdateInbound(ctx context.Context, id string, fields InboundFields) (Inbound, error) {
	if err := fields.Validate(); err != nil {
		return Inbound{}, err
	}
	return s.saveInbound(ctx, id, "", fields, false)
}

func (s *Store) saveInbound(ctx context.Context, id, nodeID string, fields InboundFields, create bool) (Inbound, error) {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return Inbound{}, err
	}
	defer tx.Rollback()
	if !create {
		current, err := scanInbound(tx.QueryRowContext(ctx, "SELECT "+inboundColumns+" FROM inbounds WHERE id = ?", id))
		if err != nil {
			return Inbound{}, err
		}
		if fields.Protocol == Trojan && current.Protocol != Trojan {
			return Inbound{}, ErrLegacyTrojan
		}
		nodeID = current.NodeID
	}

	var conflict bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM routes
		WHERE mode = 'relay_realm' AND entry_node_id = ? AND entry_listen_port = ?)`,
		nodeID, fields.ListenPort).Scan(&conflict); err != nil {
		return Inbound{}, err
	}
	if conflict {
		return Inbound{}, ErrPortConflict
	}

	args := []any{strings.TrimSpace(fields.Name), fields.Protocol, fields.ListenPort, string(fields.ConfigJSON), fields.Enabled, id}
	query := `UPDATE inbounds SET name = ?, protocol = ?, listen_port = ?, config_json = ?, enabled = ? WHERE id = ?`
	if create {
		query = `INSERT INTO inbounds (name, protocol, listen_port, config_json, enabled, id, node_id, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
		args = append(args, nodeID, time.Now().Unix())
	}
	inbound, err := scanInbound(tx.QueryRowContext(ctx, query+" RETURNING "+inboundColumns, args...))
	if err != nil {
		return Inbound{}, err
	}
	return inbound, tx.Commit()
}

func (s *Store) DeleteInbound(ctx context.Context, id string) (Inbound, error) {
	return scanInbound(s.QueryRowContext(ctx, "DELETE FROM inbounds WHERE id = ? RETURNING "+inboundColumns, id))
}
