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
	ErrInboundProtocol = errors.New("protocol must be vless-reality, hy2, ss2022, or trojan")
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
	rows, err := s.QueryContext(ctx, "SELECT "+inboundColumns+" FROM inbounds WHERE node_id = ? ORDER BY listen_port, id", nodeID)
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
	id, err := uuid.NewRandom()
	if err != nil {
		return Inbound{}, err
	}
	return scanInbound(s.QueryRowContext(ctx, `INSERT INTO inbounds (`+inboundColumns+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING `+inboundColumns, id.String(), nodeID,
		strings.TrimSpace(fields.Name), fields.Protocol, fields.ListenPort, string(fields.ConfigJSON), fields.Enabled, time.Now().Unix()))
}

func (s *Store) UpdateInbound(ctx context.Context, id string, fields InboundFields) (Inbound, error) {
	if err := fields.Validate(); err != nil {
		return Inbound{}, err
	}
	return scanInbound(s.QueryRowContext(ctx, `UPDATE inbounds SET name = ?, protocol = ?, listen_port = ?, config_json = ?, enabled = ?
		WHERE id = ? RETURNING `+inboundColumns, strings.TrimSpace(fields.Name), fields.Protocol, fields.ListenPort,
		string(fields.ConfigJSON), fields.Enabled, id))
}

func (s *Store) DeleteInbound(ctx context.Context, id string) (Inbound, error) {
	return scanInbound(s.QueryRowContext(ctx, "DELETE FROM inbounds WHERE id = ? RETURNING "+inboundColumns, id))
}
