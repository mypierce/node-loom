package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	Direct       = "direct"
	RelayRealm   = "relay_realm"
	RelaySingbox = "relay_singbox"
	ClientChain  = "client_chain"
	Managed      = "managed"
	External     = "external"
)

var (
	ErrRouteName            = errors.New("route name is required")
	ErrRouteMode            = errors.New("mode must be direct, relay_realm, relay_singbox, or client_chain")
	ErrRouteFields          = errors.New("invalid route fields")
	ErrRouteReference       = errors.New("invalid route reference")
	ErrRouteInboundConflict = errors.New("entry_inbound_id already used by an enabled direct or relay_singbox route")
)

type Route struct {
	ID        string `json:"id"`
	CreatedAt int64  `json:"created_at"`
	RouteFields
}

type RouteFields struct {
	Name              string `json:"name"`
	Mode              string `json:"mode"`
	EntryNodeID       string `json:"entry_node_id"`
	EntryListenPort   int    `json:"entry_listen_port"`
	EntryInboundID    string `json:"entry_inbound_id"`
	LandingNodeID     string `json:"landing_node_id"`
	LandingInboundID  string `json:"landing_inbound_id"`
	EntryType         string `json:"entry_type"`
	EntryExternalID   string `json:"entry_external_id"`
	LandingType       string `json:"landing_type"`
	LandingExternalID string `json:"landing_external_id"`
	Enabled           bool   `json:"enabled"`
	SortOrder         int    `json:"sort_order"`
}

const routeColumns = `id, created_at, name, mode, COALESCE(entry_node_id, ''), COALESCE(entry_listen_port, 0),
	COALESCE(entry_inbound_id, ''), COALESCE(landing_node_id, ''), COALESCE(landing_inbound_id, ''), enabled, sort_order,
	entry_type, entry_external_id, landing_type, landing_external_id`

func (f RouteFields) validate(ctx context.Context, tx *sql.Tx, id string) error {
	if f.Name == "" {
		return ErrRouteName
	}
	switch f.Mode {
	case RelayRealm:
		if f.EntryListenPort < 1 || f.EntryListenPort > 65535 || f.EntryInboundID != "" {
			return fmt.Errorf("%w: relay_realm requires entry_listen_port between 1 and 65535 and no entry_inbound_id", ErrRouteFields)
		}
	case Direct, ClientChain:
		if f.EntryListenPort != 0 {
			return fmt.Errorf("%w: %s uses its entry inbound's port", ErrRouteFields, f.Mode)
		}
	case RelaySingbox:
	default:
		return ErrRouteMode
	}

	if f.EntryType == External {
		if f.EntryNodeID != "" || f.EntryInboundID != "" || (f.Mode != Direct && f.Mode != ClientChain) {
			return fmt.Errorf("%w: external entries are supported only by direct and client_chain", ErrRouteFields)
		}
		if err := routeExternal(ctx, tx, "entry_external_id", f.EntryExternalID); err != nil {
			return err
		}
	} else {
		if f.EntryType != Managed || f.EntryExternalID != "" {
			return fmt.Errorf("%w: invalid managed entry", ErrRouteFields)
		}
		if _, err := scanNode(tx.QueryRowContext(ctx, "SELECT "+nodeColumns+" FROM nodes WHERE id = ?", f.EntryNodeID)); err != nil {
			return routeReference("entry_node_id", err)
		}
		if f.Mode != RelayRealm {
			inbound, err := routeInbound(ctx, tx, "entry_inbound_id", f.EntryInboundID, f.EntryNodeID)
			if err != nil {
				return err
			}
			if f.EntryListenPort != 0 && f.EntryListenPort != inbound.ListenPort {
				return fmt.Errorf("%w: entry_listen_port must match the entry inbound's port", ErrRouteFields)
			}
		}
	}
	switch {
	case f.Mode == Direct:
		if f.LandingNodeID != "" || f.LandingInboundID != "" || f.LandingExternalID != "" || f.LandingType != Managed {
			return fmt.Errorf("%w: direct only uses the entry endpoint", ErrRouteFields)
		}
	case f.LandingType == External:
		if f.LandingNodeID != "" || f.LandingInboundID != "" {
			return fmt.Errorf("%w: external landing cannot specify a managed node or inbound", ErrRouteFields)
		}
		if err := routeExternal(ctx, tx, "landing_external_id", f.LandingExternalID); err != nil {
			return err
		}
		if f.EntryExternalID == f.LandingExternalID {
			return fmt.Errorf("%w: entry and landing endpoints must differ", ErrRouteFields)
		}
	default:
		if f.LandingType != Managed || f.LandingExternalID != "" {
			return fmt.Errorf("%w: invalid managed landing", ErrRouteFields)
		}
		if _, err := routeInbound(ctx, tx, "landing_inbound_id", f.LandingInboundID, f.LandingNodeID); err != nil {
			return err
		}
		if f.EntryInboundID == f.LandingInboundID {
			return fmt.Errorf("%w: entry and landing inbounds must differ", ErrRouteFields)
		}
	}

	var conflict bool
	switch {
	case f.Mode == RelayRealm:
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM inbounds WHERE node_id = ? AND listen_port = ?
			UNION ALL SELECT 1 FROM routes WHERE entry_node_id = ? AND entry_listen_port = ? AND id <> ?)`,
			f.EntryNodeID, f.EntryListenPort, f.EntryNodeID, f.EntryListenPort, id).Scan(&conflict); err != nil {
			return err
		}
		if conflict {
			return ErrPortConflict
		}
	case f.EntryType == Managed && f.Enabled && (f.Mode == Direct || f.Mode == RelaySingbox):
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM routes
			WHERE entry_type = 'managed' AND entry_inbound_id = ? AND enabled = 1 AND mode IN ('direct', 'relay_singbox') AND id <> ?)`,
			f.EntryInboundID, id).Scan(&conflict); err != nil {
			return err
		}
		if conflict {
			return ErrRouteInboundConflict
		}
	}
	return nil
}

func routeReference(field string, err error) error {
	if errors.Is(err, ErrNotFound) {
		return fmt.Errorf("%w: %s does not exist", ErrRouteReference, field)
	}
	return err
}

func routeInbound(ctx context.Context, tx *sql.Tx, field, id, nodeID string) (Inbound, error) {
	inbound, err := scanInbound(tx.QueryRowContext(ctx, "SELECT "+inboundColumns+" FROM inbounds WHERE id = ?", id))
	if err != nil {
		return Inbound{}, routeReference(field, err)
	}
	if inbound.NodeID != nodeID {
		return Inbound{}, fmt.Errorf("%w: %s does not belong to the selected node", ErrRouteReference, field)
	}
	return inbound, nil
}

func routeExternal(ctx context.Context, tx *sql.Tx, field, id string) error {
	_, err := getExternalNode(ctx, tx, id)
	return routeReference(field, err)
}

func (r *Route) scanFields() []any {
	return []any{&r.ID, &r.CreatedAt, &r.Name, &r.Mode, &r.EntryNodeID, &r.EntryListenPort,
		&r.EntryInboundID, &r.LandingNodeID, &r.LandingInboundID, &r.Enabled, &r.SortOrder,
		&r.EntryType, &r.EntryExternalID, &r.LandingType, &r.LandingExternalID}
}

func scanRoute(row interface{ Scan(...any) error }) (Route, error) {
	var r Route
	err := row.Scan(r.scanFields()...)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return r, err
}

func (s *Store) Route(ctx context.Context, id string) (Route, error) {
	return scanRoute(s.QueryRowContext(ctx, "SELECT "+routeColumns+" FROM routes WHERE id = ?", id))
}

func (s *Store) ListRoutes(ctx context.Context) ([]Route, error) {
	return listRoutes(ctx, s.DB, "", nil)
}

type rowQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func listRoutes(ctx context.Context, q rowQuerier, where string, args []any) ([]Route, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+routeColumns+" FROM routes "+where+" ORDER BY sort_order, created_at, id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	routes := make([]Route, 0)
	for rows.Next() {
		route, err := scanRoute(rows)
		if err != nil {
			return nil, err
		}
		routes = append(routes, route)
	}
	return routes, rows.Err()
}

func (s *Store) CreateRoute(ctx context.Context, fields RouteFields) (Route, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return Route{}, err
	}
	return s.saveRoute(ctx, id.String(), fields, true)
}

func (s *Store) UpdateRoute(ctx context.Context, id string, fields RouteFields) (Route, error) {
	return s.saveRoute(ctx, id, fields, false)
}

func (s *Store) saveRoute(ctx context.Context, id string, fields RouteFields, create bool) (Route, error) {
	fields.Name = strings.TrimSpace(fields.Name)
	if fields.EntryType == "" {
		fields.EntryType = Managed
	}
	if fields.LandingType == "" {
		fields.LandingType = Managed
	}
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return Route{}, err
	}
	defer tx.Rollback()
	if !create {
		if _, err := scanRoute(tx.QueryRowContext(ctx, "SELECT "+routeColumns+" FROM routes WHERE id = ?", id)); err != nil {
			return Route{}, err
		}
	}
	if err := fields.validate(ctx, tx, id); err != nil {
		return Route{}, err
	}

	args := []any{fields.Name, fields.Mode, fields.EntryNodeID, fields.EntryListenPort,
		fields.EntryInboundID, fields.LandingNodeID, fields.LandingInboundID, fields.Enabled, fields.SortOrder,
		fields.EntryType, fields.EntryExternalID, fields.LandingType, fields.LandingExternalID, id}
	query := `UPDATE routes SET name = ?, mode = ?, entry_node_id = NULLIF(?, ''), entry_listen_port = ?,
		entry_inbound_id = ?, landing_node_id = ?, landing_inbound_id = ?, enabled = ?, sort_order = ?,
		entry_type = ?, entry_external_id = ?, landing_type = ?, landing_external_id = ? WHERE id = ?`
	if create {
		query = `INSERT INTO routes (name, mode, entry_node_id, entry_listen_port, entry_inbound_id,
			landing_node_id, landing_inbound_id, enabled, sort_order, entry_type, entry_external_id, landing_type,
			landing_external_id, id, created_at) VALUES (?, ?, NULLIF(?, ''), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
		args = append(args, time.Now().Unix())
	}
	route, err := scanRoute(tx.QueryRowContext(ctx, query+" RETURNING "+routeColumns, args...))
	if err != nil {
		return Route{}, err
	}
	return route, tx.Commit()
}

func (s *Store) DeleteRoute(ctx context.Context, id string) (Route, error) {
	return scanRoute(s.QueryRowContext(ctx, "DELETE FROM routes WHERE id = ? RETURNING "+routeColumns, id))
}

// BatchRoutes disables or deletes the selected routes in a single transaction.
// The returned entry node IDs identify the configurations that need to be pushed.
func (s *Store) BatchRoutes(ctx context.Context, ids []string, remove bool) ([]string, error) {
	unique := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if strings.TrimSpace(id) == "" {
			return nil, ErrRouteFields
		}
		unique[id] = struct{}{}
	}
	if len(unique) == 0 {
		return nil, ErrRouteFields
	}
	selection, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	mutation := "UPDATE routes SET enabled = 0"
	if remove {
		mutation = "DELETE FROM routes"
	}
	rows, err := tx.QueryContext(ctx, mutation+` WHERE id IN (SELECT value FROM json_each(?))
		RETURNING COALESCE(entry_node_id, '')`, string(selection))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := make([]string, 0, len(unique))
	for rows.Next() {
		var nodeID string
		if err := rows.Scan(&nodeID); err != nil {
			return nil, err
		}
		entries = append(entries, nodeID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(entries) != len(unique) {
		return nil, ErrNotFound
	}
	return entries, tx.Commit()
}

// DependentEntries returns the entry nodes whose compiled config uses a landing node
// or a particular inbound. Capture these before deleting a referenced record.
func (s *Store) DependentEntries(ctx context.Context, nodeID, inboundID string) ([]string, error) {
	query := "SELECT DISTINCT entry_node_id FROM routes WHERE entry_node_id IS NOT NULL AND enabled = 1 AND landing_node_id = ?"
	args := []any{nodeID}
	if inboundID != "" {
		query = "SELECT DISTINCT entry_node_id FROM routes WHERE entry_node_id IS NOT NULL AND enabled = 1 AND (entry_inbound_id = ? OR landing_inbound_id = ?)"
		args = []any{inboundID, inboundID}
	}
	rows, err := s.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		entries = append(entries, id)
	}
	return entries, rows.Err()
}
