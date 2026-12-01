package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

const subscriptionShareSchema = `
CREATE TABLE IF NOT EXISTS subscription_shares (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL,
    expires_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS subscription_share_routes (
    share_id TEXT NOT NULL REFERENCES subscription_shares(id) ON DELETE CASCADE,
    route_id TEXT NOT NULL REFERENCES routes(id) ON DELETE CASCADE,
    PRIMARY KEY (share_id, route_id)
);
CREATE INDEX IF NOT EXISTS subscription_share_routes_route ON subscription_share_routes(route_id);
`

const SubscriptionShareTokenPrefix = "s-"

var ErrShareFields = errors.New("invalid subscription share name or expiration")

type SubscriptionShareFields struct {
	Name      string   `json:"name"`
	RouteIDs  []string `json:"route_ids"`
	Enabled   bool     `json:"enabled"`
	ExpiresAt int64    `json:"expires_at"`
}

type SubscriptionShare struct {
	ID        string `json:"id"`
	CreatedAt int64  `json:"created_at"`
	SubscriptionShareFields
}

const subscriptionShareColumns = `id, name, enabled, expires_at, created_at,
	(SELECT json_group_array(route_id) FROM subscription_share_routes WHERE share_id = subscription_shares.id)`

func scanSubscriptionShare(row interface{ Scan(...any) error }) (SubscriptionShare, error) {
	var share SubscriptionShare
	var routeIDs string
	err := row.Scan(&share.ID, &share.Name, &share.Enabled, &share.ExpiresAt, &share.CreatedAt, &routeIDs)
	if errors.Is(err, sql.ErrNoRows) {
		return SubscriptionShare{}, ErrNotFound
	}
	if err != nil {
		return SubscriptionShare{}, err
	}
	return share, json.Unmarshal([]byte(routeIDs), &share.RouteIDs)
}

func (s *Store) ListSubscriptionShares(ctx context.Context) ([]SubscriptionShare, error) {
	rows, err := s.QueryContext(ctx, "SELECT "+subscriptionShareColumns+" FROM subscription_shares ORDER BY created_at, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	shares := make([]SubscriptionShare, 0)
	for rows.Next() {
		share, err := scanSubscriptionShare(rows)
		if err != nil {
			return nil, err
		}
		shares = append(shares, share)
	}
	return shares, rows.Err()
}

func (s *Store) SaveSubscriptionShare(ctx context.Context, id string, fields SubscriptionShareFields) (SubscriptionShare, error) {
	fields.Name = strings.TrimSpace(fields.Name)
	if fields.Name == "" || utf8.RuneCountInString(fields.Name) > 120 || fields.ExpiresAt < 0 {
		return SubscriptionShare{}, ErrShareFields
	}
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return SubscriptionShare{}, err
	}
	defer tx.Rollback()
	if id == "" {
		generated, err := uuid.NewRandom()
		if err != nil {
			return SubscriptionShare{}, err
		}
		id = generated.String()
		if _, err := tx.ExecContext(ctx, `INSERT INTO subscription_shares (id, name, token, enabled, expires_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?)`, id, fields.Name, SubscriptionShareTokenPrefix+NewToken(), fields.Enabled,
			fields.ExpiresAt, time.Now().Unix()); err != nil {
			return SubscriptionShare{}, err
		}
	} else {
		if err := requireRow(tx.ExecContext(ctx, `UPDATE subscription_shares SET name = ?, enabled = ?, expires_at = ? WHERE id = ?`,
			fields.Name, fields.Enabled, fields.ExpiresAt, id)); err != nil {
			return SubscriptionShare{}, err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM subscription_share_routes WHERE share_id = ?", id); err != nil {
			return SubscriptionShare{}, err
		}
	}
	seen := make(map[string]bool, len(fields.RouteIDs))
	for _, routeID := range fields.RouteIDs {
		if seen[routeID] {
			continue
		}
		if err := requireRow(tx.ExecContext(ctx, `INSERT INTO subscription_share_routes (share_id, route_id)
			SELECT ?, id FROM routes WHERE id = ?`, id, routeID)); err != nil {
			return SubscriptionShare{}, routeReference("route_ids", err)
		}
		seen[routeID] = true
	}
	share, err := scanSubscriptionShare(tx.QueryRowContext(ctx, "SELECT "+subscriptionShareColumns+" FROM subscription_shares WHERE id = ?", id))
	if err != nil {
		return SubscriptionShare{}, err
	}
	return share, tx.Commit()
}

func (s *Store) SubscriptionShareToken(ctx context.Context, id string, rotate bool) (string, error) {
	query := "SELECT token FROM subscription_shares WHERE id = ?"
	args := []any{id}
	if rotate {
		query = "UPDATE subscription_shares SET token = ? WHERE id = ? RETURNING token"
		args = []any{SubscriptionShareTokenPrefix + NewToken(), id}
	}
	var token string
	err := s.QueryRowContext(ctx, query, args...).Scan(&token)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return token, err
}

// SharedSubscriptionInputs checks the link and loads only its assigned routes in the same snapshot.
func (s *Store) SharedSubscriptionInputs(ctx context.Context, token string) (SubscriptionInputs, int64, error) {
	tx, err := s.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return SubscriptionInputs{}, 0, err
	}
	defer tx.Rollback()
	var id string
	var expiresAt int64
	err = tx.QueryRowContext(ctx, `SELECT id, expires_at FROM subscription_shares
		WHERE token = ? AND enabled = 1 AND (expires_at = 0 OR expires_at > ?)`, token, time.Now().Unix()).Scan(&id, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	if err != nil {
		return SubscriptionInputs{}, 0, err
	}
	inputs, err := readSubscriptionInputs(ctx, tx, `WHERE enabled = 1 AND id IN
		(SELECT route_id FROM subscription_share_routes WHERE share_id = ?)`, []any{id})
	if err != nil {
		return SubscriptionInputs{}, 0, err
	}
	return inputs, expiresAt, tx.Commit()
}
