package db

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// Per-node totals are stored in settings to keep the four-table schema intact.
const trafficPrefix = "node_traffic:"

type Traffic struct {
	RXTotal uint64 `json:"rx_total"`
	TXTotal uint64 `json:"tx_total"`
}

func (s *Store) LoadTraffic(ctx context.Context) (map[string]Traffic, error) {
	rows, err := s.QueryContext(ctx, "SELECT key, value FROM settings WHERE key GLOB ?", trafficPrefix+"*")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	totals := make(map[string]Traffic)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		var sample Traffic
		if err := json.Unmarshal([]byte(value), &sample); err != nil {
			return nil, fmt.Errorf("decode traffic for %s: %w", key, err)
		}
		totals[strings.TrimPrefix(key, trafficPrefix)] = sample
	}
	return totals, rows.Err()
}

func (s *Store) SaveTraffic(ctx context.Context, totals map[string]Traffic) error {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO settings (key, value)
		SELECT ?, ? WHERE EXISTS (SELECT 1 FROM nodes WHERE id = ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value WHERE value != excluded.value`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for id, sample := range totals {
		value, err := json.Marshal(sample)
		if err != nil {
			return err
		}
		if _, err := stmt.ExecContext(ctx, trafficPrefix+id, string(value), id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
