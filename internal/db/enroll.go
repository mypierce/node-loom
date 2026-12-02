package db

import (
	"cmp"
	"context"
	"database/sql"
	"strings"

	"pulse-relay/internal/geoip"
)

func (s *Store) EnrollmentToken(ctx context.Context) (string, error) {
	setting, err := s.Setting(ctx, EnrollToken)
	return setting.Value, err
}

func (s *Store) RotateEnrollmentToken(ctx context.Context) error {
	return s.SetSetting(ctx, EnrollToken, NewToken())
}

func (s *Store) NodeByMachineID(ctx context.Context, machineID string) (Node, error) {
	if machineID == "" {
		return Node{}, ErrNotFound
	}
	return scanNode(s.QueryRowContext(ctx, "SELECT "+nodeColumns+" FROM nodes WHERE machine_id = ? AND machine_id <> ''", machineID))
}

// EnrollNode preserves the identity and panel-managed fields on re-enrollment.
func (s *Store) EnrollNode(ctx context.Context, fields NodeFields, hostname, machineID, arch, ipv4, ipv6, localIPv4 string, location NodeGeoIP) (Node, error) {
	var namePending bool
	if strings.TrimSpace(fields.Name) == "" {
		name := location.SuggestedName()
		namePending = name == ""
		fields.Name = cmp.Or(name, strings.TrimSpace(hostname), "Node-Loom Agent")
	}
	node, err := newNode(fields)
	if err != nil {
		return Node{}, err
	}
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return Node{}, err
	}
	defer tx.Rollback()
	node, err = scanNode(tx.QueryRowContext(ctx, `INSERT INTO nodes
		(id, token, name, role, created_at, machine_id, arch, public_ipv4, public_ipv6, local_ipv4,
			country_code, country, isp, geoip_name_pending)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(machine_id) WHERE machine_id <> '' DO UPDATE SET
			arch = COALESCE(NULLIF(excluded.arch, ''), nodes.arch),
			public_ipv4 = COALESCE(NULLIF(excluded.public_ipv4, ''), nodes.public_ipv4),
			public_ipv6 = COALESCE(NULLIF(excluded.public_ipv6, ''), nodes.public_ipv6),
			local_ipv4 = COALESCE(NULLIF(excluded.local_ipv4, ''), nodes.local_ipv4),
			country_code = COALESCE(NULLIF(nodes.country_code, ''), excluded.country_code),
			country = COALESCE(NULLIF(nodes.country, ''), excluded.country),
			isp = COALESCE(NULLIF(nodes.isp, ''), excluded.isp)
		RETURNING `+nodeColumns,
		node.ID, node.Token, node.Name, node.Role, node.CreatedAt, machineID, arch, ipv4, ipv6, localIPv4,
		location.CountryCode, location.Country, location.ISP, namePending))
	if err != nil {
		return Node{}, err
	}
	if err := finishGeoIPName(ctx, tx, &node); err != nil {
		return Node{}, err
	}
	if err := tx.Commit(); err != nil {
		return Node{}, err
	}
	return node, nil
}

// UpdateNodeGeoIP fills missing fields and replaces an automatic fallback name when possible.
func (s *Store) UpdateNodeGeoIP(ctx context.Context, id string, location NodeGeoIP) error {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	node, err := scanNode(tx.QueryRowContext(ctx, `UPDATE nodes SET
		country_code = COALESCE(NULLIF(country_code, ''), ?),
		country = COALESCE(NULLIF(country, ''), ?),
		isp = COALESCE(NULLIF(isp, ''), ?)
		WHERE id = ? RETURNING `+nodeColumns, location.CountryCode, location.Country, location.ISP, id))
	if err != nil {
		return err
	}
	if err := finishGeoIPName(ctx, tx, &node); err != nil {
		return err
	}
	return tx.Commit()
}

func finishGeoIPName(ctx context.Context, tx *sql.Tx, node *Node) error {
	name := node.NodeGeoIP.SuggestedName()
	if !node.geoIPNamePending || name == "" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "UPDATE nodes SET name = ?, geoip_name_pending = 0 WHERE id = ?", name, node.ID); err != nil {
		return err
	}
	node.Name = name
	node.geoIPNamePending = false
	return nil
}

func (location NodeGeoIP) SuggestedName() string {
	if location.CountryCode == "" || location.ISP == "" {
		return ""
	}
	return geoip.CountryFlag(location.CountryCode) + " " + location.CountryCode + " · " + location.ISP
}
