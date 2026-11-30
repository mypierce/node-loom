package db

import "context"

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
func (s *Store) EnrollNode(ctx context.Context, fields NodeFields, machineID, arch, ipv4, ipv6, localIPv4 string, location NodeGeoIP) (Node, error) {
	node, err := newNode(fields)
	if err != nil {
		return Node{}, err
	}
	return scanNode(s.QueryRowContext(ctx, `INSERT INTO nodes
		(id, token, name, role, created_at, machine_id, arch, public_ipv4, public_ipv6, local_ipv4, country_code, country, isp)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
		location.CountryCode, location.Country, location.ISP))
}

// UpdateNodeGeoIP fills missing fields without overwriting existing metadata.
func (s *Store) UpdateNodeGeoIP(ctx context.Context, id string, location NodeGeoIP) error {
	return requireRow(s.ExecContext(ctx, `UPDATE nodes SET
		country_code = COALESCE(NULLIF(country_code, ''), ?),
		country = COALESCE(NULLIF(country, ''), ?),
		isp = COALESCE(NULLIF(isp, ''), ?)
		WHERE id = ?`, location.CountryCode, location.Country, location.ISP, id))
}
