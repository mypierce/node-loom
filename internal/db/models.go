package db

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	ErrNotFound    = errors.New("not found")
	ErrNodeName    = errors.New("node name is required")
	ErrNodeRole    = errors.New("role must be line, landing, or both")
	ErrNodeNATMode = errors.New("nat_mode must be auto, direct, or nat")
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
)

type Node struct {
	ID         string `json:"id"`
	Token      string `json:"-"`
	PublicIPv4 string `json:"public_ipv4"`
	PublicIPv6 string `json:"public_ipv6"`
	LocalIPv4  string `json:"local_ipv4"`
	IsNAT      bool   `json:"is_nat"`
	Arch       string `json:"arch"`
	MachineID  string `json:"-"`
	CreatedAt  int64  `json:"created_at"`
	NodeFields
	NodeGeoIP
	geoIPNamePending bool
}

// IsNAT reports whether the node appears to be behind IPv4 NAT based on its
// local interface IPv4 and externally observed public IPv4.
func IsNAT(localIPv4, publicIPv4 string) bool {
	local, err := netip.ParseAddr(strings.TrimSpace(localIPv4))
	if err != nil {
		return false
	}
	local = local.Unmap()
	if !local.Is4() {
		return false
	}
	if pub, err := netip.ParseAddr(strings.TrimSpace(publicIPv4)); err == nil {
		pub = pub.Unmap()
		if pub.Is4() {
			return local != pub
		}
	}
	return local.IsPrivate() || cgnatPrefix.Contains(local)
}

type NodeGeoIP struct {
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	ISP         string `json:"isp"`
}

// ResolveNAT returns whether a node is NAT considering any explicit nat_mode override.
func ResolveNAT(natMode, localIPv4, publicIPv4 string) bool {
	switch strings.TrimSpace(natMode) {
	case "direct":
		return false
	case "nat":
		return true
	default:
		return IsNAT(localIPv4, publicIPv4)
	}
}

type NodeFields struct {
	Name         string `json:"name"`
	Role         string `json:"role"`
	Region       string `json:"region"`
	Tags         string `json:"tags"`
	OverrideHost string `json:"override_host"`
	NATMode      string `json:"nat_mode"`
}

type Setting struct {
	Key, Value string
}

const nodeColumns = `id, token, name, role, COALESCE(region, ''), COALESCE(tags, ''),
	COALESCE(public_ipv4, ''), COALESCE(public_ipv6, ''), COALESCE(local_ipv4, ''), COALESCE(nat_mode, ''), COALESCE(arch, ''),
	COALESCE(override_host, ''), created_at, COALESCE(machine_id, ''),
	COALESCE(country_code, ''), COALESCE(country, ''), COALESCE(isp, ''), geoip_name_pending`

func (f *NodeFields) normalize() error {
	f.Name = strings.TrimSpace(f.Name)
	f.Role = strings.TrimSpace(f.Role)
	f.Region = strings.TrimSpace(f.Region)
	f.Tags = strings.TrimSpace(f.Tags)
	f.OverrideHost = strings.TrimSpace(f.OverrideHost)
	f.NATMode = strings.TrimSpace(f.NATMode)
	if f.Name == "" {
		return ErrNodeName
	}
	switch f.Role {
	case "":
		f.Role = "both"
	case "line", "landing", "both":
	default:
		return ErrNodeRole
	}
	switch f.NATMode {
	case "", "auto":
		f.NATMode = ""
	case "direct", "nat":
	default:
		return ErrNodeNATMode
	}
	return nil
}

func newNode(fields NodeFields) (Node, error) {
	if err := fields.normalize(); err != nil {
		return Node{}, err
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return Node{}, err
	}
	return Node{ID: id.String(), Token: NewToken(), CreatedAt: time.Now().Unix(), NodeFields: fields}, nil
}

func (s *Store) CreateNode(ctx context.Context, fields NodeFields) (Node, error) {
	n, err := newNode(fields)
	if err != nil {
		return Node{}, err
	}
	_, err = s.ExecContext(ctx, `INSERT INTO nodes (id, token, name, role, region, tags, override_host, nat_mode, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, n.ID, n.Token, n.Name, n.Role, n.Region, n.Tags, n.OverrideHost, n.NATMode, n.CreatedAt)
	return n, err
}

func scanNode(row interface{ Scan(...any) error }) (Node, error) {
	var n Node
	err := row.Scan(&n.ID, &n.Token, &n.Name, &n.Role, &n.Region, &n.Tags,
		&n.PublicIPv4, &n.PublicIPv6, &n.LocalIPv4, &n.NATMode, &n.Arch, &n.OverrideHost, &n.CreatedAt,
		&n.MachineID, &n.CountryCode, &n.Country, &n.ISP, &n.geoIPNamePending)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	n.IsNAT = ResolveNAT(n.NATMode, n.LocalIPv4, n.PublicIPv4)
	return n, err
}

func (s *Store) Node(ctx context.Context, id string) (Node, error) {
	return scanNode(s.QueryRowContext(ctx, "SELECT "+nodeColumns+" FROM nodes WHERE id = ?", id))
}

func (s *Store) NodeByToken(ctx context.Context, token string) (Node, error) {
	return scanNode(s.QueryRowContext(ctx, "SELECT "+nodeColumns+" FROM nodes WHERE token = ?", token))
}

func (s *Store) ListNodes(ctx context.Context) ([]Node, error) {
	rows, err := s.QueryContext(ctx, "SELECT "+nodeColumns+" FROM nodes ORDER BY created_at, name, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	nodes := make([]Node, 0)
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

func (s *Store) UpdateNode(ctx context.Context, id string, fields NodeFields) (Node, error) {
	if err := fields.normalize(); err != nil {
		return Node{}, err
	}
	return scanNode(s.QueryRowContext(ctx, `UPDATE nodes SET
		name = ?, role = ?, region = ?, tags = ?, override_host = ?, nat_mode = ?,
		geoip_name_pending = geoip_name_pending AND name = ?
		WHERE id = ? RETURNING `+nodeColumns, fields.Name, fields.Role, fields.Region, fields.Tags, fields.OverrideHost,
		fields.NATMode, fields.Name, id))
}

func (s *Store) UpdateRegistration(ctx context.Context, id, token, arch, ipv4, ipv6, localIPv4 string) error {
	return requireRow(s.ExecContext(ctx, "UPDATE nodes SET arch = ?, public_ipv4 = ?, public_ipv6 = ?, local_ipv4 = COALESCE(NULLIF(?, ''), local_ipv4) WHERE id = ? AND token = ?",
		arch, ipv4, ipv6, localIPv4, id, token))
}

func (s *Store) DeleteNode(ctx context.Context, id string) error {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := requireRow(tx.ExecContext(ctx, "DELETE FROM nodes WHERE id = ?", id)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM settings WHERE key = ?", trafficPrefix+id); err != nil {
		return err
	}
	return tx.Commit()
}

func requireRow(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) Setting(ctx context.Context, key string) (Setting, error) {
	setting := Setting{Key: key}
	err := s.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&setting.Value)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return setting, err
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	return requireRow(s.ExecContext(ctx, "UPDATE settings SET value = ? WHERE key = ?", value, key))
}
