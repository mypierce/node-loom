package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
)

var ErrPasskeyExists = errors.New("passkey already registered")

type Passkey struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	CredentialID   []byte `json:"-"`
	CredentialJSON string `json:"-"`
	CreatedAt      int64  `json:"created_at"`
	LastUsedAt     int64  `json:"last_used_at"`
}

const passkeyColumns = "id, name, credential_id, credential_json, created_at, last_used_at"

func scanPasskey(row interface{ Scan(...any) error }) (Passkey, error) {
	var passkey Passkey
	err := row.Scan(&passkey.ID, &passkey.Name, &passkey.CredentialID, &passkey.CredentialJSON,
		&passkey.CreatedAt, &passkey.LastUsedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return passkey, err
}

func (s *Store) ListPasskeys(ctx context.Context) ([]Passkey, error) {
	rows, err := s.QueryContext(ctx, "SELECT "+passkeyColumns+" FROM passkeys ORDER BY created_at, name, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	passkeys := make([]Passkey, 0)
	for rows.Next() {
		passkey, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		passkeys = append(passkeys, passkey)
	}
	return passkeys, rows.Err()
}

func (s *Store) CreatePasskey(ctx context.Context, name string, credentialID []byte, credentialJSON string) (Passkey, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return Passkey{}, err
	}
	passkey, err := scanPasskey(s.QueryRowContext(ctx, `INSERT INTO passkeys (id, name, credential_id, credential_json, created_at)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT(credential_id) DO NOTHING RETURNING `+passkeyColumns,
		id.String(), name, credentialID, credentialJSON, time.Now().Unix()))
	if errors.Is(err, ErrNotFound) {
		err = ErrPasskeyExists
	}
	return passkey, err
}

func (s *Store) GetPasskeyByCredentialID(ctx context.Context, credentialID []byte) (Passkey, error) {
	return scanPasskey(s.QueryRowContext(ctx, "SELECT "+passkeyColumns+" FROM passkeys WHERE credential_id = ?", credentialID))
}

func (s *Store) UpdatePasskeyCredential(ctx context.Context, id string, credentialJSON string) error {
	return requireRow(s.ExecContext(ctx, "UPDATE passkeys SET credential_json = ?, last_used_at = ? WHERE id = ?",
		credentialJSON, time.Now().Unix(), id))
}

func (s *Store) DeletePasskey(ctx context.Context, id string) error {
	return requireRow(s.ExecContext(ctx, "DELETE FROM passkeys WHERE id = ?", id))
}

func (s *Store) CountPasskeys(ctx context.Context) (int, error) {
	var count int
	err := s.QueryRowContext(ctx, "SELECT count(*) FROM passkeys").Scan(&count)
	return count, err
}
