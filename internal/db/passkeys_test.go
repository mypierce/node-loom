package db

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
)

func TestPasskeyMigrationAndCRUD(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "panel.db")
	open := func() *Store {
		t.Helper()
		store, err := openTestStore(t, path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.Close() })
		return store
	}
	store := open()
	if _, err := store.ExecContext(ctx, "DROP TABLE passkeys"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ExecContext(ctx, "DELETE FROM settings WHERE key = ?", PasskeyUserID); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = open()
	if count, err := store.CountPasskeys(ctx); err != nil || count != 0 {
		t.Fatalf("initial passkey count = %d, err = %v", count, err)
	}
	handle, err := store.Setting(ctx, PasskeyUserID)
	if err != nil || len(handle.Value) == 0 || len(handle.Value) > 64 {
		t.Fatalf("invalid user handle: %v", err)
	}
	credentialID := []byte{0, 127, 255}
	credential := `{"authenticator":{"signCount":0}}`
	key, err := store.CreatePasskey(ctx, "Security key", credentialID, credential)
	if err != nil || key.ID == "" || key.CreatedAt <= 0 || key.LastUsedAt != 0 {
		t.Fatalf("create passkey = %+v, err = %v", key, err)
	}
	if _, err := store.CreatePasskey(ctx, "Duplicate", credentialID, credential); !errors.Is(err, ErrPasskeyExists) {
		t.Fatalf("create duplicate credential ID: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = open()
	if got, err := store.Setting(ctx, PasskeyUserID); err != nil || got != handle {
		t.Fatalf("user handle changed after reopen: %v", err)
	}
	actual, err := store.GetPasskeyByCredentialID(ctx, credentialID)
	if err != nil || actual.ID != key.ID || !bytes.Equal(actual.CredentialID, credentialID) || actual.CredentialJSON != credential {
		t.Fatalf("load passkey = %+v, err = %v", actual, err)
	}
	updated := `{"authenticator":{"signCount":5}}`
	if err := store.UpdatePasskeyCredential(ctx, key.ID, updated); err != nil {
		t.Fatal(err)
	}
	list, err := store.ListPasskeys(ctx)
	if err != nil || len(list) != 1 || list[0].CredentialJSON != updated || list[0].LastUsedAt < key.CreatedAt ||
		list[0].CreatedAt != key.CreatedAt || list[0].Name != key.Name {
		t.Fatalf("list updated passkeys = %+v, err = %v", list, err)
	}
	if err := store.DeletePasskey(ctx, key.ID); err != nil {
		t.Fatal(err)
	}
	if count, err := store.CountPasskeys(ctx); err != nil || count != 0 {
		t.Fatalf("passkey count after deletion = %d, err = %v", count, err)
	}
	if err := store.UpdatePasskeyCredential(ctx, key.ID, updated); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update deleted passkey: %v", err)
	}
}
