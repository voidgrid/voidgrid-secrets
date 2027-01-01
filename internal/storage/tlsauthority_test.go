package storage_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/voidgrid/voidgrid-secrets/internal/storage"
)

func TestTLSAuthority(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(filepath.Join(t.TempDir(), "voidgrid.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.TLSAuthorityCert(ctx); !errors.Is(err, storage.ErrNoTLSAuthority) {
		t.Errorf("before the upgrade: %v", err)
	}
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.TLSAuthorityCert(ctx); !errors.Is(err, storage.ErrNoTLSAuthority) {
		t.Errorf("before the first start: %v", err)
	}
	oldKey, newKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	if err := db.Unlock(ctx, oldKey); err != nil {
		t.Fatal(err)
	}
	first, created, err := db.TLSAuthority(ctx, oldKey)
	if err != nil || !created {
		t.Fatalf("created %v, %v", created, err)
	}
	keyDER, err := first.KeyDER()
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := db.SQL().QueryRowContext(ctx, `SELECT cert_pem || key_enc || key_nonce FROM tls_authority`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "PRIVATE") || strings.Contains(stored, string(keyDER)) {
		t.Error("the private key is stored readable")
	}

	if _, err := db.ChangeRootKey(ctx, oldKey, newKey); err != nil {
		t.Fatal(err)
	}
	again, created, err := db.TLSAuthority(ctx, newKey)
	if err != nil || created || !bytes.Equal(again.CertPEM, first.CertPEM) {
		t.Fatalf("after a root key change: created %v, %v", created, err)
	}
	if _, _, err := db.TLSAuthority(ctx, oldKey); err == nil {
		t.Error("still opens with the old root key")
	}

	// A certificate swapped in the database must not be served.
	other, err := db.NewTLSAuthority(ctx, newKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE tls_authority SET cert_pem = ?`, string(first.CertPEM)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.TLSAuthority(ctx, newKey); err == nil || !strings.Contains(err.Error(), "certificate -new") {
		t.Errorf("a swapped certificate: %v", err)
	}
	_ = other
}
