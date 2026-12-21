package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/voidgrid/voidgrid-secrets/migrations"
)

// The upgrade clears expiries still in the future and leaves expired tokens
// expired.
func TestClearTokenExpiryMigration(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	ctx := context.Background()
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	repo := NewTokenRepo(db)
	past, future := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	_, expired, err := repo.Create(ctx, "expired", &past)
	if err != nil {
		t.Fatal(err)
	}
	_, pending, err := repo.Create(ctx, "pending", &future)
	if err != nil {
		t.Fatal(err)
	}

	raw, err := migrations.FS.ReadFile("0004_clear_token_expiry.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range splitStatements(string(raw)) {
		if _, err := db.sql.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}

	if got, err := repo.Get(ctx, expired.ID); err != nil || !got.Expired() {
		t.Fatalf("expired token: %+v (%v), want still expired", got, err)
	}
	if got, err := repo.Get(ctx, pending.ID); err != nil || got.ExpiresAt != nil {
		t.Fatalf("unexpired token: %+v (%v), want no expiry", got, err)
	}
}
