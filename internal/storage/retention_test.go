package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestPruneOlderThanKeepsRecentEntries(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	ctx := context.Background()
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for _, age := range []int{10, 1} {
		at := formatTimestamp(time.Now().Add(-time.Duration(age) * 24 * time.Hour))
		if _, err := db.sql.ExecContext(ctx, `INSERT INTO audit_log (actor_type, actor_id, action, resource_type, metadata, created_at)
			VALUES ('system', 0, 'login', 'user', '{}', ?)`, at); err != nil {
			t.Fatal(err)
		}
	}
	repo := NewAuditRepo(db)
	if n, err := repo.CountOlderThan(ctx, 7); err != nil || n != 1 {
		t.Fatalf("count = %d (%v), want 1", n, err)
	}
	if err := repo.PruneOlderThan(ctx, 7); err != nil {
		t.Fatal(err)
	}
	// The recent entry plus the record of the pruning.
	entries, err := repo.List(ctx, AuditFilter{Limit: 10})
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries = %d (%v), want 2", len(entries), err)
	}
}
