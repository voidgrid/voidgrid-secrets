package storage

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
)

// auditCutoff is the oldest time an entry may have and still be kept.
func auditCutoff(days int) time.Time {
	return time.Now().Add(-time.Duration(days) * 24 * time.Hour)
}

// CountOlderThan returns how many entries keeping only days would delete.
func (r *AuditRepo) CountOlderThan(ctx context.Context, days int) (int64, error) {
	keep, err := firstKept(ctx, r.db.sql, auditCutoff(days))
	if err != nil {
		return 0, err
	}
	var n int64
	if err := r.db.sql.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE id < ?`, keep).Scan(&n); err != nil {
		return 0, fmt.Errorf("storage: count old audit entries: %w", err)
	}
	return n, nil
}

// PruneOlderThan deletes entries older than days and records that it did.
func (r *AuditRepo) PruneOlderThan(ctx context.Context, days int) error {
	n, err := r.Prune(ctx, auditCutoff(days))
	if err != nil {
		return err
	}
	if n > 0 {
		audit.Record(ctx, r, audit.Event{
			Actor: audit.System(), Action: audit.AuditPruned, ResourceType: "audit",
			Details: map[string]string{"deleted": strconv.FormatInt(n, 10), "older_than_days": strconv.Itoa(days)},
		})
	}
	return nil
}
