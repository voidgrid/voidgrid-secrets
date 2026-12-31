package storage

import (
	"context"
	"testing"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
)

func logSome(t *testing.T, db *DB, n int) {
	t.Helper()
	for range n {
		if err := NewAuditRepo(db).Log(context.Background(), audit.Event{
			Actor: audit.User(1), Action: audit.SecretReveal, ResourceType: "secret", ResourceID: 1, Details: map[string]string{"via": "web"},
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func problem(t *testing.T, db *DB) string {
	t.Helper()
	res, err := NewAuditRepo(db).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return res.Problem
}

// Entry 1 is from before the check; 2 to 6 are covered.
func TestAuditCheckFindsChanges(t *testing.T) {
	for name, tamper := range map[string]string{
		"changed action":     `UPDATE audit_log SET action = 'login' WHERE id = 4`,
		"changed details":    `UPDATE audit_log SET metadata = '{}' WHERE id = 6`,
		"changed time":       `UPDATE audit_log SET created_at = '2026-01-01T00:00:00.000Z' WHERE id = 2`,
		"changed resource":   `UPDATE audit_log SET resource_id = NULL WHERE id = 3`,
		"removed oldest":     `DELETE FROM audit_log WHERE id = 2`,
		"removed middle":     `DELETE FROM audit_log WHERE id = 4`,
		"removed newest":     `DELETE FROM audit_log WHERE id = 6`,
		"removed all":        `DELETE FROM audit_log`,
		"added at the end":   `INSERT INTO audit_log (actor_type, actor_id, action, resource_type, created_at) VALUES ('user', 1, 'login', 'user', '2026-01-01T00:00:00.000Z')`,
		"check value erased": `UPDATE audit_log SET mac = NULL WHERE id = 5`,
		"swapped entries":    `UPDATE audit_log SET id = CASE id WHEN 3 THEN 104 ELSE id END`,
		"end moved back":     `UPDATE audit_chain SET last_id = 5, last_mac = (SELECT mac FROM audit_log WHERE id = 5)`,
		"start moved":        `UPDATE audit_chain SET first_id = 7`,
		"chain deleted":      `DELETE FROM audit_chain`,
	} {
		t.Run(name, func(t *testing.T) {
			db := upgraded(t)
			logSome(t, db, 5)
			if p := problem(t, db); p != "" {
				t.Fatalf("untouched log: %s", p)
			}
			mustExec(t, db, tamper)

			// Entries recorded before anyone checks must not hide it.
			logSome(t, db, 2)
			if problem(t, db) == "" {
				t.Fatal("not noticed")
			}
			// Nor may deleting every old entry.
			if _, err := NewAuditRepo(db).Prune(context.Background(), time.Now().Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			logSome(t, db, 1)
			if problem(t, db) == "" {
				t.Fatal("gone after pruning")
			}
			if err := NewAuditRepo(db).AcceptProblem(context.Background()); err != nil {
				t.Fatal(err)
			}
			logSome(t, db, 2)
			if p := problem(t, db); p != "" {
				t.Fatalf("after accepting: %s", p)
			}
		})
	}
}

func TestAuditProblemIsRecordedOnce(t *testing.T) {
	db := upgraded(t)
	logSome(t, db, 3)
	mustExec(t, db, `DELETE FROM audit_log WHERE id = 3`)
	for range 3 {
		if problem(t, db) == "" {
			t.Fatal("not noticed")
		}
	}
	entries, err := NewAuditRepo(db).List(context.Background(), AuditFilter{Action: audit.AuditCheckFailed})
	if err != nil || len(entries) != 1 {
		t.Fatalf("%d entries, %v; want 1", len(entries), err)
	}
}

func TestAuditCheckSurvivesPruning(t *testing.T) {
	ctx := context.Background()
	db := upgraded(t)
	repo := NewAuditRepo(db)
	for _, days := range []int{40, 30, 20, 1} {
		if err := db.inTx(ctx, func(tx querier) error {
			return db.appendEntry(ctx, tx, chainEntry{actorType: "user", actorID: 1, action: "login", resourceType: "user", metadata: "{}", createdAt: formatTimestamp(time.Now().AddDate(0, 0, -days))})
		}); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(t, db, `UPDATE audit_log SET created_at = '2020-01-01T00:00:00.000Z' WHERE id = 1`)
	if n, err := repo.CountOlderThan(ctx, 14); err != nil || n != 4 {
		t.Fatalf("count = %d, %v; want 4", n, err)
	}
	if err := repo.PruneOlderThan(ctx, 14); err != nil {
		t.Fatal(err)
	}
	logSome(t, db, 2)
	res, err := repo.Check(ctx)
	if err != nil || res.Problem != "" || res.Covered != 4 || res.Before != 0 {
		t.Fatalf("check = %+v, %v", res, err)
	}
	if _, err := repo.Prune(ctx, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if p := problem(t, db); p != "" {
		t.Fatalf("after pruning everything: %s", p)
	}
}

// An entry dated in the future by a wrong clock must not stop pruning.
func TestPruneIgnoresFutureEntries(t *testing.T) {
	ctx := context.Background()
	db := upgraded(t)
	mustExec(t, db, `UPDATE audit_log SET created_at = '2099-01-01T00:00:00.000Z' WHERE id = 1`)
	mustExec(t, db, `INSERT INTO audit_log (id, actor_type, actor_id, action, resource_type, created_at) VALUES (0, 'user', 1, 'login', 'user', '2020-01-01T00:00:00.000Z')`)
	logSome(t, db, 1)
	if n, err := NewAuditRepo(db).Prune(ctx, time.Now().AddDate(0, 0, -14)); err != nil || n != 2 {
		t.Fatalf("pruned %d, %v; want 2", n, err)
	}
}
