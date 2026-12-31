package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
)

// The audit log's check: every entry carries a MAC over itself and the MAC
// before it, and audit_chain records, under a MAC of its own, where the
// chain starts and ends. Changing, removing or inserting an entry without
// the key breaks it. The key is in the database encrypted by the root key,
// so this catches someone who can write to the file but not someone who
// controls the server; nor can it notice a whole older copy being put back.

// chainEntry is the stored form of an audit entry, as its MAC covers it.
type chainEntry struct {
	id           int64
	actorType    string
	actorID      int64
	action       string
	resourceType string
	resourceID   *int64
	metadata     string
	createdAt    string
}

func macOf(key []byte, fields ...any) (string, error) {
	msg, err := json.Marshal(fields)
	if err != nil {
		return "", fmt.Errorf("storage: encode for audit check: %w", err)
	}
	return crypto.MAC(key, msg), nil
}

func (e chainEntry) mac(key []byte, previous string) (string, error) {
	return macOf(key, "entry", previous, e.id, e.actorType, e.actorID, e.action, e.resourceType, e.resourceID, e.metadata, e.createdAt)
}

// chainState is the audit_chain row.
type chainState struct {
	startedAt string
	firstID   int64
	prunedMAC string
	lastID    int64
	lastMAC   string
	problem   string
	mac       string
}

func (s chainState) sign(key []byte) (string, error) {
	return macOf(key, "state", s.startedAt, s.firstID, s.prunedMAC, s.lastID, s.lastMAC, s.problem)
}

// loadChain reads the chain's state. A missing or altered one comes back
// with a problem set, never as an error, so entries can still be recorded.
func loadChain(ctx context.Context, q querier, key []byte) (chainState, error) {
	var s chainState
	err := q.QueryRowContext(ctx,
		`SELECT started_at, first_id, pruned_mac, last_id, last_mac, problem, mac FROM audit_chain WHERE id = 1`).
		Scan(&s.startedAt, &s.firstID, &s.prunedMAC, &s.lastID, &s.lastMAC, &s.problem, &s.mac)
	if errors.Is(err, sql.ErrNoRows) {
		return chainState{startedAt: nowTimestamp(), problem: "the record of where the log starts and ends was deleted"}, nil
	}
	if err != nil {
		return s, fmt.Errorf("storage: read audit chain: %w", err)
	}
	want, err := s.sign(key)
	if err != nil {
		return s, err
	}
	if !crypto.MACEqual(want, s.mac) {
		s.problem = "the record of where the log starts and ends was changed"
	}
	return s, nil
}

func (s chainState) save(ctx context.Context, q querier, key []byte) error {
	mac, err := s.sign(key)
	if err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx,
		`INSERT OR REPLACE INTO audit_chain (id, started_at, first_id, pruned_mac, last_id, last_mac, problem, mac) VALUES (1, ?, ?, ?, ?, ?, ?, ?)`,
		s.startedAt, s.firstID, s.prunedMAC, s.lastID, s.lastMAC, s.problem, mac); err != nil {
		return fmt.Errorf("storage: write audit chain: %w", err)
	}
	return nil
}

// startChain begins a new chain after the entries there are now, which stay
// but are no longer covered.
func startChain(ctx context.Context, q querier, key []byte) error {
	var last int64
	if err := q.QueryRowContext(ctx,
		`SELECT max(COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'), 0), COALESCE((SELECT max(id) FROM audit_log), 0))`).Scan(&last); err != nil {
		return fmt.Errorf("storage: start audit chain: %w", err)
	}
	if _, err := q.ExecContext(ctx, `UPDATE audit_log SET mac = NULL WHERE mac IS NOT NULL`); err != nil {
		return fmt.Errorf("storage: start audit chain: %w", err)
	}
	return chainState{startedAt: nowTimestamp(), firstID: last + 1, lastID: last}.save(ctx, q, key)
}

// appendEntry records e (its id is assigned here) at the end of the chain.
// Without a key it is recorded unchained, which only a database that was
// never unlocked allows.
func (db *DB) appendEntry(ctx context.Context, tx querier, e chainEntry) error {
	res, err := tx.ExecContext(ctx,
		`INSERT INTO audit_log (actor_type, actor_id, action, resource_type, resource_id, metadata, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		e.actorType, e.actorID, e.action, e.resourceType, e.resourceID, e.metadata, e.createdAt)
	if err != nil {
		return err
	}
	if db.auditKey == nil {
		if fp, err := recordedFingerprint(ctx, tx); err != nil {
			return err
		} else if fp != "" {
			return errors.New("the database wasn't unlocked")
		}
		return nil
	}
	if e.id, err = res.LastInsertId(); err != nil {
		return err
	}
	state, err := loadChain(ctx, tx, db.auditKey)
	if err != nil {
		return err
	}
	mac, err := e.mac(db.auditKey, state.lastMAC)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE audit_log SET mac = ? WHERE id = ?`, mac, e.id); err != nil {
		return err
	}
	state.lastID, state.lastMAC = e.id, mac
	return state.save(ctx, tx, db.auditKey)
}

// AuditCheck is the result of checking the audit log.
type AuditCheck struct {
	At time.Time
	// StartedAt is since when entries are covered.
	StartedAt time.Time
	// Covered and Before count entries the check covers, and older ones.
	Covered, Before int64
	// Problem is empty if every covered entry is as it was written.
	Problem string
}

func verifyChain(ctx context.Context, q querier, key []byte) (AuditCheck, error) {
	res := AuditCheck{At: time.Now()}
	state, err := loadChain(ctx, q, key)
	if err != nil {
		return res, err
	}
	res.Problem = state.problem
	if res.StartedAt, err = parseTimestamp(state.startedAt); err != nil {
		res.StartedAt = time.Time{}
	}
	previous, last := state.prunedMAC, state.firstID-1
	err = eachEntry(ctx, q, func(e chainEntry, mac string) error {
		if e.id < state.firstID {
			res.Before++
			return nil
		}
		res.Covered++
		want, err := e.mac(key, previous)
		if err != nil {
			return err
		}
		if !crypto.MACEqual(want, mac) && res.Problem == "" {
			res.Problem = fmt.Sprintf("entry %d was changed or added, or one before it was removed", e.id)
		}
		previous, last = mac, e.id
		return nil
	})
	if err != nil {
		return res, err
	}
	if res.Problem == "" && res.Covered > 0 && last != state.lastID || res.Problem == "" && previous != state.lastMAC {
		res.Problem = "the newest entries were removed"
	}
	return res, nil
}

func eachEntry(ctx context.Context, q querier, fn func(e chainEntry, mac string) error) error {
	rows, err := q.QueryContext(ctx,
		`SELECT id, actor_type, actor_id, action, resource_type, resource_id, metadata, created_at, COALESCE(mac, '') FROM audit_log ORDER BY id`)
	if err != nil {
		return fmt.Errorf("storage: read audit log: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			e   chainEntry
			mac string
		)
		if err := rows.Scan(&e.id, &e.actorType, &e.actorID, &e.action, &e.resourceType, &e.resourceID, &e.metadata, &e.createdAt, &mac); err != nil {
			return fmt.Errorf("storage: read audit log: %w", err)
		}
		if err := fn(e, mac); err != nil {
			return err
		}
	}
	return rows.Err()
}

// rekeyChain recomputes an intact chain under a new key.
func rekeyChain(ctx context.Context, tx querier, key []byte) error {
	var state chainState
	if err := tx.QueryRowContext(ctx, `SELECT started_at, first_id, pruned_mac, last_id FROM audit_chain WHERE id = 1`).
		Scan(&state.startedAt, &state.firstID, &state.prunedMAC, &state.lastID); err != nil {
		return fmt.Errorf("storage: read audit chain: %w", err)
	}
	state.lastMAC = state.prunedMAC
	type newMAC struct {
		id  int64
		mac string
	}
	var macs []newMAC
	if err := eachEntry(ctx, tx, func(e chainEntry, _ string) error {
		if e.id < state.firstID {
			return nil
		}
		mac, err := e.mac(key, state.lastMAC)
		if err != nil {
			return err
		}
		state.lastMAC = mac
		macs = append(macs, newMAC{e.id, mac})
		return nil
	}); err != nil {
		return err
	}
	for _, m := range macs {
		if _, err := tx.ExecContext(ctx, `UPDATE audit_log SET mac = ? WHERE id = ?`, m.mac, m.id); err != nil {
			return fmt.Errorf("storage: write audit chain: %w", err)
		}
	}
	return state.save(ctx, tx, key)
}

// Check verifies the audit log and remembers the result for LastCheck. A
// problem is also kept in the database, so that deleting old entries or
// adding new ones can't hide it, until AcceptProblem.
func (r *AuditRepo) Check(ctx context.Context) (AuditCheck, error) {
	var res AuditCheck
	if r.db.auditKey == nil {
		return res, errors.New("storage: check audit log: the database wasn't unlocked")
	}
	err := r.db.inTx(ctx, func(tx querier) error {
		var err error
		res, err = r.db.checkAndKeep(ctx, tx)
		return err
	})
	if err != nil {
		return res, fmt.Errorf("storage: check audit log: %w", err)
	}
	r.mu.Lock()
	r.lastCheck = &res
	r.mu.Unlock()
	return res, nil
}

// checkAndKeep verifies the chain and, for a problem not yet kept in its
// state, keeps it and records that it was found.
func (db *DB) checkAndKeep(ctx context.Context, tx querier) (AuditCheck, error) {
	res, err := verifyChain(ctx, tx, db.auditKey)
	if err != nil || res.Problem == "" {
		return res, err
	}
	var kept string
	if err := tx.QueryRowContext(ctx, `SELECT problem FROM audit_chain WHERE id = 1`).Scan(&kept); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return res, err
	}
	state, err := loadChain(ctx, tx, db.auditKey)
	if err != nil {
		return res, err
	}
	if kept == res.Problem && state.problem == kept {
		return res, nil
	}
	state.problem = res.Problem
	if err := state.save(ctx, tx, db.auditKey); err != nil {
		return res, err
	}
	meta, err := json.Marshal(map[string]string{"problem": res.Problem})
	if err != nil {
		return res, err
	}
	return res, db.appendEntry(ctx, tx, chainEntry{
		actorType: audit.ActorSystem, action: audit.AuditCheckFailed, resourceType: "audit",
		metadata: string(meta), createdAt: nowTimestamp(),
	})
}

// LastCheck returns the newest result of Check, or nil before the first.
func (r *AuditRepo) LastCheck() *AuditCheck {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastCheck
}

// AcceptProblem starts the check over: the entries there are now stay, no
// longer covered, and the problem accepted is recorded.
func (r *AuditRepo) AcceptProblem(ctx context.Context) error {
	if r.db.auditKey == nil {
		return errors.New("storage: accept audit problem: the database wasn't unlocked")
	}
	err := r.db.inTx(ctx, func(tx querier) error {
		res, err := verifyChain(ctx, tx, r.db.auditKey)
		if err != nil {
			return err
		}
		if res.Problem == "" {
			return errors.New("the log has no problem to accept")
		}
		if err := startChain(ctx, tx, r.db.auditKey); err != nil {
			return err
		}
		meta, err := json.Marshal(map[string]string{"problem": res.Problem})
		if err != nil {
			return err
		}
		return r.db.appendEntry(ctx, tx, chainEntry{
			actorType: audit.ActorSystem, action: audit.AuditProblemAccepted, resourceType: "audit",
			metadata: string(meta), createdAt: nowTimestamp(),
		})
	})
	if err != nil {
		return fmt.Errorf("storage: accept audit problem: %w", err)
	}
	return nil
}

// inTx runs fn in a transaction, undone if fn fails.
func (db *DB) inTx(ctx context.Context, fn func(tx querier) error) error {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
