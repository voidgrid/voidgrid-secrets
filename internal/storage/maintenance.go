package storage

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// CheckLegacy refuses to start against a data directory that holds the
// old rqlite store but no SQLite database: starting anyway would show the
// first-run setup wizard over an empty database while the real data sits
// unread next to it.
func CheckLegacy(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	legacy := filepath.Join(filepath.Dir(path), "rqlite")
	if st, err := os.Stat(legacy); err == nil && st.IsDir() {
		return fmt.Errorf("found an old rqlite data directory (%s) but no database at %s: this version keeps everything in one SQLite file - export the old data first, see docs/deployment.md, \"Moving from rqlite\"", legacy, path)
	}
	return nil
}

// CheckIntegrity returns problems SQLite reports with the database file or
// with foreign-key relationships; none means it looks healthy.
func (db *DB) CheckIntegrity(ctx context.Context) ([]string, error) {
	var problems []string
	qr, err := db.queryString(ctx, "PRAGMA quick_check")
	if err != nil {
		return nil, fmt.Errorf("storage: integrity check: %w", err)
	}
	for qr.Next() {
		var line string
		if err := qr.Scan(&line); err != nil {
			return nil, fmt.Errorf("storage: integrity check: %w", err)
		}
		if line != "ok" {
			problems = append(problems, "integrity: "+line)
		}
	}
	fk, err := db.queryString(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return nil, fmt.Errorf("storage: foreign key check: %w", err)
	}
	for fk.Next() {
		var table, rowid, parent, idx any
		if err := fk.Scan(&table, &rowid, &parent, &idx); err != nil {
			return nil, fmt.Errorf("storage: foreign key check: %w", err)
		}
		problems = append(problems, fmt.Sprintf("foreign key: row %v of %v has no parent in %v", rowid, table, parent))
	}
	return problems, nil
}

// Count is how many rows one kind of record has.
type Count struct {
	Name string
	Rows int64
}

// Counts returns how many secrets, tokens, grants and audit entries there
// are, to compare a copy with its original.
func (db *DB) Counts(ctx context.Context) ([]Count, error) {
	kinds := []struct{ name, query string }{
		{"secrets", "SELECT count(*) FROM secrets"},
		{"tokens", "SELECT count(*) FROM machine_tokens"},
		{"grants", "SELECT count(*) FROM machine_token_grants"},
		{"audit entries", "SELECT count(*) FROM audit_log"},
	}
	counts := make([]Count, 0, len(kinds))
	for _, k := range kinds {
		c := Count{Name: k.name}
		if err := db.sql.QueryRowContext(ctx, k.query).Scan(&c.Rows); err != nil {
			return nil, fmt.Errorf("storage: count %s: %w", k.name, err)
		}
		counts = append(counts, c)
	}
	return counts, nil
}

// upgradeCopiesKept is how many of the copies made before upgrades stay.
const upgradeCopiesKept = 2

// SafetyCopy writes a copy of the database beside it, named after why it
// was made and when, checks that the copy is healthy, and returns its path.
func (db *DB) SafetyCopy(ctx context.Context, why string) (string, error) {
	path := fmt.Sprintf("%s.%s-%s", db.path, why, time.Now().UTC().Format("20060102T150405.000Z"))
	if err := db.BackupTo(ctx, path); err != nil {
		return "", err
	}
	problems, err := checkCopy(ctx, path)
	if err == nil && len(problems) > 0 {
		err = fmt.Errorf("storage: the copy %s is damaged: %s", path, problems[0])
	}
	if err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func checkCopy(ctx context.Context, path string) ([]string, error) {
	db, err := OpenReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return db.CheckIntegrity(ctx)
}

// removeOldUpgradeCopies keeps the newest upgradeCopiesKept.
func (db *DB) removeOldUpgradeCopies() error {
	copies, err := filepath.Glob(db.path + ".before-upgrade-*Z")
	if err != nil {
		return err
	}
	sort.Strings(copies)
	for len(copies) > upgradeCopiesKept {
		if err := os.Remove(copies[0]); err != nil {
			return err
		}
		copies = copies[1:]
	}
	return nil
}

// BackupTo writes a consistent, standalone copy of the database to path
// (which must not exist) with mode 0600, while the server keeps running.
func (db *DB) BackupTo(ctx context.Context, path string) error {
	// Created empty first, so the copy is never readable by anyone else.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600) //nolint:gosec // operator-supplied path
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("storage: backup target %s already exists", path)
		}
		return fmt.Errorf("storage: backup: %w", err)
	}
	defer func() { _ = f.Close() }()
	if _, err := db.sql.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("storage: backup: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("storage: backup: %w", err)
	}
	return nil
}
