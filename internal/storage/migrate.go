package storage

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"sort"
	"strings"

	"github.com/voidgrid/voidgrid-secrets/migrations"
)

// ErrNewerDatabase is returned for a database that a newer version of this
// program has upgraded.
var ErrNewerDatabase = errors.New("storage: the database was upgraded by a newer version of voidgrid-secrets - use that version, or restore a backup from before the upgrade")

// PendingMigrations returns the embedded migration files the database
// doesn't have yet, in order, and whether it has any at all. It returns
// ErrNewerDatabase if the database has one this program doesn't know.
func (db *DB) PendingMigrations(ctx context.Context) (pending []string, existing bool, err error) {
	names, err := migrationFileNames()
	if err != nil {
		return nil, false, err
	}
	applied := map[string]bool{}
	if ok, err := tableExists(ctx, db.sql, "schema_migrations"); err != nil {
		return nil, false, err
	} else if ok {
		if applied, err = db.appliedMigrations(ctx); err != nil {
			return nil, false, err
		}
	}
	known := map[string]bool{}
	for _, name := range names {
		known[name] = true
		if !applied[name] {
			pending = append(pending, name)
		}
	}
	for name := range applied {
		if !known[name] {
			return nil, true, fmt.Errorf("%w (it has %s)", ErrNewerDatabase, name)
		}
	}
	return pending, len(applied) > 0, nil
}

// Migrate applies the pending migrations in one transaction, so a failure
// leaves the database as it was. A copy of an existing database is written
// beside it first; if that fails, nothing is changed.
func (db *DB) Migrate(ctx context.Context) error {
	pending, existing, err := db.PendingMigrations(ctx)
	if err != nil || len(pending) == 0 {
		return err
	}
	if existing {
		path, err := db.SafetyCopy(ctx, "before-upgrade")
		if err != nil {
			return fmt.Errorf("copy the database before upgrading it: %w", err)
		}
		log.Printf("database: saved a copy before upgrading: %s", path)
		if err := db.removeOldUpgradeCopies(); err != nil {
			log.Printf("database: could not remove an old copy: %v", err)
		}
	}

	stmts := []Statement{{Query: `CREATE TABLE IF NOT EXISTS schema_migrations (
		version TEXT PRIMARY KEY,
		applied_at TEXT NOT NULL
	)`}}
	for _, name := range pending {
		raw, err := migrations.FS.ReadFile(name)
		if err != nil {
			return fmt.Errorf("storage: read migration %s: %w", name, err)
		}
		for _, q := range splitStatements(string(raw)) {
			stmts = append(stmts, Statement{Query: q})
		}
		stmts = append(stmts, Statement{
			Query:     "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
			Arguments: []interface{}{name, nowTimestamp()},
		})
	}
	results, err := db.write(ctx, stmts)
	return writeErrAll("apply migrations "+strings.Join(pending, ", "), results, err)
}

func migrationFileNames() ([]string, error) {
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		return nil, fmt.Errorf("storage: read migrations dir: %w", err)
	}

	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

func (db *DB) appliedMigrations(ctx context.Context) (map[string]bool, error) {
	qr, err := db.queryString(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return nil, fmt.Errorf("storage: list applied migrations: %w", err)
	}
	applied := make(map[string]bool)
	for qr.Next() {
		var version string
		if err := qr.Scan(&version); err != nil {
			return nil, fmt.Errorf("storage: scan applied migration: %w", err)
		}
		applied[version] = true
	}
	return applied, nil
}

// splitStatements splits a migration file's contents into individual SQL
// statements on ";" boundaries, skipping any ";" inside a "--" or "/* */"
// comment, a 'string' or a "quoted identifier". Comments are dropped, and
// so is any fragment with no SQL in it, so a comment can say anything.
// CREATE TRIGGER bodies (BEGIN ... END with inner semicolons) are not
// supported; no migration uses one.
func splitStatements(sql string) []string {
	var (
		statements []string
		cur        strings.Builder
	)
	flush := func() {
		if stmt := strings.TrimSpace(cur.String()); stmt != "" {
			statements = append(statements, stmt)
		}
		cur.Reset()
	}
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		switch {
		case c == '-' && i+1 < len(sql) && sql[i+1] == '-':
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
			cur.WriteByte('\n')
		case c == '/' && i+1 < len(sql) && sql[i+1] == '*':
			end := strings.Index(sql[i+2:], "*/")
			if end < 0 {
				i = len(sql)
			} else {
				i += 2 + end + 1
			}
			cur.WriteByte(' ')
		case c == '\'' || c == '"':
			cur.WriteByte(c)
			for i++; i < len(sql); i++ {
				cur.WriteByte(sql[i])
				if sql[i] == c {
					if i+1 < len(sql) && sql[i+1] == c { // doubled quote is an escape
						i++
						cur.WriteByte(c)
						continue
					}
					break
				}
			}
		case c == ';':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return statements
}
