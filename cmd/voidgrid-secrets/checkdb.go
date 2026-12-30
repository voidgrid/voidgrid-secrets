package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/voidgrid/voidgrid-secrets/internal/config"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
)

// runCheckDB implements "voidgrid-secrets check-db": what the database
// holds and whether SQLite finds it healthy. It opens the file read-only,
// so it is safe while the server runs, and works on a backup too.
func runCheckDB(args []string) error {
	fset := flag.NewFlagSet("check-db", flag.ContinueOnError)
	path := fset.String("db", "", "database file to check (default: the server's own)")
	if err := fset.Parse(args); err != nil {
		return err
	}
	if fset.NArg() > 0 {
		return fmt.Errorf("check-db: unexpected argument %q (use -db FILE)", fset.Arg(0))
	}
	if *path == "" {
		cfg, err := config.Load()
		if err != nil {
			return err
		}
		*path = cfg.DBPath
	}
	return checkDB(context.Background(), os.Stdout, *path)
}

func checkDB(ctx context.Context, w io.Writer, path string) error {
	db, err := storage.OpenReadOnly(path)
	if err != nil {
		return fmt.Errorf("check-db: %w", err)
	}
	defer db.Close()

	problems, err := db.CheckIntegrity(ctx)
	if err != nil {
		return fmt.Errorf("check-db: %w", err)
	}
	for _, p := range problems {
		_, _ = fmt.Fprintf(w, "PROBLEM: %s\n", p)
	}
	if len(problems) > 0 {
		return fmt.Errorf("check-db: %d problem(s) found in %s", len(problems), path)
	}

	counts, err := db.Counts(ctx)
	if err != nil {
		return fmt.Errorf("check-db: %w", err)
	}
	for _, c := range counts {
		_, _ = fmt.Fprintf(w, "%-14s %d\n", c.Name, c.Rows)
	}
	_, _ = fmt.Fprintln(w, "ok")
	return nil
}
