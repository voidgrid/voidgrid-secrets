package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/voidgrid/voidgrid-secrets/internal/config"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
)

// runCheckAudit implements "voidgrid-secrets check-audit": whether audit
// entries were changed or removed outside the app. It fails if so.
func runCheckAudit(args []string) error {
	fset := flag.NewFlagSet("check-audit", flag.ContinueOnError)
	accept := fset.Bool("accept", false, "accept the problem found and start the check over from here")
	if err := fset.Parse(args); err != nil {
		return err
	}
	if fset.NArg() > 0 {
		return fmt.Errorf("check-audit: unexpected argument %q", fset.Arg(0))
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if err := checkAudit(context.Background(), os.Stdout, cfg, *accept); err != nil {
		return fmt.Errorf("check-audit: %w", err)
	}
	return nil
}

func checkAudit(ctx context.Context, w io.Writer, cfg config.Config, accept bool) error {
	db, _, err := openUnlocked(ctx, cfg)
	if err != nil {
		return err
	}
	defer db.Close()
	repo := storage.NewAuditRepo(db)
	if accept {
		if err := repo.AcceptProblem(ctx); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(w, "accepted. Entries up to now are kept, but no longer covered by the check.")
	}
	res, err := repo.Check(ctx)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(w, "%d entries checked, %d from before the check started (%s UTC)\n",
		res.Covered, res.Before, res.StartedAt.UTC().Format("2006-01-02 15:04"))
	if res.Problem != "" {
		return errors.New("PROBLEM: " + res.Problem)
	}
	_, _ = fmt.Fprintln(w, "ok")
	return nil
}
