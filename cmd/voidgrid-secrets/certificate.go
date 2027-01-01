package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
	"github.com/voidgrid/voidgrid-secrets/internal/config"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
	"github.com/voidgrid/voidgrid-secrets/internal/tlscert"
)

// runCertificate implements "voidgrid-secrets certificate": print the
// public certificate that containers and a reverse proxy recognise the
// server by, or with -new replace it, which needs the server stopped.
func runCertificate(args []string) error {
	fset := flag.NewFlagSet("certificate", flag.ContinueOnError)
	replace := fset.Bool("new", false, "make a new certificate authority; the old certificate stops working everywhere")
	if err := fset.Parse(args); err != nil {
		return err
	}
	if fset.NArg() > 0 {
		return fmt.Errorf("certificate: unexpected argument %q", fset.Arg(0))
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if *replace {
		err = replaceCertificate(context.Background(), os.Stdout, cfg)
	} else {
		var certPEM []byte
		if certPEM, err = readCertificate(context.Background(), cfg.DBPath); err == nil {
			_, err = os.Stdout.Write(certPEM)
		}
	}
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	return nil
}

func readCertificate(ctx context.Context, dbPath string) ([]byte, error) {
	db, err := storage.OpenReadOnly(dbPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return db.TLSAuthorityCert(ctx)
}

func replaceCertificate(ctx context.Context, w io.Writer, cfg config.Config) error {
	release, err := storage.Lock(cfg.DBPath, 0)
	if errors.Is(err, storage.ErrInUse) {
		return errors.New("the server is running - stop it first (docker compose stop voidgrid-secrets)")
	}
	if err != nil {
		return err
	}
	defer release()
	db, rootKey, err := openUnlocked(ctx, cfg)
	if err != nil {
		return err
	}
	defer db.Close()
	a, err := db.NewTLSAuthority(ctx, rootKey)
	if err != nil {
		return err
	}
	audit.Record(ctx, storage.NewAuditRepo(db), audit.Event{Actor: audit.System(), Action: audit.CertificateCreated, ResourceType: "certificate"})
	_, err = fmt.Fprintf(w, `New certificate authority, valid until %s.

Next:
  1. start the server; it puts the new %s beside the published program
  2. containers that mount that folder find it there by themselves
  3. replace every copy: in your reverse proxy, and wherever VOIDGRID_CA_FILE points
`, a.NotAfter().UTC().Format("2006-01-02"), tlscert.FileName)
	return err
}
