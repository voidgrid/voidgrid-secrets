package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
	"github.com/voidgrid/voidgrid-secrets/internal/config"
	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
)

// runRotateRootKey implements "voidgrid-secrets rotate-root-key": a new
// root key, with everything in the database locked again under it. The
// server must be stopped.
//
// The new key is on disk before the database starts using it, and the
// database moves to it in one transaction. Interrupted before that, the old
// key still works; after it, the next start puts the new key in place.
func runRotateRootKey(args []string) error {
	fset := flag.NewFlagSet("rotate-root-key", flag.ContinueOnError)
	if err := fset.Parse(args); err != nil {
		return err
	}
	if fset.NArg() > 0 {
		return fmt.Errorf("rotate-root-key: unexpected argument %q", fset.Arg(0))
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if err := rotateRootKey(context.Background(), os.Stdout, cfg, isMountPoint); err != nil {
		return fmt.Errorf("rotate-root-key: %w", err)
	}
	return nil
}

func rotateRootKey(ctx context.Context, w io.Writer, cfg config.Config, mounted func(string) bool) error {
	say := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format+"\n", args...) }
	if !fileExists(cfg.DBPath) {
		return fmt.Errorf("no database at %s", cfg.DBPath)
	}
	release, err := storage.Lock(cfg.DBPath, 0)
	if errors.Is(err, storage.ErrInUse) {
		return errors.New("the server is running - stop it first (docker compose stop voidgrid-secrets)")
	}
	if err != nil {
		return err
	}
	defer release()

	db, oldKey, finished, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer db.Close()
	if finished {
		say("An earlier change had been interrupted. It is now finished, so no other new key was made.")
		sayNextSteps(say, cfg, oldKeyFile(cfg))
		return nil
	}
	if pending, _, err := db.PendingMigrations(ctx); err != nil {
		return err
	} else if len(pending) > 0 {
		return storage.ErrNotUpgraded
	}

	keyPath, err := filepath.EvalSymlinks(cfg.RootKeyPath)
	if err != nil {
		return err
	}
	newPath, manual := keyPath+newKeySuffix, mounted(keyPath)
	if manual {
		newPath = filepath.Join(filepath.Dir(cfg.DBPath), newKeyInData)
	}
	newKey, err := newRootKey(newPath, oldKey)
	if err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	safety, err := db.SafetyCopy(ctx, "before-key-change")
	if err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	say("Saved a copy of the database: %s", safety)

	res, err := db.ChangeRootKey(ctx, oldKey, newKey)
	if err != nil {
		return err
	}
	say("%d values are now locked by the new key.", res.Relocked)
	for _, name := range res.Unreadable {
		say("Already unreadable before, left as it was: %s", name)
	}
	if res.AuditProblem != "" {
		say("The audit log had already failed its check: %s. See check-audit.", res.AuditProblem)
	}
	audit.Record(ctx, storage.NewAuditRepo(db), audit.Event{Actor: audit.System(), Action: audit.RootKeyChanged, ResourceType: "root_key"})

	// The old recovery file still opens old backups, so it is kept.
	recovery := defaultRecoveryFile(cfg)
	if fileExists(recovery) {
		kept := filepath.Join(filepath.Dir(recovery), "voidgrid-recovery-old-"+keyID(oldKey)+".json")
		if err := os.Rename(recovery, kept); err != nil {
			return fmt.Errorf("the root key was changed, but the old recovery file could not be renamed: %w", err)
		}
		say("The old recovery file is now %s. It only opens backups from before today.", kept)
	}

	if manual {
		say("\nThe key file is mounted on its own, so it can't be replaced from here. BEFORE starting the server:")
		say("  1. on the host, keep the current root key file under another name")
		say("  2. put %s in its place (owner 1000, mode 0600)", newPath)
		say("  3. delete %s, so the key and the database aren't kept together", newPath)
		sayNextSteps(say, cfg, "the old key file you kept")
		return nil
	}
	if err := swapRootKey(cfg.RootKeyPath, oldKey, newKey); err != nil {
		return fmt.Errorf("the database uses the new key in %s, but it could not be put in place: %w. The next start tries again", newPath, err)
	}
	sayNextSteps(say, cfg, oldKeyPath(keyPath, oldKey))
	return nil
}

// newRootKey returns the key at path, left by an attempt that was
// interrupted before the database used it, or makes one there. A file
// holding the current key is left over from a finished change.
func newRootKey(path string, current []byte) ([]byte, error) {
	if fileExists(path) {
		key, err := crypto.LoadRootKey(path)
		if err != nil || !bytes.Equal(key, current) {
			return key, err
		}
	}
	key, err := crypto.GenerateRootKey()
	if err != nil {
		return nil, err
	}
	return key, crypto.WriteRootKeyFile(path, key)
}

func oldKeyFile(cfg config.Config) string { return cfg.RootKeyPath + ".old-..." }

func sayNextSteps(say func(string, ...any), cfg config.Config, oldKey string) {
	say("\nNext:")
	say("  1. start the server and check that you can sign in and show a secret")
	say("  2. make a new recovery file and phrase: voidgrid-secrets recovery-file create")
	say("  3. make a new backup")
	say("  4. backups from before today need the old key (%s). Keep it apart from them, or delete it", oldKey)
	say("     together with those backups and the copies named %s.before-key-change-...", filepath.Base(cfg.DBPath))
	say("If the old key leaked, also replace the secrets themselves: whoever has it can read old copies.")
	say("Replace the server's certificate as well then: voidgrid-secrets certificate -new")
}
