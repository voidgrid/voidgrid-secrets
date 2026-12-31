package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
	"github.com/voidgrid/voidgrid-secrets/internal/config"
	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
)

const recoveryFileUsage = "usage: voidgrid-secrets recovery-file create|test|restore [-file FILE]"

// defaultRecoveryFile is beside the database, so a backup of the data
// directory includes it.
func defaultRecoveryFile(cfg config.Config) string {
	return filepath.Join(filepath.Dir(cfg.DBPath), "voidgrid-recovery.json")
}

// runRecoveryFile implements "voidgrid-secrets recovery-file": the root key
// locked by a phrase, to rebuild on another machine from a backup.
func runRecoveryFile(args []string) error {
	if len(args) == 0 {
		return errors.New(recoveryFileUsage)
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	fset := flag.NewFlagSet("recovery-file "+args[0], flag.ContinueOnError)
	file := fset.String("file", defaultRecoveryFile(cfg), "the recovery file")
	replace := false
	if args[0] == "create" {
		fset.BoolVar(&replace, "replace", false, "replace the current recovery file; its phrase stops working for the new one")
	}
	if err := fset.Parse(args[1:]); err != nil {
		return err
	}
	if fset.NArg() > 0 {
		return fmt.Errorf("recovery-file: unexpected argument %q", fset.Arg(0))
	}
	ctx := context.Background()
	switch args[0] {
	case "create":
		err = createRecoveryFile(ctx, os.Stdout, cfg, *file, replace)
	case "test":
		err = testRecoveryFile(ctx, os.Stdin, os.Stdout, cfg, *file)
	case "restore":
		err = restoreRootKey(ctx, os.Stdin, os.Stdout, cfg, *file)
	default:
		return errors.New(recoveryFileUsage)
	}
	if err != nil {
		return fmt.Errorf("recovery-file %s: %w", args[0], err)
	}
	return nil
}

func createRecoveryFile(ctx context.Context, w io.Writer, cfg config.Config, path string, replace bool) error {
	if fileExists(path) && !replace {
		return fmt.Errorf("%s already exists. Use 'recovery-file test' to check it, or add -replace for a new file and phrase", path)
	}
	db, rootKey, err := openUnlocked(ctx, cfg)
	if err != nil {
		return err
	}
	defer db.Close()

	phrase, err := crypto.GenerateRecoveryPhrase()
	if err != nil {
		return err
	}
	file, err := crypto.LockRootKey(rootKey, phrase, time.Now())
	if err != nil {
		return err
	}
	if _, err := file.Open(phrase); err != nil {
		return fmt.Errorf("the new file doesn't open, so it wasn't saved: %w", err)
	}
	raw, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(path, append(raw, '\n')); err != nil {
		return err
	}
	audit.Record(ctx, storage.NewAuditRepo(db), audit.Event{Actor: audit.System(), Action: audit.RecoveryFileCreated, ResourceType: "root_key"})
	_, err = fmt.Fprintf(w, `Recovery file: %s
Recovery phrase:

    %s

The phrase is shown only now and isn't stored anywhere. Keep it away from
this machine and from the backups. File and phrase together open every
secret in a backup; without the phrase the file is useless.
Check what you wrote down with: voidgrid-secrets recovery-file test
`, path, phrase)
	return err
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".voidgrid-*.tmp") // mode 0600
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() //nolint:gosec // a file this function made; no-op once renamed
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil { //nolint:gosec // operator-supplied path
		return err
	}
	return crypto.SyncDir(filepath.Dir(path))
}

func loadRecoveryFile(path string) (crypto.RecoveryFile, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // operator-supplied path
	if err != nil {
		return crypto.RecoveryFile{}, err
	}
	return crypto.ParseRecoveryFile(raw)
}

func openRecoveryFile(in io.Reader, w io.Writer, path string) ([]byte, error) {
	file, err := loadRecoveryFile(path)
	if err != nil {
		return nil, err
	}
	_, _ = fmt.Fprint(w, "Recovery phrase: ")
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return nil, fmt.Errorf("read the phrase: %w", err)
	}
	return file.Open(line)
}

func testRecoveryFile(ctx context.Context, in io.Reader, w io.Writer, cfg config.Config, path string) error {
	key, err := openRecoveryFile(in, w, path)
	if err != nil {
		return err
	}
	if err := matchesDatabase(ctx, cfg, key); err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, "ok: this file and phrase open the database.")
	return err
}

func restoreRootKey(ctx context.Context, in io.Reader, w io.Writer, cfg config.Config, path string) error {
	if fileExists(cfg.RootKeyPath) {
		return fmt.Errorf("%s: %w", cfg.RootKeyPath, crypto.ErrKeyFileExists)
	}
	key, err := openRecoveryFile(in, w, path)
	if err != nil {
		return err
	}
	if err := matchesDatabase(ctx, cfg, key); err != nil {
		return err
	}
	if err := crypto.WriteRootKeyFile(cfg.RootKeyPath, key); err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "ok: the root key is back in %s. Start the server.\n", cfg.RootKeyPath)
	return err
}

func matchesDatabase(ctx context.Context, cfg config.Config, key []byte) error {
	db, err := storage.OpenReadOnly(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("the phrase is right, but there is no database to compare the key with: %w", err)
	}
	defer db.Close()
	if err := db.CheckRootKey(ctx, key); errors.Is(err, storage.ErrWrongRootKey) {
		return errors.New("the phrase is right, but this file holds a different root key than the database uses. Look for the recovery file from the same time as the database")
	} else if err != nil {
		return err
	}
	return nil
}

// warnWithoutRecoveryFile logs how to make a recovery file if there is none
// for the current root key.
func warnWithoutRecoveryFile(cfg config.Config, rootKey []byte, logf func(string, ...any)) {
	if left := filepath.Join(filepath.Dir(cfg.DBPath), newKeyInData); fileExists(left) {
		logf("root key: delete %s, a copy of the root key left from changing it: it must not stay beside the database", left)
	}
	file, err := loadRecoveryFile(defaultRecoveryFile(cfg))
	if err == nil && file.Fingerprint == crypto.RootKeyFingerprint(rootKey) {
		return
	}
	logf("recovery: no recovery file for this root key. Losing the key loses every secret; make a file with: voidgrid-secrets recovery-file create")
}
