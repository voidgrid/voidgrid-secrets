package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/voidgrid/voidgrid-secrets/internal/config"
	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
)

// newKeySuffix names the replacement key beside the current one while
// rotate-root-key works; newKeyInData is where it goes when the key file
// is mounted on its own and can't be replaced from inside the container.
const (
	newKeySuffix = ".new"
	newKeyInData = "voidgrid-root-key.new"
)

// openStore loads the root key and opens the database it belongs to,
// changing neither, except to finish a root key change that was interrupted
// after the database had moved to the new key: finished reports that.
func openStore(ctx context.Context, cfg config.Config) (db *storage.DB, rootKey []byte, finished bool, err error) {
	rootKey, err = crypto.LoadRootKey(cfg.RootKeyPath)
	if err != nil {
		return nil, nil, false, fmt.Errorf("load root key (run 'voidgrid-secrets keygen' first if this is a new deployment, or 'recovery-file restore' if the key was lost): %w", err)
	}
	if err := storage.CheckLegacy(cfg.DBPath); err != nil {
		return nil, nil, false, err
	}
	db, err = storage.Open(cfg.DBPath)
	if err != nil {
		return nil, nil, false, fmt.Errorf("open database: %w", err)
	}
	err = db.CheckRootKey(ctx, rootKey)
	if errors.Is(err, storage.ErrWrongRootKey) {
		newPath := cfg.RootKeyPath + newKeySuffix
		if resolved, linkErr := filepath.EvalSymlinks(cfg.RootKeyPath); linkErr == nil {
			newPath = resolved + newKeySuffix
		}
		if newKey, loadErr := crypto.LoadRootKey(newPath); loadErr == nil && db.CheckRootKey(ctx, newKey) == nil {
			if err := swapRootKey(cfg.RootKeyPath, rootKey, newKey); err != nil {
				db.Close()
				return nil, nil, false, fmt.Errorf("the database already uses the new root key in %s, but it could not be put in place: %w", newPath, err)
			}
			log.Printf("root key: finished an interrupted change; the new key is now in %s", cfg.RootKeyPath)
			return db, newKey, true, nil
		}
		if inData := filepath.Join(filepath.Dir(cfg.DBPath), newKeyInData); fileExists(inData) {
			err = fmt.Errorf("%w. A new key is waiting in %s: replace the root key file on the host with it, then delete it there", err, inData)
		} else {
			err = fmt.Errorf("%w (%s). Nothing was changed. Put the right key back, or restore the database that belongs to this one", err, cfg.RootKeyPath)
		}
	}
	if err != nil {
		db.Close()
		return nil, nil, false, err
	}
	return db, rootKey, false, nil
}

// openUnlocked is openStore for commands that also write to the audit log.
func openUnlocked(ctx context.Context, cfg config.Config) (*storage.DB, []byte, error) {
	if !fileExists(cfg.DBPath) {
		return nil, nil, fmt.Errorf("no database at %s", cfg.DBPath)
	}
	db, rootKey, _, err := openStore(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	pending, _, err := db.PendingMigrations(ctx)
	if err == nil && len(pending) > 0 {
		err = storage.ErrNotUpgraded
	}
	if err == nil {
		err = db.Unlock(ctx, rootKey)
	}
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	return db, rootKey, nil
}

// swapRootKey keeps the old key under a name of its own and puts the new
// one in place. There is a whole key at path at every moment.
func swapRootKey(path string, oldKey, newKey []byte) error {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if err := crypto.WriteRootKeyFile(oldKeyPath(path, oldKey), oldKey); err != nil {
		return err
	}
	if err := crypto.WriteRootKeyFile(path, newKey); err != nil {
		return err
	}
	return os.Remove(path + newKeySuffix)
}

func oldKeyPath(path string, oldKey []byte) string { return path + ".old-" + keyID(oldKey) }

// keyID is a short name for a root key, from its fingerprint.
func keyID(rootKey []byte) string { return crypto.RootKeyFingerprint(rootKey)[:8] }

func fileExists(path string) bool {
	_, err := os.Stat(path) //nolint:gosec // operator-configured paths, not user input
	return err == nil
}

// isMountPoint reports whether path itself is mounted (a Compose file
// secret, for example), so renaming another file over it would fail.
func isMountPoint(path string) bool {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for s := bufio.NewScanner(f); s.Scan(); {
		if fields := strings.Fields(s.Text()); len(fields) > 4 && unescape.Replace(fields[4]) == path {
			return true
		}
	}
	return false
}
