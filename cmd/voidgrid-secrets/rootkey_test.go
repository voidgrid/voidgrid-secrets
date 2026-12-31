package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/voidgrid/voidgrid-secrets/internal/config"
	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
)

// newInstall is a database with one secret, and its root key.
func newInstall(t *testing.T) config.Config {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Config{DBPath: filepath.Join(dir, "data", "voidgrid.db"), RootKeyPath: filepath.Join(dir, "key", "root-key")}
	if err := os.MkdirAll(filepath.Dir(cfg.RootKeyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := crypto.GenerateRootKeyFile(cfg.RootKeyPath); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, key, _, err := openStore(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.Unlock(ctx, key); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.NewSecretRepo(db, key).Create(ctx, "one", []byte("value one")); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func readKey(t *testing.T, path string) []byte {
	t.Helper()
	key, err := crypto.LoadRootKey(path)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// wantSecret opens the install as the server would and reads its secret.
func wantSecret(t *testing.T, cfg config.Config) {
	t.Helper()
	ctx := context.Background()
	db, key, err := openUnlocked(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if v, err := storage.NewSecretRepo(db, key).Reveal(ctx, 1); err != nil || string(v) != "value one" {
		t.Fatalf("secret = %q, %v", v, err)
	}
	if res, err := storage.NewAuditRepo(db).Check(ctx); err != nil || res.Problem != "" {
		t.Fatalf("audit check = %+v, %v", res, err)
	}
	if !bytes.Equal(key, readKey(t, cfg.RootKeyPath)) {
		t.Fatal("the key in use isn't the one in the key file")
	}
}

func notMounted(string) bool { return false }

func TestRotateRootKey(t *testing.T) {
	ctx := context.Background()
	cfg := newInstall(t)
	first := readKey(t, cfg.RootKeyPath)

	release, err := storage.Lock(cfg.DBPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := rotateRootKey(ctx, &bytes.Buffer{}, cfg, notMounted); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("beside a running server: %v", err)
	}
	release()

	if err := os.WriteFile(defaultRecoveryFile(cfg), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := rotateRootKey(ctx, &out, cfg, notMounted); err != nil {
		t.Fatal(err)
	}
	wantSecret(t, cfg)
	second := readKey(t, cfg.RootKeyPath)
	if bytes.Equal(first, second) {
		t.Fatal("the key didn't change")
	}
	if !bytes.Equal(readKey(t, oldKeyPath(cfg.RootKeyPath, first)), first) {
		t.Error("the old key wasn't kept")
	}
	if fileExists(defaultRecoveryFile(cfg)) || !fileExists(filepath.Join(filepath.Dir(cfg.DBPath), "voidgrid-recovery-old-"+keyID(first)+".json")) {
		t.Error("the old recovery file wasn't set aside")
	}
	if copies, _ := filepath.Glob(cfg.DBPath + ".before-key-change-*"); len(copies) != 1 {
		t.Errorf("safety copies: %v", copies)
	}
	if strings.Contains(out.String(), string(second)) {
		t.Error("the key was printed")
	}
}

// Interrupted after writing the new key, before the database used it: the
// old key still works, and running it again completes the change.
func TestRotateInterruptedBeforeTheDatabaseChanged(t *testing.T) {
	cfg := newInstall(t)
	first := readKey(t, cfg.RootKeyPath)
	if err := crypto.GenerateRootKeyFile(cfg.RootKeyPath + newKeySuffix); err != nil {
		t.Fatal(err)
	}
	waiting := readKey(t, cfg.RootKeyPath+newKeySuffix)
	wantSecret(t, cfg)
	if !bytes.Equal(readKey(t, cfg.RootKeyPath), first) {
		t.Fatal("the key changed by itself")
	}
	if err := rotateRootKey(context.Background(), &bytes.Buffer{}, cfg, notMounted); err != nil {
		t.Fatal(err)
	}
	wantSecret(t, cfg)
	if !bytes.Equal(readKey(t, cfg.RootKeyPath), waiting) || fileExists(cfg.RootKeyPath+newKeySuffix) {
		t.Fatal("the waiting key wasn't used")
	}
}

// Interrupted after the database changed, before the key file did: the next
// start finds the new key and puts it in place.
func TestRotateInterruptedAfterTheDatabaseChanged(t *testing.T) {
	for _, next := range []string{"server", "rotate"} {
		t.Run(next, func(t *testing.T) {
			ctx := context.Background()
			cfg := newInstall(t)
			first := readKey(t, cfg.RootKeyPath)
			if err := crypto.GenerateRootKeyFile(cfg.RootKeyPath + newKeySuffix); err != nil {
				t.Fatal(err)
			}
			second := readKey(t, cfg.RootKeyPath+newKeySuffix)
			db, _, err := openUnlocked(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.ChangeRootKey(ctx, first, second); err != nil {
				t.Fatal(err)
			}
			db.Close()

			if next == "rotate" {
				var out bytes.Buffer
				if err := rotateRootKey(ctx, &out, cfg, notMounted); err != nil || !strings.Contains(out.String(), "interrupted") {
					t.Fatalf("%v\n%s", err, out.String())
				}
			}
			wantSecret(t, cfg)
			if !bytes.Equal(readKey(t, cfg.RootKeyPath), second) || !fileExists(oldKeyPath(cfg.RootKeyPath, first)) {
				t.Fatal("the new key isn't in place, or the old one is gone")
			}
		})
	}
}

func TestRotateWithAKeyFileMountedOnItsOwn(t *testing.T) {
	ctx := context.Background()
	cfg := newInstall(t)
	first := readKey(t, cfg.RootKeyPath)
	waiting := filepath.Join(filepath.Dir(cfg.DBPath), newKeyInData)
	mounted := func(string) bool { return true }
	if err := rotateRootKey(ctx, &bytes.Buffer{}, cfg, mounted); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readKey(t, cfg.RootKeyPath), first) {
		t.Fatal("the mounted file was changed")
	}
	if _, _, _, err := openStore(ctx, cfg); err == nil || !strings.Contains(err.Error(), waiting) {
		t.Fatalf("starting without the swap should say where the new key is: %v", err)
	}
	second := readKey(t, waiting)
	if err := crypto.WriteRootKeyFile(cfg.RootKeyPath, second); err != nil { // the operator's step
		t.Fatal(err)
	}
	wantSecret(t, cfg)

	// The copy left in the data directory is the current key now, so
	// another change must not "change" to it.
	if err := rotateRootKey(ctx, &bytes.Buffer{}, cfg, mounted); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(readKey(t, waiting), second) {
		t.Fatal("the current key was used as the new one")
	}
}

func TestWrongRootKeyStopsTheServerWithoutChanges(t *testing.T) {
	ctx := context.Background()
	cfg := newInstall(t)
	other, err := crypto.GenerateRootKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.WriteRootKeyFile(cfg.RootKeyPath, other); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := openStore(ctx, cfg); err == nil || !strings.Contains(err.Error(), "Nothing was changed") {
		t.Fatalf("openStore = %v", err)
	}
	if !bytes.Equal(readKey(t, cfg.RootKeyPath), other) {
		t.Fatal("the key file was changed")
	}
}

func TestRecoveryFileRestoresOnANewMachine(t *testing.T) {
	ctx := context.Background()
	cfg := newInstall(t)
	file := defaultRecoveryFile(cfg)
	var out bytes.Buffer
	if err := createRecoveryFile(ctx, &out, cfg, file, false); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("recovery file: %v, %v", st, err)
	}
	phrase := strings.TrimSpace(strings.Split(strings.Split(out.String(), "Recovery phrase:")[1], "\n\nThe phrase")[0])
	if raw, err := os.ReadFile(file); err != nil || bytes.Contains(raw, []byte(phrase)) { //nolint:gosec // a test's own temp file
		t.Fatal("the phrase is in the file")
	}
	if err := createRecoveryFile(ctx, &out, cfg, file, false); err == nil {
		t.Error("overwrote a recovery file without -replace")
	}
	typed := func() *strings.Reader { return strings.NewReader(phrase + "\n") }
	if err := testRecoveryFile(ctx, typed(), &out, cfg, file); err != nil {
		t.Errorf("test: %v", err)
	}
	if err := testRecoveryFile(ctx, strings.NewReader("wrong words\n"), &out, cfg, file); err == nil {
		t.Error("a wrong phrase passed")
	}
	if err := restoreRootKey(ctx, typed(), &out, cfg, file); err == nil {
		t.Error("restore overwrote an existing key")
	}

	// The new machine has the data directory and nothing else.
	key := readKey(t, cfg.RootKeyPath)
	if err := os.Remove(cfg.RootKeyPath); err != nil {
		t.Fatal(err)
	}
	if err := restoreRootKey(ctx, typed(), &out, cfg, file); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readKey(t, cfg.RootKeyPath), key) {
		t.Fatal("restored a different key")
	}
	wantSecret(t, cfg)

	// After a key change, the old file and phrase no longer match.
	old := filepath.Join(filepath.Dir(file), "voidgrid-recovery-old-"+keyID(key)+".json")
	if err := rotateRootKey(ctx, &out, cfg, notMounted); err != nil {
		t.Fatal(err)
	}
	if err := testRecoveryFile(ctx, typed(), &out, cfg, old); err == nil || !strings.Contains(err.Error(), "different root key") {
		t.Errorf("the old recovery file: %v", err)
	}
}

func TestCheckAudit(t *testing.T) {
	ctx := context.Background()
	cfg := newInstall(t)
	if err := createRecoveryFile(ctx, &bytes.Buffer{}, cfg, defaultRecoveryFile(cfg), false); err != nil { // writes an entry
		t.Fatal(err)
	}
	if err := checkAudit(ctx, &bytes.Buffer{}, cfg, false); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().Exec(`UPDATE audit_log SET action = 'login'`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := checkAudit(ctx, &bytes.Buffer{}, cfg, false); err == nil {
		t.Fatal("a changed log passed")
	}
	if err := checkAudit(ctx, &bytes.Buffer{}, cfg, true); err != nil {
		t.Fatalf("accept: %v", err)
	}
}
