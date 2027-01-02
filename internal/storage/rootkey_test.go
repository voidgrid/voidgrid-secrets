package storage

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
	"github.com/voidgrid/voidgrid-secrets/migrations"
)

var (
	keyA = bytes.Repeat([]byte{1}, crypto.KeySize)
	keyB = bytes.Repeat([]byte{2}, crypto.KeySize)
)

func mustExec(t *testing.T, db *DB, query string, args ...any) {
	t.Helper()
	if _, err := db.sql.ExecContext(context.Background(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// oldDB is a database as v0.1.0 left it: no migration 0006, and sign-in
// secrets encrypted without being bound to their rows.
func oldDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "voidgrid.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	mustExec(t, db, `CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`)
	names, err := migrationFileNames()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if name >= "0006" {
			break
		}
		raw, err := migrations.FS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range splitStatements(string(raw)) {
			mustExec(t, db, q)
		}
		mustExec(t, db, `INSERT INTO schema_migrations VALUES (?, ?)`, name, nowTimestamp())
	}
	lock := func(value string) (string, string) {
		enc, nonce, err := crypto.Encrypt(keyA, []byte(value))
		if err != nil {
			t.Fatal(err)
		}
		return b64enc(enc), b64enc(nonce)
	}
	enc, nonce := lock("TOTPSECRET")
	mustExec(t, db, `INSERT INTO users (id, username, auth_method, password_hash, totp_secret_enc, totp_secret_nonce, created_at) VALUES (1, 'me', 'password_totp', 'x', ?, ?, ?)`, enc, nonce, nowTimestamp())
	enc, nonce = lock("oidc-secret")
	mustExec(t, db, `INSERT INTO auth_config (id, auth_method, oidc_client_secret_enc, oidc_client_secret_nonce) VALUES (1, 'oidc', ?, ?)`, enc, nonce)
	sv, err := NewSecretRepo(db, keyA).seal(1, []byte("value one"))
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `INSERT INTO secrets (id, name, wrapped_dek, dek_nonce, ciphertext, value_nonce, created_at, updated_at) VALUES (1, 'one', ?, ?, ?, ?, ?, ?)`,
		sv.wrappedDEK, sv.dekNonce, sv.ciphertext, sv.valueNonce, nowTimestamp(), nowTimestamp())
	// What an interrupted create left behind in v0.1.0.
	mustExec(t, db, `INSERT INTO secrets (name, wrapped_dek, dek_nonce, ciphertext, value_nonce, created_at, updated_at) VALUES ('empty', '', '', '', '', ?, ?)`, nowTimestamp(), nowTimestamp())
	mustExec(t, db, `INSERT INTO audit_log (actor_type, actor_id, action, resource_type, created_at) VALUES ('user', 1, 'login', 'user', ?)`, nowTimestamp())
	return db
}

func upgraded(t *testing.T) *DB {
	t.Helper()
	db := oldDB(t)
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := db.Unlock(context.Background(), keyA); err != nil {
		t.Fatal(err)
	}
	return db
}

func checkContents(t *testing.T, db *DB, key []byte) {
	t.Helper()
	ctx := context.Background()
	secrets := NewSecretRepo(db, key)
	if v, err := secrets.Reveal(ctx, 1); err != nil || string(v) != "value one" {
		t.Errorf("secret = %q, %v", v, err)
	}
	if bad, err := secrets.Unreadable(ctx); err != nil || len(bad) != 1 || !bad[2] {
		t.Errorf("unreadable = %v, %v; want only the empty one", bad, err)
	}
	if rec, err := NewUserRepo(db, key).AuthRecord(ctx); err != nil || rec.TOTPSecret != "TOTPSECRET" {
		t.Errorf("TOTP secret = %q, %v", rec.TOTPSecret, err)
	}
	if cfg, err := NewAuthConfigRepo(db, key).Get(ctx); err != nil || cfg.OIDCClientSecret != "oidc-secret" {
		t.Errorf("OIDC secret = %q, %v", cfg.OIDCClientSecret, err)
	}
}

func TestUpgradeBindsSignInSecretsAndKeepsACopy(t *testing.T) {
	ctx := context.Background()
	db := upgraded(t)
	checkContents(t, db, keyA)

	copies, _ := filepath.Glob(db.path + ".before-upgrade-*")
	if len(copies) != 1 {
		t.Fatalf("copies = %v, want one", copies)
	}
	if st, err := os.Stat(copies[0]); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("copy mode = %v, %v", st.Mode(), err)
	}
	old, err := OpenReadOnly(copies[0])
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if pending, existing, err := old.PendingMigrations(ctx); err != nil || !existing || len(pending) == 0 {
		t.Errorf("the copy isn't from before the upgrade: %v %v %v", pending, existing, err)
	}

	// The same ciphertext in another place no longer decrypts.
	mustExec(t, db, `UPDATE users SET totp_secret_enc = (SELECT oidc_client_secret_enc FROM auth_config), totp_secret_nonce = (SELECT oidc_client_secret_nonce FROM auth_config)`)
	if _, err := NewUserRepo(db, keyA).AuthRecord(ctx); err == nil {
		t.Error("the OIDC secret was accepted as the TOTP secret")
	}
	// Nor does one in the old, unbound form, once the database is upgraded.
	enc, nonce, _ := crypto.Encrypt(keyA, []byte("planted"))
	mustExec(t, db, `UPDATE users SET totp_secret_enc = ?, totp_secret_nonce = ?`, b64enc(enc), b64enc(nonce))
	if err := db.Unlock(ctx, keyA); err != nil {
		t.Fatal(err)
	}
	if _, err := NewUserRepo(db, keyA).AuthRecord(ctx); err == nil {
		t.Error("an unbound TOTP secret was accepted")
	}
}

func TestWrongRootKeyIsRefused(t *testing.T) {
	ctx := context.Background()
	old := oldDB(t)
	if err := old.CheckRootKey(ctx, keyB); !errors.Is(err, ErrWrongRootKey) {
		t.Errorf("before the upgrade: %v", err)
	}
	if err := old.CheckRootKey(ctx, keyA); err != nil {
		t.Errorf("right key before the upgrade: %v", err)
	}
	db := upgraded(t)
	for _, err := range []error{db.CheckRootKey(ctx, keyB), db.Unlock(ctx, keyB)} {
		if !errors.Is(err, ErrWrongRootKey) {
			t.Errorf("after the upgrade: %v", err)
		}
	}
	mustExec(t, db, `DELETE FROM root_key`)
	if err := NewAuditRepo(db).Log(ctx, audit.Event{Actor: audit.System(), Action: audit.Login, ResourceType: "user"}); err != nil {
		t.Fatal(err)
	}
	if err := db.Unlock(ctx, keyA); err == nil {
		t.Error("a deleted key record was silently made again")
	}
}

func TestNewerDatabaseIsRefused(t *testing.T) {
	db := upgraded(t)
	mustExec(t, db, `INSERT INTO schema_migrations VALUES ('9999_future.sql', ?)`, nowTimestamp())
	if err := db.Migrate(context.Background()); !errors.Is(err, ErrNewerDatabase) {
		t.Fatalf("Migrate = %v", err)
	}
}

func TestNoUpgradeWithoutACopy(t *testing.T) {
	db := oldDB(t)
	real := db.path
	db.path = filepath.Join(t.TempDir(), "missing-directory", "voidgrid.db")
	if err := db.Migrate(context.Background()); err == nil {
		t.Fatal("upgraded although the copy failed")
	}
	db.path = real
	if ok, _ := tableExists(context.Background(), db.sql, "root_key"); ok {
		t.Fatal("the database was changed")
	}
}

func TestOnlyTheNewestUpgradeCopiesStay(t *testing.T) {
	db := upgraded(t)
	for _, stamp := range []string{"20200101T000000.000Z", "20210101T000000.000Z"} {
		if err := os.WriteFile(db.path+".before-upgrade-"+stamp, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.removeOldUpgradeCopies(); err != nil {
		t.Fatal(err)
	}
	copies, _ := filepath.Glob(db.path + ".before-upgrade-*")
	if len(copies) != 2 || !strings.Contains(copies[0], "2021") {
		t.Fatalf("copies = %v", copies)
	}
}

func TestCreateLeavesNothingBehindWhenItFails(t *testing.T) {
	db := upgraded(t)
	mustExec(t, db, `CREATE TRIGGER fail BEFORE UPDATE ON secrets BEGIN SELECT RAISE(ABORT, 'interrupted'); END`)
	if _, err := NewSecretRepo(db, keyA).Create(context.Background(), "half", []byte("x")); err == nil {
		t.Fatal("Create succeeded")
	}
	var n int
	if err := db.sql.QueryRow(`SELECT count(*) FROM secrets WHERE name = 'half'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d half-made secrets, %v", n, err)
	}
}

func TestChangeRootKey(t *testing.T) {
	ctx := context.Background()
	db := upgraded(t)
	if err := NewResetRepo(db, keyA).Start(ctx, "resethash", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := NewResetRepo(db, keyA).SetPendingTOTP(ctx, "resethash", "PENDING"); err != nil {
		t.Fatal(err)
	}
	logSome(t, db, 3)
	oldAuditKey := db.auditKey

	if _, err := db.ChangeRootKey(ctx, keyB, keyA); !errors.Is(err, ErrWrongRootKey) {
		t.Fatalf("with a wrong old key: %v", err)
	}
	checkContents(t, db, keyA)

	res, err := db.ChangeRootKey(ctx, keyA, keyB)
	if err != nil {
		t.Fatal(err)
	}
	if res.Relocked != 4 || len(res.Unreadable) != 1 || res.AuditProblem != "" {
		t.Errorf("result = %+v", res)
	}
	checkContents(t, db, keyB)
	if r, ok, err := NewResetRepo(db, keyB).Get(ctx, "resethash"); err != nil || !ok || r.PendingTOTPSecret != "PENDING" {
		t.Errorf("reset = %+v, %v, %v", r, ok, err)
	}
	if err := db.CheckRootKey(ctx, keyA); !errors.Is(err, ErrWrongRootKey) {
		t.Errorf("the old key still opens it: %v", err)
	}
	if bytes.Equal(db.auditKey, oldAuditKey) {
		t.Error("the audit check key wasn't replaced")
	}
	db.auditKey = nil
	if err := db.Unlock(ctx, keyB); err != nil {
		t.Fatal(err)
	}
	logSome(t, db, 1)
	if check, err := NewAuditRepo(db).Check(ctx); err != nil || check.Problem != "" || check.Covered != 4 {
		t.Errorf("audit check = %+v, %v", check, err)
	}
}

// A key change must not make a log that was tampered with look intact.
func TestChangeRootKeyKeepsAnAuditProblem(t *testing.T) {
	ctx := context.Background()
	db := upgraded(t)
	logSome(t, db, 3)
	mustExec(t, db, `UPDATE audit_log SET action = 'logout' WHERE id = 3`)
	res, err := db.ChangeRootKey(ctx, keyA, keyB)
	if err != nil || res.AuditProblem == "" {
		t.Fatalf("result = %+v, %v", res, err)
	}
	if check, _ := NewAuditRepo(db).Check(ctx); check.Problem == "" {
		t.Fatal("the problem is gone")
	}
}

func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "voidgrid.db")
	release, err := Lock(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(path, 0); !errors.Is(err, ErrInUse) {
		t.Fatalf("second Lock = %v", err)
	}
	release()
	if release, err = Lock(path, 0); err != nil {
		t.Fatalf("after release: %v", err)
	}
	release()
}
