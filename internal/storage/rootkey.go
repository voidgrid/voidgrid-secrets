package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
)

// ErrWrongRootKey is returned when the database is encrypted under a
// different root key than the one given.
var ErrWrongRootKey = errors.New("storage: this root key is not the one the database is encrypted under")

// ErrNotUpgraded is returned when a command needs what the server sets up
// at its first start with this version.
var ErrNotUpgraded = errors.New("storage: the database is from an older version - start the server once with this version first")

// What each value encrypted directly by the root key is bound to, so that
// one copied to another place doesn't decrypt there.
var (
	totpAD       = []byte("voidgrid-secrets/user/1/totp")
	oidcSecretAD = []byte("voidgrid-secrets/auth-config/1/oidc-client-secret")
	auditKeyAD   = []byte("voidgrid-secrets/audit-key")
)

func resetTOTPAD(codeHash string) []byte {
	return []byte("voidgrid-secrets/account-reset/" + codeHash + "/totp")
}

// querier is a database or a transaction.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// lockedKind is one kind of value the root key encrypts directly: the
// secrets' own keys, and the sign-in secrets. A new kind must be added
// here, or changing the root key would leave it behind.
type lockedKind struct {
	name   string
	query  string // id, ciphertext, nonce
	update string // ciphertext, nonce, id
	ad     func(id string) []byte
	// boundFromStart is false for kinds v0.1.0 stored without ad.
	boundFromStart bool
	// table is set for kinds a database from an older version lacks.
	table string
}

var lockedKinds = []lockedKind{
	{
		name:           "secret",
		query:          `SELECT CAST(id AS TEXT), wrapped_dek, dek_nonce FROM secrets`,
		update:         `UPDATE secrets SET wrapped_dek = ?, dek_nonce = ? WHERE id = CAST(? AS INTEGER)`,
		ad:             func(id string) []byte { return []byte("voidgrid-secrets/secret/" + id + "/dek") },
		boundFromStart: true,
	},
	{
		name:  "old or held value",
		query: `SELECT id || '/' || secret_id, wrapped_dek, dek_nonce FROM secret_values`,
		// The id names the secret too, so that a value moved to another
		// secret doesn't decrypt there.
		update:         `UPDATE secret_values SET wrapped_dek = ?, dek_nonce = ? WHERE id || '/' || secret_id = ?`,
		ad:             func(id string) []byte { return keptValueAD(id, "dek") },
		boundFromStart: true,
		table:          "secret_values",
	},
	{
		name:   "authenticator secret of user",
		query:  `SELECT CAST(id AS TEXT), totp_secret_enc, totp_secret_nonce FROM users WHERE totp_secret_enc IS NOT NULL AND totp_secret_nonce IS NOT NULL`,
		update: `UPDATE users SET totp_secret_enc = ?, totp_secret_nonce = ? WHERE id = CAST(? AS INTEGER)`,
		ad:     func(string) []byte { return totpAD },
	},
	{
		name:   "OIDC client secret",
		query:  `SELECT CAST(id AS TEXT), oidc_client_secret_enc, oidc_client_secret_nonce FROM auth_config WHERE oidc_client_secret_enc IS NOT NULL AND oidc_client_secret_nonce IS NOT NULL`,
		update: `UPDATE auth_config SET oidc_client_secret_enc = ?, oidc_client_secret_nonce = ? WHERE id = CAST(? AS INTEGER)`,
		ad:     func(string) []byte { return oidcSecretAD },
	},
	{
		name:   "authenticator secret of account reset",
		query:  `SELECT code_hash, totp_secret_enc, totp_secret_nonce FROM account_resets WHERE totp_secret_enc IS NOT NULL AND totp_secret_nonce IS NOT NULL`,
		update: `UPDATE account_resets SET totp_secret_enc = ?, totp_secret_nonce = ? WHERE code_hash = ?`,
		ad:     resetTOTPAD,
	},
	{
		name:           "certificate authority key",
		query:          `SELECT CAST(id AS TEXT), key_enc, key_nonce FROM tls_authority`,
		update:         `UPDATE tls_authority SET key_enc = ?, key_nonce = ? WHERE id = CAST(? AS INTEGER)`,
		ad:             func(string) []byte { return tlsAuthorityAD },
		boundFromStart: true,
		table:          "tls_authority",
	},
}

type lockedValue struct{ id, enc, nonce string }

func (k lockedKind) values(ctx context.Context, q querier) ([]lockedValue, error) {
	if k.table != "" {
		if ok, err := tableExists(ctx, q, k.table); err != nil || !ok {
			return nil, err
		}
	}
	rows, err := q.QueryContext(ctx, k.query)
	if err != nil {
		return nil, fmt.Errorf("storage: read %s: %w", k.name, err)
	}
	defer func() { _ = rows.Close() }()
	var out []lockedValue
	for rows.Next() {
		var v lockedValue
		if err := rows.Scan(&v.id, &v.enc, &v.nonce); err != nil {
			return nil, fmt.Errorf("storage: read %s: %w", k.name, err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (v lockedValue) open(rootKey, ad []byte) ([]byte, error) {
	enc, err := b64dec(v.enc)
	if err != nil {
		return nil, err
	}
	nonce, err := b64dec(v.nonce)
	if err != nil {
		return nil, err
	}
	return crypto.DecryptWithAD(rootKey, enc, nonce, ad)
}

// relock encrypts plaintext under rootKey and stores it in v's place.
func (k lockedKind) relock(ctx context.Context, q querier, v lockedValue, rootKey, plaintext []byte) error {
	enc, nonce, err := crypto.EncryptWithAD(rootKey, plaintext, k.ad(v.id))
	if err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, k.update, b64enc(enc), b64enc(nonce), v.id); err != nil {
		return fmt.Errorf("storage: write %s %s: %w", k.name, v.id, err)
	}
	return nil
}

func tableExists(ctx context.Context, q querier, name string) (bool, error) {
	var n int64
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n); err != nil {
		return false, fmt.Errorf("storage: look for table %s: %w", name, err)
	}
	return n > 0, nil
}

// recordedFingerprint returns the fingerprint of the key the database is
// encrypted under, or "" if no server of this version has recorded it yet.
func recordedFingerprint(ctx context.Context, q querier) (string, error) {
	ok, err := tableExists(ctx, q, "root_key")
	if err != nil || !ok {
		return "", err
	}
	var fp string
	err = q.QueryRowContext(ctx, `SELECT fingerprint FROM root_key WHERE id = 1`).Scan(&fp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("storage: read root key fingerprint: %w", err)
	}
	return fp, nil
}

// CheckRootKey returns ErrWrongRootKey unless rootKey is the one the
// database is encrypted under. It changes nothing, and accepts any key for
// a database that holds nothing encrypted yet. One damaged value doesn't
// make the key wrong; only a key that opens nothing at all is.
func (db *DB) CheckRootKey(ctx context.Context, rootKey []byte) error {
	return checkRootKey(ctx, db.sql, rootKey)
}

func checkRootKey(ctx context.Context, q querier, rootKey []byte) error {
	fp, err := recordedFingerprint(ctx, q)
	if err != nil {
		return err
	}
	if fp != "" {
		if !crypto.MACEqual(fp, crypto.RootKeyFingerprint(rootKey)) {
			return ErrWrongRootKey
		}
		return nil
	}
	if ok, err := tableExists(ctx, q, "secrets"); err != nil || !ok {
		return err
	}
	tried := 0
	for _, k := range lockedKinds {
		values, err := k.values(ctx, q)
		if err != nil {
			return err
		}
		for _, v := range values {
			if v.enc == "" {
				continue
			}
			tried++
			var ad []byte
			if k.boundFromStart {
				ad = k.ad(v.id)
			}
			if _, err := v.open(rootKey, ad); err == nil {
				return nil
			}
		}
	}
	if tried > 0 {
		return ErrWrongRootKey
	}
	return nil
}

// Unlock checks rootKey and makes the audit log's check key available. Call
// it after Migrate. The first time, it records the key's fingerprint, binds
// the sign-in secrets to their rows and starts the audit log's check.
func (db *DB) Unlock(ctx context.Context, rootKey []byte) error {
	if ok, err := tableExists(ctx, db.sql, "root_key"); err != nil {
		return err
	} else if !ok {
		return ErrNotUpgraded
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storage: unlock: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit

	if err := checkRootKey(ctx, tx, rootKey); err != nil {
		return err
	}
	auditKey, err := loadAuditKey(ctx, tx, rootKey)
	if errors.Is(err, sql.ErrNoRows) {
		auditKey, err = firstUnlock(ctx, tx, rootKey)
	}
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storage: unlock: %w", err)
	}
	db.auditKey = auditKey
	return nil
}

func loadAuditKey(ctx context.Context, q querier, rootKey []byte) ([]byte, error) {
	var v lockedValue
	if err := q.QueryRowContext(ctx, `SELECT audit_key_enc, audit_key_nonce FROM root_key WHERE id = 1`).Scan(&v.enc, &v.nonce); err != nil {
		return nil, fmt.Errorf("storage: read audit key: %w", err)
	}
	key, err := v.open(rootKey, auditKeyAD)
	if err != nil {
		return nil, fmt.Errorf("storage: open audit key: %w", err)
	}
	return key, nil
}

// saveRootKey records rootKey's fingerprint and auditKey locked by it.
func saveRootKey(ctx context.Context, q querier, rootKey, auditKey []byte) error {
	enc, nonce, err := crypto.EncryptWithAD(rootKey, auditKey, auditKeyAD)
	if err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx,
		`INSERT OR REPLACE INTO root_key (id, fingerprint, audit_key_enc, audit_key_nonce, created_at) VALUES (1, ?, ?, ?, ?)`,
		crypto.RootKeyFingerprint(rootKey), b64enc(enc), b64enc(nonce), nowTimestamp()); err != nil {
		return fmt.Errorf("storage: record root key: %w", err)
	}
	return nil
}

func firstUnlock(ctx context.Context, tx querier, rootKey []byte) ([]byte, error) {
	var checked int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE mac IS NOT NULL`).Scan(&checked); err != nil {
		return nil, fmt.Errorf("storage: unlock: %w", err)
	}
	if checked > 0 {
		return nil, errors.New("storage: the database's root key record was deleted, which this program never does - restore a backup")
	}
	for _, k := range lockedKinds {
		if k.boundFromStart {
			continue
		}
		values, err := k.values(ctx, tx)
		if err != nil {
			return nil, err
		}
		for _, v := range values {
			plaintext, err := v.open(rootKey, nil)
			if err != nil {
				continue // already unreadable; the key itself was checked
			}
			if err := k.relock(ctx, tx, v, rootKey, plaintext); err != nil {
				return nil, err
			}
		}
	}
	auditKey, err := crypto.GenerateDEK()
	if err != nil {
		return nil, err
	}
	if err := saveRootKey(ctx, tx, rootKey, auditKey); err != nil {
		return nil, err
	}
	return auditKey, startChain(ctx, tx, auditKey)
}

// KeyChange is what ChangeRootKey did.
type KeyChange struct {
	// Relocked is how many values are now under the new key.
	Relocked int
	// Unreadable names values that didn't open under the old key either,
	// and were left as they are.
	Unreadable []string
	// AuditProblem is set if the audit log's check had already failed. The
	// log then keeps its old check key, so the failure stays visible.
	AuditProblem string
}

// ChangeRootKey re-encrypts everything under oldKey to newKey, in one
// transaction: afterwards the database needs newKey, and after any failure
// it still needs oldKey. The server must not be running.
func (db *DB) ChangeRootKey(ctx context.Context, oldKey, newKey []byte) (KeyChange, error) {
	var res KeyChange
	if fp, err := recordedFingerprint(ctx, db.sql); err != nil {
		return res, err
	} else if fp == "" {
		return res, ErrNotUpgraded
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return res, fmt.Errorf("storage: change root key: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit

	if err := checkRootKey(ctx, tx, oldKey); err != nil {
		return res, err
	}
	for _, k := range lockedKinds {
		values, err := k.values(ctx, tx)
		if err != nil {
			return res, err
		}
		for _, v := range values {
			plaintext, err := v.open(oldKey, k.ad(v.id))
			if err != nil {
				res.Unreadable = append(res.Unreadable, k.name+" "+v.id)
				continue
			}
			if err := k.relock(ctx, tx, v, newKey, plaintext); err != nil {
				return res, err
			}
			res.Relocked++
		}
	}

	// Whoever had the old root key could read the audit log's check key, so
	// that is replaced as well.
	auditKey, err := loadAuditKey(ctx, tx, oldKey)
	if err != nil {
		return res, err
	}
	check, err := verifyChain(ctx, tx, auditKey)
	if err != nil {
		return res, err
	}
	res.AuditProblem = check.Problem
	if check.Problem == "" {
		if auditKey, err = crypto.GenerateDEK(); err != nil {
			return res, err
		}
		if err := rekeyChain(ctx, tx, auditKey); err != nil {
			return res, err
		}
	}
	if err := saveRootKey(ctx, tx, newKey, auditKey); err != nil {
		return res, err
	}

	// Read everything back before making it final.
	opened := 0
	for _, k := range lockedKinds {
		values, err := k.values(ctx, tx)
		if err != nil {
			return res, err
		}
		for _, v := range values {
			if _, err := v.open(newKey, k.ad(v.id)); err == nil {
				opened++
			}
		}
	}
	if opened != res.Relocked {
		return res, fmt.Errorf("storage: change root key: only %d of %d values open with the new key; nothing was changed", opened, res.Relocked)
	}
	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("storage: change root key: %w", err)
	}
	db.auditKey = auditKey

	// Values locked by the old key can linger in unused parts of the file.
	if _, err := db.sql.ExecContext(ctx, `VACUUM`); err != nil {
		return res, fmt.Errorf("storage: the root key was changed, but clearing old data from the file failed: %w", err)
	}
	if _, err := db.sql.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return res, fmt.Errorf("storage: the root key was changed, but clearing old data from the file failed: %w", err)
	}
	return res, nil
}
