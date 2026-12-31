package storage

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
	"github.com/voidgrid/voidgrid-secrets/internal/envname"
	"github.com/voidgrid/voidgrid-secrets/internal/model"
)

// ErrSecretNotFound is returned when a secret id doesn't exist.
var ErrSecretNotFound = errors.New("storage: secret not found")

// ErrSecretNameTaken is returned when creating or renaming a secret to a
// name another secret already has.
var ErrSecretNameTaken = errors.New("storage: a secret with that name already exists")

// SecretRepo stores secrets encrypted: each value under its own random
// data-encryption key (DEK), which is itself wrapped by the root key. Both
// the wrapped DEK and the value are bound to the secret's id as associated
// data, so encrypted columns copied onto another row don't decrypt there -
// a token granted one secret can't be made to read another.
type SecretRepo struct {
	db      *DB
	rootKey []byte
}

// NewSecretRepo returns a SecretRepo that wraps DEKs with rootKey.
func NewSecretRepo(db *DB, rootKey []byte) *SecretRepo {
	return &SecretRepo{db: db, rootKey: rootKey}
}

func secretAD(id int64, part string) []byte {
	return []byte("voidgrid-secrets/secret/" + strconv.FormatInt(id, 10) + "/" + part)
}

// sealed is a secret value encrypted for one row, base64-encoded.
type sealed struct {
	wrappedDEK, dekNonce, ciphertext, valueNonce string
}

func (r *SecretRepo) seal(id int64, value []byte) (sealed, error) {
	dek, err := crypto.GenerateDEK()
	if err != nil {
		return sealed{}, err
	}
	wrappedDEK, dekNonce, err := crypto.WrapDEKWithAD(r.rootKey, dek, secretAD(id, "dek"))
	if err != nil {
		return sealed{}, err
	}
	ciphertext, valueNonce, err := crypto.EncryptWithAD(dek, value, secretAD(id, "value"))
	if err != nil {
		return sealed{}, err
	}
	return sealed{b64enc(wrappedDEK), b64enc(dekNonce), b64enc(ciphertext), b64enc(valueNonce)}, nil
}

func (r *SecretRepo) open(id int64, enc sealed) ([]byte, error) {
	var parts [4][]byte
	for i, s := range []string{enc.wrappedDEK, enc.dekNonce, enc.ciphertext, enc.valueNonce} {
		b, err := b64dec(s)
		if err != nil {
			return nil, fmt.Errorf("storage: decode secret %d: %w", id, err)
		}
		parts[i] = b
	}
	dek, err := crypto.UnwrapDEKWithAD(r.rootKey, parts[0], parts[1], secretAD(id, "dek"))
	if err != nil {
		return nil, fmt.Errorf("storage: unwrap DEK for secret %d: %w", id, err)
	}
	plaintext, err := crypto.DecryptWithAD(dek, parts[2], parts[3], secretAD(id, "value"))
	if err != nil {
		return nil, fmt.Errorf("storage: decrypt secret %d: %w", id, err)
	}
	return plaintext, nil
}

// unixLineEndings turns CRLF and lone CR into LF. Browsers submit text
// areas with CRLF, which breaks key files such as SSH private keys.
func unixLineEndings(value []byte) []byte {
	value = bytes.ReplaceAll(value, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(value, []byte("\r"), []byte("\n"))
}

// NormalizeLineEndings rewrites every stored value that has a carriage
// return, for values saved before writes converted them. It returns the ids
// rewritten. Their updated_at moves, so agents fetch the corrected value. A
// secret that can't be read is reported and doesn't stop the others.
func (r *SecretRepo) NormalizeLineEndings(ctx context.Context) ([]int64, error) {
	secrets, err := r.List(ctx)
	if err != nil {
		return nil, err
	}
	var (
		changed []int64
		errs    []error
	)
	for _, s := range secrets {
		value, err := r.Reveal(ctx, s.ID)
		if err == nil {
			if bytes.IndexByte(value, '\r') < 0 {
				continue
			}
			_, err = r.Update(ctx, s.ID, value)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("secret %d: %w", s.ID, err))
			continue
		}
		changed = append(changed, s.ID)
	}
	return changed, errors.Join(errs...)
}

// Create stores a new secret. The encryption is bound to the secret's id,
// which only exists once the row does, so the row is inserted and filled in
// within one transaction: an interruption leaves no half-made secret. Line
// endings are stored as LF.
func (r *SecretRepo) Create(ctx context.Context, name string, value []byte) (model.Secret, error) {
	tx, err := r.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return model.Secret{}, fmt.Errorf("storage: create secret: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit

	now := nowTimestamp()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO secrets (name, wrapped_dek, dek_nonce, ciphertext, value_nonce, created_at, updated_at)
			VALUES (?, '', '', '', '', ?, ?)`, name, now, now)
	if err != nil {
		if isUniqueNameViolation(err) {
			return model.Secret{}, ErrSecretNameTaken
		}
		return model.Secret{}, fmt.Errorf("storage: create secret: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return model.Secret{}, fmt.Errorf("storage: create secret: %w", err)
	}
	sv, err := r.seal(id, unixLineEndings(value))
	if err != nil {
		return model.Secret{}, err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE secrets SET wrapped_dek = ?, dek_nonce = ?, ciphertext = ?, value_nonce = ? WHERE id = ?`,
		sv.wrappedDEK, sv.dekNonce, sv.ciphertext, sv.valueNonce, id); err != nil {
		return model.Secret{}, fmt.Errorf("storage: create secret: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return model.Secret{}, fmt.Errorf("storage: create secret: %w", err)
	}
	return r.Get(ctx, id)
}

// Unreadable returns the ids of secrets whose value can't be decrypted,
// such as one left empty by an interrupted create in v0.1.0.
func (r *SecretRepo) Unreadable(ctx context.Context) (map[int64]bool, error) {
	qr, err := r.db.queryString(ctx, `SELECT id, wrapped_dek, dek_nonce, ciphertext, value_nonce FROM secrets`)
	if err != nil {
		return nil, fmt.Errorf("storage: check secrets: %w", err)
	}
	bad := map[int64]bool{}
	for qr.Next() {
		var (
			id  int64
			enc sealed
		)
		if err := qr.Scan(&id, &enc.wrappedDEK, &enc.dekNonce, &enc.ciphertext, &enc.valueNonce); err != nil {
			return nil, fmt.Errorf("storage: check secrets: %w", err)
		}
		if _, err := r.open(id, enc); err != nil {
			bad[id] = true
		}
	}
	return bad, nil
}

// Update re-encrypts a secret under a fresh DEK with a new value.
func (r *SecretRepo) Update(ctx context.Context, id int64, value []byte) (model.Secret, error) {
	sv, err := r.seal(id, unixLineEndings(value))
	if err != nil {
		return model.Secret{}, err
	}
	results, err := r.db.write(ctx, []Statement{{
		Query:     `UPDATE secrets SET wrapped_dek = ?, dek_nonce = ?, ciphertext = ?, value_nonce = ?, updated_at = ? WHERE id = ?`,
		Arguments: []interface{}{sv.wrappedDEK, sv.dekNonce, sv.ciphertext, sv.valueNonce, nowTimestamp(), id},
	}})
	if err := writeErr("write secret", results, err); err != nil {
		return model.Secret{}, err
	}
	if results[0].RowsAffected == 0 {
		return model.Secret{}, ErrSecretNotFound
	}
	return r.Get(ctx, id)
}

// Rename changes a secret's name. Its encryption is bound to its id, not
// its name, so nothing is re-encrypted. Token grants that derive their
// environment variable name from the secret's name follow the new name.
//
// A rename that would make two of one token's grants derive the same
// environment variable name is refused with ErrEnvNameTaken: /env would
// otherwise answer 409 and the token's consumers would stop starting.
func (r *SecretRepo) Rename(ctx context.Context, id int64, name string) (model.Secret, error) {
	if err := r.checkRenameEnvNames(ctx, id, name); err != nil {
		return model.Secret{}, err
	}
	results, err := r.db.write(ctx, []Statement{{
		Query:     `UPDATE secrets SET name = ?, updated_at = ? WHERE id = ?`,
		Arguments: []interface{}{name, nowTimestamp(), id},
	}})
	if err := writeErr("rename secret", results, err); err != nil {
		if isUniqueNameViolation(err) {
			return model.Secret{}, ErrSecretNameTaken
		}
		return model.Secret{}, err
	}
	if results[0].RowsAffected == 0 {
		return model.Secret{}, ErrSecretNotFound
	}
	return r.Get(ctx, id)
}

// checkRenameEnvNames looks at every token that exposes secret id under a
// name derived from the secret's name, and refuses newName if it derives a
// name another of that token's grants already uses.
func (r *SecretRepo) checkRenameEnvNames(ctx context.Context, id int64, newName string) error {
	qr, err := r.db.queryOne(ctx, Statement{
		Query: `SELECT s.name, o.env_name
			FROM machine_token_grants g
			JOIN machine_token_grants o ON o.token_id = g.token_id AND o.secret_id != g.secret_id
			JOIN secrets s ON s.id = o.secret_id
			WHERE g.secret_id = ? AND g.env_name IS NULL`,
		Arguments: []interface{}{id},
	})
	if err != nil {
		return fmt.Errorf("storage: check env names for rename of secret %d: %w", id, err)
	}
	derived := envname.Derive(newName)
	for qr.Next() {
		var (
			otherName string
			explicit  sql.NullString
		)
		if err := qr.Scan(&otherName, &explicit); err != nil {
			return fmt.Errorf("storage: scan grant for rename of secret %d: %w", id, err)
		}
		other := explicit.String
		if other == "" {
			other = envname.Derive(otherName)
		}
		if other == derived {
			return fmt.Errorf("%w: %s", ErrEnvNameTaken, derived)
		}
	}
	return nil
}

// Delete removes a secret. Token grants on it go with it (foreign key
// cascade).
func (r *SecretRepo) Delete(ctx context.Context, id int64) error {
	results, err := r.db.write(ctx, []Statement{{
		Query: `DELETE FROM secrets WHERE id = ?`, Arguments: []interface{}{id},
	}})
	if err := writeErr("delete secret", results, err); err != nil {
		return err
	}
	if results[0].RowsAffected == 0 {
		return ErrSecretNotFound
	}
	return nil
}

// Get returns a secret's metadata without decrypting its value.
func (r *SecretRepo) Get(ctx context.Context, id int64) (model.Secret, error) {
	qr, err := r.db.queryOne(ctx, Statement{
		Query:     `SELECT id, name, key_version, created_at, updated_at FROM secrets WHERE id = ?`,
		Arguments: []interface{}{id},
	})
	if err != nil {
		return model.Secret{}, fmt.Errorf("storage: get secret %d: %w", id, err)
	}
	if !qr.Next() {
		return model.Secret{}, ErrSecretNotFound
	}
	return scanSecret(qr)
}

// List returns every secret's metadata, ordered by name.
func (r *SecretRepo) List(ctx context.Context) ([]model.Secret, error) {
	qr, err := r.db.queryString(ctx, `SELECT id, name, key_version, created_at, updated_at FROM secrets ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("storage: list secrets: %w", err)
	}
	secrets := []model.Secret{}
	for qr.Next() {
		s, err := scanSecret(qr)
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, s)
	}
	return secrets, nil
}

// Reveal decrypts and returns a secret's value. Callers audit it.
func (r *SecretRepo) Reveal(ctx context.Context, id int64) ([]byte, error) {
	qr, err := r.db.queryOne(ctx, Statement{
		Query:     `SELECT wrapped_dek, dek_nonce, ciphertext, value_nonce FROM secrets WHERE id = ?`,
		Arguments: []interface{}{id},
	})
	if err != nil {
		return nil, fmt.Errorf("storage: reveal secret %d: %w", id, err)
	}
	if !qr.Next() {
		return nil, ErrSecretNotFound
	}
	var enc sealed
	if err := qr.Scan(&enc.wrappedDEK, &enc.dekNonce, &enc.ciphertext, &enc.valueNonce); err != nil {
		return nil, fmt.Errorf("storage: scan secret %d: %w", id, err)
	}
	return r.open(id, enc)
}

func scanSecret(qr *QueryResult) (model.Secret, error) {
	var (
		s                  model.Secret
		createdRaw, updRaw string
	)
	if err := qr.Scan(&s.ID, &s.Name, &s.KeyVersion, &createdRaw, &updRaw); err != nil {
		return model.Secret{}, fmt.Errorf("storage: scan secret: %w", err)
	}
	var err error
	if s.CreatedAt, err = parseTimestamp(createdRaw); err != nil {
		return model.Secret{}, fmt.Errorf("storage: parse created_at: %w", err)
	}
	if s.UpdatedAt, err = parseTimestamp(updRaw); err != nil {
		return model.Secret{}, fmt.Errorf("storage: parse updated_at: %w", err)
	}
	return s, nil
}

// writeErr folds a write's two error channels into one.
func writeErr(what string, results []WriteResult, err error) error {
	if err != nil {
		return fmt.Errorf("storage: %s: %w", what, err)
	}
	if len(results) > 0 && results[0].Err != nil {
		return fmt.Errorf("storage: %s: %w", what, results[0].Err)
	}
	return nil
}

func isUniqueNameViolation(err error) bool {
	return strings.Contains(err.Error(), "UNIQUE constraint failed: secrets.name")
}

func b64enc(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func b64dec(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

// timeOrNil formats t for storage, or returns nil for a NULL column.
func timeOrNil(t *time.Time) interface{} {
	if t == nil {
		return nil
	}
	return formatTimestamp(*t)
}
