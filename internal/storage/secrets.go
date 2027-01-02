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
	"github.com/voidgrid/voidgrid-secrets/internal/generate"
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

// seal encrypts a secret's current value.
func (r *SecretRepo) seal(id int64, value []byte) (sealed, error) {
	return r.sealWith(value, func(part string) []byte { return secretAD(id, part) })
}

// sealWith encrypts value, binding its two parts to what ad returns.
func (r *SecretRepo) sealWith(value []byte, ad func(part string) []byte) (sealed, error) {
	dek, err := crypto.GenerateDEK()
	if err != nil {
		return sealed{}, err
	}
	wrappedDEK, dekNonce, err := crypto.WrapDEKWithAD(r.rootKey, dek, ad("dek"))
	if err != nil {
		return sealed{}, err
	}
	ciphertext, valueNonce, err := crypto.EncryptWithAD(dek, value, ad("value"))
	if err != nil {
		return sealed{}, err
	}
	return sealed{b64enc(wrappedDEK), b64enc(dekNonce), b64enc(ciphertext), b64enc(valueNonce)}, nil
}

func (r *SecretRepo) open(id int64, enc sealed) ([]byte, error) {
	return r.openWith(id, enc, func(part string) []byte { return secretAD(id, part) })
}

func (r *SecretRepo) openWith(id int64, enc sealed, ad func(part string) []byte) ([]byte, error) {
	var parts [4][]byte
	for i, s := range []string{enc.wrappedDEK, enc.dekNonce, enc.ciphertext, enc.valueNonce} {
		b, err := b64dec(s)
		if err != nil {
			return nil, fmt.Errorf("storage: decode secret %d: %w", id, err)
		}
		parts[i] = b
	}
	dek, err := crypto.UnwrapDEKWithAD(r.rootKey, parts[0], parts[1], ad("dek"))
	if err != nil {
		return nil, fmt.Errorf("storage: unwrap DEK for secret %d: %w", id, err)
	}
	plaintext, err := crypto.DecryptWithAD(dek, parts[2], parts[3], ad("value"))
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
			// Not a new value, so the faulty form isn't kept as an old one.
			err = r.inTx(ctx, "convert line endings", func(tx *sql.Tx) error {
				return r.setCurrent(ctx, tx, s.ID, unixLineEndings(value), nowTimestamp(), s.AwaitingDone)
			})
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("secret %d: %w", s.ID, err))
			continue
		}
		changed = append(changed, s.ID)
	}
	return changed, errors.Join(errs...)
}

// Create stores a new secret. Line endings are stored as LF.
func (r *SecretRepo) Create(ctx context.Context, name string, value []byte) (model.Secret, error) {
	var id int64
	err := r.inTx(ctx, "create secret", func(tx *sql.Tx) (err error) {
		id, err = r.insert(ctx, tx, name, unixLineEndings(value), generate.Spec{})
		return err
	})
	if err != nil {
		return model.Secret{}, err
	}
	return r.Get(ctx, id)
}

// insert adds a secret. The encryption is bound to the secret's id, which
// only exists once the row does, so the row is inserted and filled in
// within one transaction: an interruption leaves no half-made secret.
func (r *SecretRepo) insert(ctx context.Context, tx *sql.Tx, name string, value []byte, spec generate.Spec) (int64, error) {
	now := nowTimestamp()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO secrets (name, wrapped_dek, dek_nonce, ciphertext, value_nonce, created_at, updated_at, value_set_at, gen_kind, gen_size)
			VALUES (?, '', '', '', '', ?, ?, ?, ?, ?)`, name, now, now, now, spec.Kind, spec.Size)
	if err != nil {
		if isUniqueNameViolation(err) {
			return 0, ErrSecretNameTaken
		}
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	sv, err := r.seal(id, value)
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx,
		`UPDATE secrets SET wrapped_dek = ?, dek_nonce = ?, ciphertext = ?, value_nonce = ? WHERE id = ?`,
		sv.wrappedDEK, sv.dekNonce, sv.ciphertext, sv.valueNonce, id)
	return id, err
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

// Delete removes a secret with its old values and token grants (foreign
// key cascade). For half of a key pair, the other half goes too.
func (r *SecretRepo) Delete(ctx context.Context, id int64) error {
	return r.inTx(ctx, "delete secret", func(tx *sql.Tx) error {
		s, err := loadSecret(ctx, tx, id)
		if err != nil {
			return err
		}
		for _, half := range halves(s) {
			if _, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE id = ?`, half); err != nil {
				return err
			}
		}
		return nil
	})
}

// Get returns a secret's metadata without decrypting its value.
func (r *SecretRepo) Get(ctx context.Context, id int64) (model.Secret, error) {
	qr, err := r.db.queryOne(ctx, Statement{Query: selectSecrets + ` WHERE s.id = ?`, Arguments: []interface{}{id}})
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
	qr, err := r.db.queryString(ctx, selectSecrets+` ORDER BY s.name`)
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
	value, _, err := r.RevealVersion(ctx, id)
	return value, err
}

// RevealVersion is Reveal, also returning which of the secret's values it
// is (see RecordFetches).
func (r *SecretRepo) RevealVersion(ctx context.Context, id int64) ([]byte, int64, error) {
	return r.current(ctx, r.db.sql, id)
}

func (r *SecretRepo) current(ctx context.Context, q querier, id int64) ([]byte, int64, error) {
	var (
		enc     sealed
		version int64
	)
	err := q.QueryRowContext(ctx, `SELECT wrapped_dek, dek_nonce, ciphertext, value_nonce, value_version FROM secrets WHERE id = ?`, id).
		Scan(&enc.wrappedDEK, &enc.dekNonce, &enc.ciphertext, &enc.valueNonce, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, ErrSecretNotFound
	}
	if err != nil {
		return nil, 0, fmt.Errorf("storage: reveal secret %d: %w", id, err)
	}
	value, err := r.open(id, enc)
	return value, version, err
}

//nolint:gosec // column names, no credential
const selectSecrets = `SELECT s.id, s.name, s.key_version, s.created_at, s.updated_at, s.can_generate, s.gen_kind, s.gen_size,
	s.value_version, s.value_set_at, s.awaiting_done,
	(SELECT h.set_at FROM secret_values h WHERE h.secret_id = s.id AND h.state = 'held'),
	p.kind, p.private_id, p.public_id
	FROM secrets s LEFT JOIN key_pairs p ON s.id IN (p.private_id, p.public_id)`

// loadSecret is Get within a transaction.
func loadSecret(ctx context.Context, tx *sql.Tx, id int64) (model.Secret, error) {
	s, err := scanSecret(tx.QueryRowContext(ctx, selectSecrets+` WHERE s.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return model.Secret{}, ErrSecretNotFound
	}
	return s, err
}

func scanSecret(row interface{ Scan(dest ...any) error }) (model.Secret, error) {
	var (
		s                       model.Secret
		created, updated, setAt string
		held, pairKind          sql.NullString
		privateID, publicID     sql.NullInt64
	)
	if err := row.Scan(&s.ID, &s.Name, &s.KeyVersion, &created, &updated, &s.CanGenerate, &s.GenKind, &s.GenSize,
		&s.ValueVersion, &setAt, &s.AwaitingDone, &held, &pairKind, &privateID, &publicID); err != nil {
		return model.Secret{}, fmt.Errorf("storage: scan secret: %w", err)
	}
	var err error
	if s.CreatedAt, err = parseTimestamp(created); err != nil {
		return model.Secret{}, fmt.Errorf("storage: parse created_at: %w", err)
	}
	if s.UpdatedAt, err = parseTimestamp(updated); err != nil {
		return model.Secret{}, fmt.Errorf("storage: parse updated_at: %w", err)
	}
	if s.ValueSetAt, err = parseTimestamp(setAt); err != nil {
		return model.Secret{}, fmt.Errorf("storage: parse value_set_at: %w", err)
	}
	if s.HeldAt, err = parseNullableTimestamp(held.String, held.Valid); err != nil {
		return model.Secret{}, fmt.Errorf("storage: parse held time: %w", err)
	}
	if pairKind.Valid {
		s.Pair = &model.KeyPair{Kind: pairKind.String, PrivateID: privateID.Int64, PublicID: publicID.Int64}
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
