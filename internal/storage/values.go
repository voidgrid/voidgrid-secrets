package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/generate"
	"github.com/voidgrid/voidgrid-secrets/internal/model"
)

const (
	// MaxOldValues is how many earlier values are kept of each secret.
	MaxOldValues = 3
	// OldValueDays is how long an old value is kept after a change by hand,
	// or after a change to a generated value was marked done.
	OldValueDays = 30
)

var (
	// ErrGenerateOff is returned when a secret isn't set to be generated.
	ErrGenerateOff = errors.New("storage: this secret is replaced by hand - allow generating first")
	// ErrHeldExists is returned instead of throwing away a held value.
	ErrHeldExists = errors.New("storage: a generated value is already waiting to be used")
	// ErrNoHeldValue is returned when no value is waiting.
	ErrNoHeldValue = errors.New("storage: no value is waiting to be used")
	// ErrNotAwaitingDone is returned when there is no change to mark done.
	ErrNotAwaitingDone = errors.New("storage: there is no change to mark as done")
	// ErrNoOldValue is returned when an old value is gone or never existed.
	ErrNoOldValue = errors.New("storage: that old value no longer exists")
	// ErrPublicHalf is returned for an attempt to set a public key, which
	// always follows from the private one.
	ErrPublicHalf = errors.New("storage: this is the public half of a key pair - change the private key instead")
)

// inTx runs fn in a transaction. fn must use tx only: the database has one
// connection, so anything else would wait for itself.
func (r *SecretRepo) inTx(ctx context.Context, what string, fn func(tx *sql.Tx) error) error {
	tx, err := r.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storage: %s: %w", what, err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	if err := fn(tx); err != nil {
		return fmt.Errorf("storage: %s: %w", what, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storage: %s: %w", what, err)
	}
	return nil
}

// change runs fn on a secret in a transaction and returns it afterwards.
func (r *SecretRepo) change(ctx context.Context, what string, id int64, fn func(tx *sql.Tx, s model.Secret) error) (model.Secret, error) {
	err := r.inTx(ctx, what, func(tx *sql.Tx) error {
		s, err := loadSecret(ctx, tx, id)
		if err != nil {
			return err
		}
		return fn(tx, s)
	})
	if err != nil {
		return model.Secret{}, err
	}
	return r.Get(ctx, id)
}

// halves returns the ids a change to s applies to: both halves of a key
// pair, the private one first.
func halves(s model.Secret) []int64 {
	if s.Pair != nil {
		return []int64{s.Pair.PrivateID, s.Pair.PublicID}
	}
	return []int64{s.ID}
}

// keptValueAD is what an old or held value is bound to. id is its row and
// its secret, as "ROW/SECRET".
func keptValueAD(id, part string) []byte {
	return []byte("voidgrid-secrets/secret-value/" + id + "/" + part)
}

// CreateGenerated stores a new secret with a generated value.
func (r *SecretRepo) CreateGenerated(ctx context.Context, name string, spec generate.Spec) (model.Secret, error) {
	spec, err := spec.Normalize()
	if err != nil {
		return model.Secret{}, err
	}
	value, err := generate.Value(spec)
	if err != nil {
		return model.Secret{}, err
	}
	var id int64
	if err := r.inTx(ctx, "create secret", func(tx *sql.Tx) (err error) {
		id, err = r.insert(ctx, tx, name, value, spec)
		return err
	}); err != nil {
		return model.Secret{}, err
	}
	return r.Get(ctx, id)
}

// PublicName is the name a key pair's public half gets.
func PublicName(name string) string { return name + "_pub" }

// CreatePair stores a key pair as two secrets, the public half named by
// PublicName, and returns the private one. A nil private key generates a
// new pair.
func (r *SecretRepo) CreatePair(ctx context.Context, name, kind string, private []byte) (model.Secret, error) {
	private, public, err := pairValues(kind, private)
	if err != nil {
		return model.Secret{}, err
	}
	var id int64
	if err := r.inTx(ctx, "create key pair", func(tx *sql.Tx) (err error) {
		if id, err = r.insert(ctx, tx, name, private, generate.Spec{Kind: kind}); err != nil {
			return err
		}
		publicID, err := r.insert(ctx, tx, PublicName(name), public, generate.Spec{Kind: kind})
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO key_pairs (private_id, public_id, kind) VALUES (?, ?, ?)`, id, publicID, kind)
		return err
	}); err != nil {
		return model.Secret{}, err
	}
	return r.Get(ctx, id)
}

func pairValues(kind string, private []byte) (priv, pub []byte, err error) {
	if private == nil {
		return generate.Pair(kind)
	}
	return generate.FromPrivate(kind, private)
}

// Update replaces a secret's value by hand, keeping the one before it for
// OldValueDays. For a key pair, value is the private key and the public
// one is worked out from it.
func (r *SecretRepo) Update(ctx context.Context, id int64, value []byte) (model.Secret, error) {
	return r.change(ctx, "update secret", id, func(tx *sql.Tx, s model.Secret) error {
		values := [][]byte{unixLineEndings(value)}
		if s.Pair != nil {
			if s.IsPublicHalf() {
				return ErrPublicHalf
			}
			private, public, err := generate.FromPrivate(s.Pair.Kind, value)
			if err != nil {
				return err
			}
			values = [][]byte{private, public}
		}
		return r.replace(ctx, tx, s, values, false)
	})
}

// SetCanGenerate allows or stops generating new values for a secret (both
// halves of a key pair).
func (r *SecretRepo) SetCanGenerate(ctx context.Context, id int64, allow bool) (model.Secret, error) {
	return r.change(ctx, "set generating", id, func(tx *sql.Tx, s model.Secret) error {
		for _, half := range halves(s) {
			if _, err := tx.ExecContext(ctx, `UPDATE secrets SET can_generate = ? WHERE id = ?`, allow, half); err != nil {
				return err
			}
		}
		return nil
	})
}

// GenerateOptions says how Generate treats the new value.
type GenerateOptions struct {
	// Spec is what to generate; an empty Kind repeats the last one. Key
	// pairs always get a new pair of their kind.
	Spec generate.Spec
	// Hold keeps the new value aside until UseHeld.
	Hold bool
	// ReplaceHeld throws away a value that is already waiting.
	ReplaceHeld bool
}

// Generate makes a new value for a secret that allows it. The value it
// replaces is kept until MarkDone, and then for OldValueDays.
func (r *SecretRepo) Generate(ctx context.Context, id int64, o GenerateOptions) (model.Secret, error) {
	return r.change(ctx, "generate value", id, func(tx *sql.Tx, s model.Secret) error {
		if !s.CanGenerate {
			return ErrGenerateOff
		}
		if s.HeldAt != nil && !o.ReplaceHeld {
			return ErrHeldExists
		}
		values, spec, err := newValues(s, o.Spec)
		if err != nil {
			return err
		}
		if err := dropHeld(ctx, tx, s); err != nil {
			return err
		}
		now := nowTimestamp()
		for _, half := range halves(s) {
			if _, err := tx.ExecContext(ctx, `UPDATE secrets SET gen_kind = ?, gen_size = ? WHERE id = ?`, spec.Kind, spec.Size, half); err != nil {
				return err
			}
		}
		if o.Hold {
			return r.keep(ctx, tx, s, values, keptValue{state: "held", setAt: now})
		}
		return r.replace(ctx, tx, s, values, true)
	})
}

func newValues(s model.Secret, spec generate.Spec) ([][]byte, generate.Spec, error) {
	if s.Pair != nil {
		if spec.Kind != "" && spec.Kind != s.Pair.Kind {
			return nil, spec, fmt.Errorf("%w: this is a key pair, which gets a new pair of the same kind", generate.ErrInvalidSpec)
		}
		private, public, err := generate.Pair(s.Pair.Kind)
		return [][]byte{private, public}, generate.Spec{Kind: s.Pair.Kind}, err
	}
	if spec.Kind == "" {
		spec.Kind = s.GenKind
		if spec.Size == 0 {
			spec.Size = s.GenSize
		}
	}
	spec, err := spec.Normalize()
	if err != nil {
		return nil, spec, err
	}
	value, err := generate.Value(spec)
	return [][]byte{value}, spec, err
}

// UseHeld puts the held value to use. onlyIfAllowed refuses it once the
// secret no longer allows generating.
func (r *SecretRepo) UseHeld(ctx context.Context, id int64, onlyIfAllowed bool) (model.Secret, error) {
	return r.change(ctx, "use held value", id, func(tx *sql.Tx, s model.Secret) error {
		if s.HeldAt == nil {
			return ErrNoHeldValue
		}
		if onlyIfAllowed && !s.CanGenerate {
			return ErrGenerateOff
		}
		var values [][]byte
		for _, half := range halves(s) {
			v, err := r.kept(ctx, tx, half, `state = 'held'`)
			if err != nil {
				return err
			}
			values = append(values, v)
		}
		if err := dropHeld(ctx, tx, s); err != nil {
			return err
		}
		return r.replace(ctx, tx, s, values, true)
	})
}

// CancelHeld throws the held value away.
func (r *SecretRepo) CancelHeld(ctx context.Context, id int64) (model.Secret, error) {
	return r.change(ctx, "cancel held value", id, func(tx *sql.Tx, s model.Secret) error {
		if s.HeldAt == nil {
			return ErrNoHeldValue
		}
		return dropHeld(ctx, tx, s)
	})
}

func dropHeld(ctx context.Context, tx *sql.Tx, s model.Secret) error {
	for _, half := range halves(s) {
		if _, err := tx.ExecContext(ctx, `DELETE FROM secret_values WHERE secret_id = ? AND state = 'held'`, half); err != nil {
			return err
		}
	}
	return nil
}

// MarkDone says the current, generated value works everywhere. The values
// before it are deleted OldValueDays from now.
func (r *SecretRepo) MarkDone(ctx context.Context, id int64) (model.Secret, error) {
	return r.change(ctx, "mark change done", id, func(tx *sql.Tx, s model.Secret) error {
		if !s.AwaitingDone {
			return ErrNotAwaitingDone
		}
		for _, half := range halves(s) {
			if _, err := tx.ExecContext(ctx, `UPDATE secrets SET awaiting_done = 0 WHERE id = ?`, half); err != nil {
				return err
			}
		}
		return startCountdown(ctx, tx, s, time.Now())
	})
}

func startCountdown(ctx context.Context, tx *sql.Tx, s model.Secret, now time.Time) error {
	for _, half := range halves(s) {
		if _, err := tx.ExecContext(ctx, `UPDATE secret_values SET delete_after = ? WHERE secret_id = ? AND state = 'old' AND delete_after IS NULL`,
			formatTimestamp(now.AddDate(0, 0, OldValueDays)), half); err != nil {
			return err
		}
	}
	return nil
}

// liveOld selects old values that haven't reached their deletion date. Its
// one parameter is the current time.
const liveOld = `state = 'old' AND (delete_after IS NULL OR delete_after > ?)`

// OldValues lists a secret's old values, the latest first.
func (r *SecretRepo) OldValues(ctx context.Context, id int64) ([]model.OldValue, error) {
	qr, err := r.db.queryOne(ctx, Statement{
		Query:     `SELECT change_id, set_at, replaced_at, delete_after FROM secret_values WHERE secret_id = ? AND ` + liveOld + ` ORDER BY id DESC`,
		Arguments: []interface{}{id, nowTimestamp()},
	})
	if err != nil {
		return nil, fmt.Errorf("storage: list old values of secret %d: %w", id, err)
	}
	out := []model.OldValue{}
	for qr.Next() {
		var (
			v               model.OldValue
			setAt, replaced string
			deleteAfter     sql.NullString
		)
		if err := qr.Scan(&v.ID, &setAt, &replaced, &deleteAfter); err != nil {
			return nil, fmt.Errorf("storage: scan old value: %w", err)
		}
		if v.SetAt, err = parseTimestamp(setAt); err != nil {
			return nil, fmt.Errorf("storage: parse set_at: %w", err)
		}
		if v.ReplacedAt, err = parseTimestamp(replaced); err != nil {
			return nil, fmt.Errorf("storage: parse replaced_at: %w", err)
		}
		if v.DeleteAfter, err = parseNullableTimestamp(deleteAfter.String, deleteAfter.Valid); err != nil {
			return nil, fmt.Errorf("storage: parse delete_after: %w", err)
		}
		out = append(out, v)
	}
	return out, nil
}

// RevealOld returns an old value. Callers audit it.
func (r *SecretRepo) RevealOld(ctx context.Context, id, oldID int64) ([]byte, error) {
	return r.kept(ctx, r.db.sql, id, liveOld+` AND change_id = ?`, nowTimestamp(), oldID)
}

// RevealHeld returns the held value. Callers audit it.
func (r *SecretRepo) RevealHeld(ctx context.Context, id int64) ([]byte, error) {
	v, err := r.kept(ctx, r.db.sql, id, `state = 'held'`)
	if errors.Is(err, ErrNoOldValue) {
		return nil, ErrNoHeldValue
	}
	return v, err
}

// RestoreOld makes an old value current again. The value it replaces is
// kept as an old one, like after a change by hand.
func (r *SecretRepo) RestoreOld(ctx context.Context, id, oldID int64) (model.Secret, error) {
	return r.change(ctx, "restore old value", id, func(tx *sql.Tx, s model.Secret) error {
		var values [][]byte
		for _, half := range halves(s) {
			v, err := r.kept(ctx, tx, half, liveOld+` AND change_id = ?`, nowTimestamp(), oldID)
			if err != nil {
				return err
			}
			values = append(values, v)
		}
		if err := deleteOld(ctx, tx, s, oldID); err != nil {
			return err
		}
		return r.replace(ctx, tx, s, values, false)
	})
}

// DeleteOld deletes an old value now, for one that leaked.
func (r *SecretRepo) DeleteOld(ctx context.Context, id, oldID int64) (model.Secret, error) {
	return r.change(ctx, "delete old value", id, func(tx *sql.Tx, s model.Secret) error {
		return deleteOld(ctx, tx, s, oldID)
	})
}

func deleteOld(ctx context.Context, tx *sql.Tx, s model.Secret, oldID int64) error {
	for _, half := range halves(s) {
		res, err := tx.ExecContext(ctx, `DELETE FROM secret_values WHERE secret_id = ? AND state = 'old' AND change_id = ?`, half, oldID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return errors.Join(ErrNoOldValue, err)
		}
	}
	return nil
}

// DeleteExpired deletes old values that have reached their date and
// returns how many.
func (r *SecretRepo) DeleteExpired(ctx context.Context) (int64, error) {
	results, err := r.db.write(ctx, []Statement{{
		Query: `DELETE FROM secret_values WHERE state = 'old' AND delete_after <= ?`, Arguments: []interface{}{nowTimestamp()},
	}})
	if err := writeErr("delete expired old values", results, err); err != nil {
		return 0, err
	}
	return results[0].RowsAffected, nil
}

// RecordFetches notes which value of each secret a token just got.
// versions maps secret ids to RevealVersion's version.
func (r *SecretRepo) RecordFetches(ctx context.Context, tokenID int64, versions map[int64]int64) error {
	now := nowTimestamp()
	stmts := make([]Statement, 0, len(versions))
	for id, version := range versions {
		stmts = append(stmts, Statement{
			Query: `INSERT INTO secret_fetches (token_id, secret_id, value_version, fetched_at) VALUES (?, ?, ?, ?)
				ON CONFLICT (token_id, secret_id) DO UPDATE SET value_version = excluded.value_version, fetched_at = excluded.fetched_at
				WHERE value_version != excluded.value_version`,
			Arguments: []interface{}{tokenID, id, version, now},
		})
	}
	results, err := r.db.write(ctx, stmts)
	return writeErrAll("record fetches", results, err)
}

// replace makes values (one per half) current and keeps the ones before
// them. After a change by hand every old value's days are counted from
// now; after a generated one, only once it is marked done.
func (r *SecretRepo) replace(ctx context.Context, tx *sql.Tx, s model.Secret, values [][]byte, generated bool) error {
	now := time.Now()
	ids := halves(s)
	before := make([][]byte, len(ids))
	same, readable := true, true
	for i, id := range ids {
		v, _, err := r.current(ctx, tx, id)
		if err != nil {
			// Nothing worth keeping, such as the empty value an interrupted
			// create left behind in v0.1.0.
			readable = false
		}
		before[i] = v
		same = same && err == nil && bytes.Equal(v, values[i])
	}
	awaiting := s.AwaitingDone
	if !same {
		awaiting = generated
		if readable {
			old := keptValue{state: "old", setAt: formatTimestamp(s.ValueSetAt), replacedAt: formatTimestamp(now), confirmed: !s.AwaitingDone}
			if err := r.keep(ctx, tx, s, before, old); err != nil {
				return err
			}
		}
	}
	for i, id := range ids {
		if err := r.setCurrent(ctx, tx, id, values[i], formatTimestamp(now), awaiting); err != nil {
			return err
		}
	}
	if !awaiting {
		if err := startCountdown(ctx, tx, s, now); err != nil {
			return err
		}
	}
	return r.trimOld(ctx, tx, s, now)
}

// setCurrent stores a secret's current value under a fresh key.
func (r *SecretRepo) setCurrent(ctx context.Context, tx *sql.Tx, id int64, value []byte, now string, awaitingDone bool) error {
	sv, err := r.seal(id, value)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE secrets SET wrapped_dek = ?, dek_nonce = ?, ciphertext = ?, value_nonce = ?,
		updated_at = ?, value_set_at = ?, value_version = value_version + 1, awaiting_done = ? WHERE id = ?`,
		sv.wrappedDEK, sv.dekNonce, sv.ciphertext, sv.valueNonce, now, now, awaitingDone, id)
	return err
}

type keptValue struct {
	state, setAt, replacedAt string
	confirmed                bool
}

// keep stores values (one per half) as old or held.
func (r *SecretRepo) keep(ctx context.Context, tx *sql.Tx, s model.Secret, values [][]byte, k keptValue) error {
	var replacedAt any
	if k.replacedAt != "" {
		replacedAt = k.replacedAt
	}
	var changeID int64
	for i, id := range halves(s) {
		res, err := tx.ExecContext(ctx, `INSERT INTO secret_values
			(secret_id, change_id, state, wrapped_dek, dek_nonce, ciphertext, value_nonce, set_at, replaced_at, confirmed)
			VALUES (?, ?, ?, '', '', '', '', ?, ?, ?)`, id, changeID, k.state, k.setAt, replacedAt, k.confirmed)
		if err != nil {
			return err
		}
		row, err := res.LastInsertId()
		if err != nil {
			return err
		}
		if i == 0 {
			changeID = row
		}
		bound := fmt.Sprintf("%d/%d", row, id)
		sv, err := r.sealWith(values[i], func(part string) []byte { return keptValueAD(bound, part) })
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE secret_values SET change_id = ?, wrapped_dek = ?, dek_nonce = ?, ciphertext = ?, value_nonce = ? WHERE id = ?`,
			changeID, sv.wrappedDEK, sv.dekNonce, sv.ciphertext, sv.valueNonce, row); err != nil {
			return err
		}
	}
	return nil
}

// kept decrypts the old or held value of a secret that where selects.
func (r *SecretRepo) kept(ctx context.Context, q querier, id int64, where string, args ...any) ([]byte, error) {
	var (
		row int64
		enc sealed
	)
	err := q.QueryRowContext(ctx, `SELECT id, wrapped_dek, dek_nonce, ciphertext, value_nonce FROM secret_values WHERE secret_id = ? AND `+where,
		append([]any{id}, args...)...).Scan(&row, &enc.wrappedDEK, &enc.dekNonce, &enc.ciphertext, &enc.valueNonce)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoOldValue
	}
	if err != nil {
		return nil, fmt.Errorf("storage: read old value of secret %d: %w", id, err)
	}
	bound := fmt.Sprintf("%d/%d", row, id)
	return r.openWith(id, enc, func(part string) []byte { return keptValueAD(bound, part) })
}

// trimOld deletes expired old values and then the oldest beyond
// MaxOldValues, but never the last one known to work.
func (r *SecretRepo) trimOld(ctx context.Context, tx *sql.Tx, s model.Secret, now time.Time) error {
	ids := halves(s)
	rows, err := tx.QueryContext(ctx, `SELECT change_id, confirmed, delete_after IS NOT NULL AND delete_after <= ?
		FROM secret_values WHERE secret_id = ? AND state = 'old' ORDER BY id DESC`, formatTimestamp(now), ids[0])
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var (
		keep, drop []int64
		working    int64
	)
	for rows.Next() {
		var (
			changeID           int64
			confirmed, expired bool
		)
		if err := rows.Scan(&changeID, &confirmed, &expired); err != nil {
			return err
		}
		if expired {
			drop = append(drop, changeID)
			continue
		}
		if confirmed && working == 0 {
			working = changeID
		}
		keep = append(keep, changeID)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for i := len(keep) - 1; len(keep) > MaxOldValues && i >= 0; i-- {
		if keep[i] != working {
			drop = append(drop, keep[i])
			keep = append(keep[:i], keep[i+1:]...)
		}
	}
	for _, changeID := range drop {
		if err := deleteOld(ctx, tx, s, changeID); err != nil {
			return err
		}
	}
	return nil
}

// UserMessage returns what to tell the user about an error that is theirs
// to act on, or "" for any other.
func UserMessage(err error) string {
	switch {
	case errors.Is(err, generate.ErrInvalidSpec), errors.Is(err, generate.ErrInvalidKey):
		// These carry a reason; drop what wraps them.
		for e := err; e != nil; e = errors.Unwrap(e) {
			if u := errors.Unwrap(e); u == generate.ErrInvalidSpec || u == generate.ErrInvalidKey { //nolint:errorlint // looking for the level right above
				return e.Error()
			}
		}
		return err.Error()
	case errors.Is(err, ErrGenerateOff):
		return "this secret is replaced by hand - allow generating first"
	case errors.Is(err, ErrHeldExists):
		return "a generated value is already waiting to be used - use, cancel or replace it"
	case errors.Is(err, ErrNoHeldValue):
		return "no value is waiting to be used"
	case errors.Is(err, ErrNotAwaitingDone):
		return "there is no change to mark as done"
	case errors.Is(err, ErrNoOldValue):
		return "that old value no longer exists"
	case errors.Is(err, ErrPublicHalf):
		return "this is the public half of a key pair - change the private key instead"
	}
	return ""
}
