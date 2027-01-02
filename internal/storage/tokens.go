package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/auth/token"
	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
	"github.com/voidgrid/voidgrid-secrets/internal/envname"
	"github.com/voidgrid/voidgrid-secrets/internal/model"
)

// ErrInvalidEnvName is returned by AddGrant for an environment variable
// name that isn't uppercase letters, digits and underscores.
var ErrInvalidEnvName = errors.New("storage: invalid environment variable name")

// ErrEnvNameTaken is returned by AddGrant when the grant's effective
// environment variable name is already used by another of the same
// token's grants - `voidgrid-secrets run` couldn't expose both.
var ErrEnvNameTaken = errors.New("storage: environment variable name already used by another grant on this token")

// ErrTokenActive is returned by Delete for a token that is neither revoked
// nor expired.
var ErrTokenActive = errors.New("storage: token is still active")

// TokenRepo provides access to machine tokens and their per-secret grants.
// It implements token.Authenticator.
type TokenRepo struct {
	db *DB
}

// NewTokenRepo returns a TokenRepo backed by db.
func NewTokenRepo(db *DB) *TokenRepo {
	return &TokenRepo{db: db}
}

const tokenColumns = `id, description, created_at, expires_at, revoked_at, last_used_at, provision`

// Create generates a new machine token, stores only its hash, and returns
// the plaintext token (shown to the caller exactly once) with its stored
// metadata.
func (r *TokenRepo) Create(ctx context.Context, description string, expiresAt *time.Time) (plaintext string, mt model.MachineToken, err error) {
	return r.CreateWith(ctx, description, expiresAt, false)
}

// CreateWith is Create with the provisioning flag: a provisioning token
// may list and create secrets over the API.
func (r *TokenRepo) CreateWith(ctx context.Context, description string, expiresAt *time.Time, provision bool) (plaintext string, mt model.MachineToken, err error) {
	plaintext, err = token.Generate()
	if err != nil {
		return "", model.MachineToken{}, err
	}
	results, err := r.db.write(ctx, []Statement{{
		Query:     `INSERT INTO machine_tokens (token_hash, description, expires_at, created_at, provision) VALUES (?, ?, ?, ?, ?)`,
		Arguments: []interface{}{crypto.HashToken(plaintext), description, timeOrNil(expiresAt), nowTimestamp(), provision},
	}})
	if err := writeErr("create machine token", results, err); err != nil {
		return "", model.MachineToken{}, err
	}
	mt, err = r.Get(ctx, results[0].LastInsertID)
	if err != nil {
		return "", model.MachineToken{}, err
	}
	return plaintext, mt, nil
}

// Authenticate implements token.Authenticator: it hashes plaintext, looks
// up the matching token, rejects it if revoked or expired, records
// last_used_at, and returns the token's metadata and grants.
func (r *TokenRepo) Authenticate(ctx context.Context, plaintext string) (model.MachineToken, []model.TokenGrant, error) {
	qr, err := r.db.queryOne(ctx, Statement{
		Query:     `SELECT ` + tokenColumns + ` FROM machine_tokens WHERE token_hash = ?`,
		Arguments: []interface{}{crypto.HashToken(plaintext)},
	})
	if err != nil {
		return model.MachineToken{}, nil, fmt.Errorf("storage: authenticate token: %w", err)
	}
	if !qr.Next() {
		return model.MachineToken{}, nil, token.ErrInvalidToken
	}
	mt, err := scanMachineToken(qr)
	if err != nil {
		return model.MachineToken{}, nil, err
	}
	if mt.RevokedAt != nil || (mt.ExpiresAt != nil && mt.ExpiresAt.Before(time.Now())) {
		return model.MachineToken{}, nil, token.ErrInvalidToken
	}

	grants, err := r.ListGrants(ctx, mt.ID)
	if err != nil {
		return model.MachineToken{}, nil, err
	}

	now := time.Now()
	results, err := r.db.write(ctx, []Statement{{
		Query: `UPDATE machine_tokens SET last_used_at = ? WHERE id = ?`, Arguments: []interface{}{formatTimestamp(now), mt.ID},
	}})
	if err := writeErr("record token use", results, err); err != nil {
		return model.MachineToken{}, nil, err
	}
	mt.LastUsedAt = &now
	return mt, grants, nil
}

// Revoke marks a token revoked; it can never authenticate again.
func (r *TokenRepo) Revoke(ctx context.Context, id int64) error {
	results, err := r.db.write(ctx, []Statement{{
		Query:     `UPDATE machine_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`,
		Arguments: []interface{}{nowTimestamp(), id},
	}})
	return writeErr("revoke token", results, err)
}

// AddGrant gives token tokenID permission ("read" or "write") on a secret,
// exposed to `run` and the agent under envName - or, if envName is empty,
// a name derived from the secret's name. Grants whose effective names
// collide on one token are refused. Both the token and the secret must
// exist.
func (r *TokenRepo) AddGrant(ctx context.Context, tokenID, secretID int64, permission, envName string) error {
	if envName != "" && !envname.Valid(envName) {
		return fmt.Errorf("%w: %q", ErrInvalidEnvName, envName)
	}
	effective := envName
	if effective == "" {
		name, err := r.secretName(ctx, secretID)
		if err != nil {
			return err
		}
		effective = envname.Derive(name)
	}
	existing, err := r.EnvGrants(ctx, tokenID)
	if err != nil {
		return err
	}
	for _, g := range existing {
		if g.EnvName == effective && g.SecretID != secretID {
			return fmt.Errorf("%w: %s", ErrEnvNameTaken, effective)
		}
	}

	var stored interface{}
	if envName != "" {
		stored = envName
	}
	results, err := r.db.write(ctx, []Statement{{
		Query: `INSERT INTO machine_token_grants (token_id, secret_id, permission, env_name)
			SELECT ?, ?, ?, ?
			WHERE EXISTS (SELECT 1 FROM machine_tokens WHERE id = ?) AND EXISTS (SELECT 1 FROM secrets WHERE id = ?)
			ON CONFLICT (token_id, secret_id) DO UPDATE SET permission = excluded.permission, env_name = excluded.env_name`,
		Arguments: []interface{}{tokenID, secretID, permission, stored, tokenID, secretID},
	}})
	if err := writeErr("add grant", results, err); err != nil {
		return err
	}
	if results[0].RowsAffected == 0 {
		return fmt.Errorf("%w: token %d or secret %d", ErrNotFound, tokenID, secretID)
	}
	return nil
}

// ErrInvalidPermission is returned for a grant permission other than
// "read" or "write".
var ErrInvalidPermission = errors.New("storage: permission must be read or write")

// GrantSpec is one grant in a SetGrants call.
type GrantSpec struct {
	SecretID   int64
	Permission string
	// EnvName is the explicit environment variable name, or "" to derive
	// it from the secret's name.
	EnvName string
}

// GrantChange reports what SetGrants did, by secret id.
type GrantChange struct {
	Added, Removed, Changed []int64
}

// AuditDetails describes the change for the audit log, as comma-separated
// secret ids.
func (c GrantChange) AuditDetails() map[string]string {
	join := func(ids []int64) string {
		parts := make([]string, len(ids))
		for i, id := range ids {
			parts[i] = strconv.FormatInt(id, 10)
		}
		return strings.Join(parts, ",")
	}
	return map[string]string{"added": join(c.Added), "removed": join(c.Removed), "changed": join(c.Changed)}
}

// Empty reports whether the change did nothing.
func (c GrantChange) Empty() bool { return len(c.Added)+len(c.Removed)+len(c.Changed) == 0 }

// SetGrants makes specs exactly the token's grants, in one transaction:
// secrets not listed lose their grant, listed ones are added or updated.
// Everything is validated first (permissions, environment variable names
// and their collisions, that the token and secrets exist), and an invalid
// set leaves the token's grants untouched. A secret listed twice counts
// once, the last entry winning.
func (r *TokenRepo) SetGrants(ctx context.Context, tokenID int64, specs []GrantSpec) (GrantChange, error) {
	if _, err := r.Get(ctx, tokenID); err != nil {
		return GrantChange{}, err
	}
	want := map[int64]GrantSpec{}
	var order []int64
	for _, sp := range specs {
		if sp.Permission != "read" && sp.Permission != "write" {
			return GrantChange{}, fmt.Errorf("%w: %q", ErrInvalidPermission, sp.Permission)
		}
		if sp.EnvName != "" && !envname.Valid(sp.EnvName) {
			return GrantChange{}, fmt.Errorf("%w: %q", ErrInvalidEnvName, sp.EnvName)
		}
		if _, dup := want[sp.SecretID]; !dup {
			order = append(order, sp.SecretID)
		}
		want[sp.SecretID] = sp
	}

	names, err := r.secretNames(ctx, order)
	if err != nil {
		return GrantChange{}, err
	}
	used := map[string]int64{}
	for _, sid := range order {
		eff := want[sid].EnvName
		if eff == "" {
			eff = envname.Derive(names[sid])
		}
		if _, taken := used[eff]; taken {
			return GrantChange{}, fmt.Errorf("%w: %s", ErrEnvNameTaken, eff)
		}
		used[eff] = sid
	}

	old, err := r.ListGrants(ctx, tokenID)
	if err != nil {
		return GrantChange{}, err
	}
	var change GrantChange
	had := map[int64]model.TokenGrant{}
	for _, g := range old {
		had[g.SecretID] = g
		if _, keep := want[g.SecretID]; !keep {
			change.Removed = append(change.Removed, g.SecretID)
		}
	}
	for _, sid := range order {
		g, existed := had[sid]
		switch {
		case !existed:
			change.Added = append(change.Added, sid)
		case g.Permission != want[sid].Permission || g.EnvName != want[sid].EnvName:
			change.Changed = append(change.Changed, sid)
		}
	}

	stmts := []Statement{{
		Query: `DELETE FROM machine_token_grants WHERE token_id = ?`, Arguments: []interface{}{tokenID},
	}}
	for _, sid := range order {
		sp := want[sid]
		var stored interface{}
		if sp.EnvName != "" {
			stored = sp.EnvName
		}
		stmts = append(stmts, Statement{
			Query:     `INSERT INTO machine_token_grants (token_id, secret_id, permission, env_name) VALUES (?, ?, ?, ?)`,
			Arguments: []interface{}{tokenID, sid, sp.Permission, stored},
		})
	}
	results, err := r.db.write(ctx, stmts)
	if err := writeErrAll("set grants", results, err); err != nil {
		if strings.Contains(err.Error(), "FOREIGN KEY") {
			return GrantChange{}, ErrNotFound
		}
		return GrantChange{}, err
	}
	return change, nil
}

// secretNames returns the names of the given secrets, or ErrSecretNotFound
// if any does not exist.
func (r *TokenRepo) secretNames(ctx context.Context, ids []int64) (map[int64]string, error) {
	names := map[int64]string{}
	if len(ids) == 0 {
		return names, nil
	}
	args := make([]interface{}, len(ids))
	marks := make([]string, len(ids))
	for i, id := range ids {
		args[i], marks[i] = id, "?"
	}
	qr, err := r.db.queryOne(ctx, Statement{
		Query: `SELECT id, name FROM secrets WHERE id IN (` + strings.Join(marks, ",") + `)`, Arguments: args,
	})
	if err != nil {
		return nil, fmt.Errorf("storage: look up secrets: %w", err)
	}
	for qr.Next() {
		var id int64
		var name string
		if err := qr.Scan(&id, &name); err != nil {
			return nil, fmt.Errorf("storage: scan secret name: %w", err)
		}
		names[id] = name
	}
	for _, id := range ids {
		if _, ok := names[id]; !ok {
			return nil, fmt.Errorf("%w: %d", ErrSecretNotFound, id)
		}
	}
	return names, nil
}

// GrantableTo returns the tokens that can still be given a grant on the
// secret: not revoked, not expired, and without a grant on it already.
func (r *TokenRepo) GrantableTo(ctx context.Context, secretID int64) ([]model.MachineToken, error) {
	qr, err := r.db.queryOne(ctx, Statement{
		Query: `SELECT ` + tokenColumns + ` FROM machine_tokens t
			WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)
			AND NOT EXISTS (SELECT 1 FROM machine_token_grants g WHERE g.token_id = t.id AND g.secret_id = ?)
			ORDER BY description COLLATE NOCASE, id`,
		Arguments: []interface{}{nowTimestamp(), secretID},
	})
	if err != nil {
		return nil, fmt.Errorf("storage: list tokens without a grant on secret %d: %w", secretID, err)
	}
	tokens := []model.MachineToken{}
	for qr.Next() {
		mt, err := scanMachineToken(qr)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, mt)
	}
	return tokens, nil
}

// AccessTo returns the tokens that can use a secret: those with a grant on
// it that are neither revoked nor expired, each with the permission and the
// effective environment variable name.
func (r *TokenRepo) AccessTo(ctx context.Context, secretID int64) ([]model.SecretAccess, error) {
	qr, err := r.db.queryOne(ctx, Statement{
		Query: `SELECT t.id, t.description, g.permission, g.env_name, s.name, f.fetched_at
			FROM machine_token_grants g
			JOIN machine_tokens t ON t.id = g.token_id
			JOIN secrets s ON s.id = g.secret_id
			LEFT JOIN secret_fetches f ON f.token_id = t.id AND f.secret_id = s.id AND f.value_version = s.value_version
			WHERE g.secret_id = ? AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > ?)
			ORDER BY t.description COLLATE NOCASE, t.id`,
		Arguments: []interface{}{secretID, nowTimestamp()},
	})
	if err != nil {
		return nil, fmt.Errorf("storage: list tokens with access to secret %d: %w", secretID, err)
	}
	access := []model.SecretAccess{}
	for qr.Next() {
		var (
			a          model.SecretAccess
			envName    sql.NullString
			secretName string
			fetched    sql.NullString
		)
		if err := qr.Scan(&a.TokenID, &a.Description, &a.Permission, &envName, &secretName, &fetched); err != nil {
			return nil, fmt.Errorf("storage: scan access: %w", err)
		}
		if a.FetchedAt, err = parseNullableTimestamp(fetched.String, fetched.Valid); err != nil {
			return nil, fmt.Errorf("storage: scan access: %w", err)
		}
		a.EnvName = envName.String
		if a.EnvName == "" {
			a.EnvName, a.Derived = envname.Derive(secretName), true
		}
		access = append(access, a)
	}
	return access, nil
}

// RemoveGrant takes away a token's grant on one secret. It returns
// ErrNotFound if the token has no such grant.
func (r *TokenRepo) RemoveGrant(ctx context.Context, tokenID, secretID int64) error {
	results, err := r.db.write(ctx, []Statement{{
		Query:     `DELETE FROM machine_token_grants WHERE token_id = ? AND secret_id = ?`,
		Arguments: []interface{}{tokenID, secretID},
	}})
	if err := writeErr("remove grant", results, err); err != nil {
		return err
	}
	if results[0].RowsAffected == 0 {
		return fmt.Errorf("%w: token %d has no grant on secret %d", ErrNotFound, tokenID, secretID)
	}
	return nil
}

// RemoveGrants takes away a token's grants on the given secrets in one
// statement, leaving its other grants as they are. It returns the ids that
// had a grant and were removed.
func (r *TokenRepo) RemoveGrants(ctx context.Context, tokenID int64, secretIDs []int64) ([]int64, error) {
	grants, err := r.ListGrants(ctx, tokenID)
	if err != nil {
		return nil, err
	}
	asked := map[int64]bool{}
	for _, id := range secretIDs {
		asked[id] = true
	}
	var removed []int64
	args := []interface{}{tokenID}
	var marks []string
	for _, g := range grants {
		if asked[g.SecretID] {
			removed = append(removed, g.SecretID)
			args, marks = append(args, g.SecretID), append(marks, "?")
		}
	}
	if len(removed) == 0 {
		return nil, nil
	}
	results, err := r.db.write(ctx, []Statement{{
		Query:     `DELETE FROM machine_token_grants WHERE token_id = ? AND secret_id IN (` + strings.Join(marks, ",") + `)`,
		Arguments: args,
	}})
	if err := writeErr("remove grants", results, err); err != nil {
		return nil, err
	}
	return removed, nil
}

// Delete permanently removes a revoked or expired token and its grants. It
// returns ErrTokenActive for a token that still works - revoke it first -
// and ErrNotFound if there is no such token. Token ids are never reused, so
// audit entries naming a deleted token stay unambiguous.
func (r *TokenRepo) Delete(ctx context.Context, id int64) error {
	results, err := r.db.write(ctx, []Statement{{
		Query: `DELETE FROM machine_tokens WHERE id = ?
			AND (revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= ?))`,
		Arguments: []interface{}{id, nowTimestamp()},
	}})
	if err := writeErr("delete token", results, err); err != nil {
		return err
	}
	if results[0].RowsAffected > 0 {
		return nil
	}
	if _, err := r.Get(ctx, id); err != nil {
		return err
	}
	return ErrTokenActive
}

// List returns every machine token, newest first.
func (r *TokenRepo) List(ctx context.Context) ([]model.MachineToken, error) {
	qr, err := r.db.queryString(ctx, `SELECT `+tokenColumns+` FROM machine_tokens ORDER BY id DESC`)
	if err != nil {
		return nil, fmt.Errorf("storage: list tokens: %w", err)
	}
	tokens := []model.MachineToken{}
	for qr.Next() {
		mt, err := scanMachineToken(qr)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, mt)
	}
	return tokens, nil
}

// Get returns one token's metadata.
func (r *TokenRepo) Get(ctx context.Context, id int64) (model.MachineToken, error) {
	qr, err := r.db.queryOne(ctx, Statement{
		Query: `SELECT ` + tokenColumns + ` FROM machine_tokens WHERE id = ?`, Arguments: []interface{}{id},
	})
	if err != nil {
		return model.MachineToken{}, fmt.Errorf("storage: get token %d: %w", id, err)
	}
	if !qr.Next() {
		return model.MachineToken{}, fmt.Errorf("%w: token %d", ErrNotFound, id)
	}
	return scanMachineToken(qr)
}

// ListGrants returns every grant on a token, with the secret's name.
func (r *TokenRepo) ListGrants(ctx context.Context, tokenID int64) ([]model.TokenGrant, error) {
	qr, err := r.db.queryOne(ctx, Statement{
		Query: `SELECT g.token_id, g.secret_id, s.name, g.permission, g.env_name
			FROM machine_token_grants g JOIN secrets s ON s.id = g.secret_id
			WHERE g.token_id = ? ORDER BY s.name`,
		Arguments: []interface{}{tokenID},
	})
	if err != nil {
		return nil, fmt.Errorf("storage: list grants for token %d: %w", tokenID, err)
	}
	grants := []model.TokenGrant{}
	for qr.Next() {
		var (
			g       model.TokenGrant
			envName sql.NullString
		)
		if err := qr.Scan(&g.TokenID, &g.SecretID, &g.SecretName, &g.Permission, &envName); err != nil {
			return nil, fmt.Errorf("storage: scan grant: %w", err)
		}
		g.EnvName = envName.String
		grants = append(grants, g)
	}
	return grants, nil
}

// EnvGrants returns a token's grants with each one's effective environment
// variable name (explicit, or derived from the secret's current name) and
// when the secret's value last changed.
func (r *TokenRepo) EnvGrants(ctx context.Context, tokenID int64) ([]model.EnvGrant, error) {
	qr, err := r.db.queryOne(ctx, Statement{
		Query: `SELECT s.id, s.name, g.env_name, g.permission, s.updated_at
			FROM machine_token_grants g JOIN secrets s ON s.id = g.secret_id
			WHERE g.token_id = ? ORDER BY s.id`,
		Arguments: []interface{}{tokenID},
	})
	if err != nil {
		return nil, fmt.Errorf("storage: list env grants for token %d: %w", tokenID, err)
	}
	var grants []model.EnvGrant
	for qr.Next() {
		var (
			g          model.EnvGrant
			envName    sql.NullString
			updatedRaw string
		)
		if err := qr.Scan(&g.SecretID, &g.SecretName, &envName, &g.Permission, &updatedRaw); err != nil {
			return nil, fmt.Errorf("storage: scan env grant: %w", err)
		}
		if g.SecretUpdatedAt, err = parseTimestamp(updatedRaw); err != nil {
			return nil, fmt.Errorf("storage: parse updated_at of secret %d: %w", g.SecretID, err)
		}
		g.EnvName = envName.String
		if g.EnvName == "" {
			g.EnvName = envname.Derive(g.SecretName)
		}
		grants = append(grants, g)
	}
	return grants, nil
}

func (r *TokenRepo) secretName(ctx context.Context, secretID int64) (string, error) {
	qr, err := r.db.queryOne(ctx, Statement{
		Query: `SELECT name FROM secrets WHERE id = ?`, Arguments: []interface{}{secretID},
	})
	if err != nil {
		return "", fmt.Errorf("storage: look up secret %d: %w", secretID, err)
	}
	if !qr.Next() {
		return "", fmt.Errorf("%w: %d", ErrSecretNotFound, secretID)
	}
	var name string
	if err := qr.Scan(&name); err != nil {
		return "", fmt.Errorf("storage: scan secret %d name: %w", secretID, err)
	}
	return name, nil
}

func scanMachineToken(qr *QueryResult) (model.MachineToken, error) {
	var (
		mt                               model.MachineToken
		createdAtRaw                     string
		expiresAt, revokedAt, lastUsedAt sql.NullString
		provision                        int64
	)
	if err := qr.Scan(&mt.ID, &mt.Description, &createdAtRaw, &expiresAt, &revokedAt, &lastUsedAt, &provision); err != nil {
		return model.MachineToken{}, fmt.Errorf("storage: scan token: %w", err)
	}
	mt.Provision = provision != 0
	var err error
	if mt.CreatedAt, err = parseTimestamp(createdAtRaw); err != nil {
		return model.MachineToken{}, fmt.Errorf("storage: parse token created_at: %w", err)
	}
	if mt.ExpiresAt, err = parseNullableTimestamp(expiresAt.String, expiresAt.Valid); err != nil {
		return model.MachineToken{}, fmt.Errorf("storage: parse token expires_at: %w", err)
	}
	if mt.RevokedAt, err = parseNullableTimestamp(revokedAt.String, revokedAt.Valid); err != nil {
		return model.MachineToken{}, fmt.Errorf("storage: parse token revoked_at: %w", err)
	}
	if mt.LastUsedAt, err = parseNullableTimestamp(lastUsedAt.String, lastUsedAt.Valid); err != nil {
		return model.MachineToken{}, fmt.Errorf("storage: parse token last_used_at: %w", err)
	}
	return mt, nil
}
