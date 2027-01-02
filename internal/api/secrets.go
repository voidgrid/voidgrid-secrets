package api

import (
	"context"
	"errors"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
	gosession "github.com/voidgrid/voidgrid-secrets/internal/auth/session"
	"github.com/voidgrid/voidgrid-secrets/internal/auth/token"
	"github.com/voidgrid/voidgrid-secrets/internal/model"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
)

// SecretsHandler implements the secrets API. The signed-in account can do
// everything; a machine token can read (and, with a write grant, update
// the value of) only the secrets it's granted.
type SecretsHandler struct {
	repo  *storage.SecretRepo
	audit audit.Logger
}

// NewSecretsHandler returns a SecretsHandler backed by repo.
func NewSecretsHandler(repo *storage.SecretRepo, auditLog audit.Logger) *SecretsHandler {
	return &SecretsHandler{repo: repo, audit: auditLog}
}

// SecretMetadata is a secret without its value.
type SecretMetadata struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	KeyVersion int       `json:"key_version"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	// CanGenerate and the fields below describe how the value changes.
	CanGenerate  bool         `json:"can_generate" doc:"New values may be generated; otherwise they are only set by hand"`
	AwaitingDone bool         `json:"awaiting_done" doc:"A generated value is in use and the change isn't marked done, so the values before it are kept"`
	HeldAt       *time.Time   `json:"held_at,omitempty" doc:"When the value waiting to be put to use was generated"`
	KeyPair      *KeyPairInfo `json:"key_pair,omitempty" doc:"Set for the halves of a key pair, which always change together"`
}

// KeyPairInfo names the two secrets of a key pair.
type KeyPairInfo struct {
	Kind      string `json:"kind" enum:"ssh,wireguard"`
	PrivateID int64  `json:"private_id"`
	PublicID  int64  `json:"public_id"`
}

func toSecretMetadata(s model.Secret) SecretMetadata {
	m := SecretMetadata{
		ID: s.ID, Name: s.Name, KeyVersion: s.KeyVersion, CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt,
		CanGenerate: s.CanGenerate, AwaitingDone: s.AwaitingDone, HeldAt: s.HeldAt,
	}
	if s.Pair != nil {
		m.KeyPair = &KeyPairInfo{Kind: s.Pair.Kind, PrivateID: s.Pair.PrivateID, PublicID: s.Pair.PublicID}
	}
	return m
}

// RegisterSecrets registers the secrets operations on api (a group that
// accepts a session or a machine token).
func RegisterSecrets(api huma.API, h *SecretsHandler) {
	huma.Register(api, huma.Operation{
		OperationID: "list-secrets", Method: "GET", Path: "/secrets",
		Summary: "List secrets (names and metadata, never values). Session or provisioning token.", Tags: []string{"secrets"},
	}, h.List)
	huma.Register(api, huma.Operation{
		OperationID: "create-secret", Method: "POST", Path: "/secrets",
		Summary: "Create a secret, with a value you give or a generated one. Session or provisioning token; an existing name is a 409, never an overwrite.",
		Tags:    []string{"secrets"},
	}, h.Create)
	huma.Register(api, huma.Operation{
		OperationID: "get-secret-metadata", Method: "GET", Path: "/secrets/{id}/metadata",
		Summary: "Get a secret's metadata (not its value)", Tags: []string{"secrets"},
	}, h.GetMetadata)
	huma.Register(api, huma.Operation{
		OperationID: "reveal-secret", Method: "GET", Path: "/secrets/{id}",
		Summary: "Reveal a secret's value (audited)", Tags: []string{"secrets"},
	}, h.Reveal)
	huma.Register(api, huma.Operation{
		OperationID: "update-secret", Method: "PUT", Path: "/secrets/{id}",
		Summary: "Replace a secret's value (a token needs a write grant)", Tags: []string{"secrets"},
	}, h.Update)
	huma.Register(api, huma.Operation{
		OperationID: "rename-secret", Method: "PUT", Path: "/secrets/{id}/name",
		Summary: "Rename a secret. Session only.", Tags: []string{"secrets"},
	}, h.Rename)
	huma.Register(api, huma.Operation{
		OperationID: "delete-secret", Method: "DELETE", Path: "/secrets/{id}",
		Summary: "Delete a secret, its old values and every token grant on it. Deletes both halves of a key pair. Session only.", Tags: []string{"secrets"},
	}, h.Delete)
	registerValues(api, h)
}

// ListSecretsOutput lists secrets.
type ListSecretsOutput struct {
	Body struct {
		Secrets []SecretMetadata `json:"secrets"`
	}
}

// List returns every secret's metadata.
func (h *SecretsHandler) List(ctx context.Context, _ *EmptyInput) (*ListSecretsOutput, error) {
	if err := requireSessionOrProvision(ctx); err != nil {
		return nil, err
	}
	secrets, err := h.repo.List(ctx)
	if err != nil {
		return nil, huma.Error500InternalServerError("internal error", err)
	}
	out := &ListSecretsOutput{}
	out.Body.Secrets = []SecretMetadata{}
	for _, s := range secrets {
		out.Body.Secrets = append(out.Body.Secrets, toSecretMetadata(s))
	}
	return out, nil
}

// CreateSecretInput is a new secret.
type CreateSecretInput struct {
	Body struct {
		Name     string        `json:"name" minLength:"1"`
		Value    *string       `json:"value,omitempty" doc:"The value. Give this or generate; for a key pair, an existing private key"`
		Generate *GenerateSpec `json:"generate,omitempty" doc:"Generate the value. With value as well, only for a key pair: stores that private key and works out the public one"`
	}
}

// SecretOutput is one secret's metadata.
type SecretOutput struct {
	Body SecretMetadata
}

// Create stores a new secret.
func (h *SecretsHandler) Create(ctx context.Context, in *CreateSecretInput) (*GeneratedOutput, error) {
	if err := requireSessionOrProvision(ctx); err != nil {
		return nil, err
	}
	s, generated, err := h.create(ctx, in)
	if errors.Is(err, storage.ErrSecretNameTaken) {
		return nil, huma.Error409Conflict("a secret with that name (or, for a key pair, with _pub after it) already exists")
	}
	if err != nil {
		return nil, valueErr(err)
	}
	audit.Record(ctx, h.audit, audit.Event{
		Actor: actorFrom(ctx), Action: audit.SecretCreate, ResourceType: "secret", ResourceID: s.ID,
		Details: createDetails(s, generated),
	})
	return h.generatedOutput(ctx, s, generated, false)
}

// SecretIDInput identifies a secret.
type SecretIDInput struct {
	ID int64 `path:"id" doc:"Secret ID"`
}

// GetMetadata returns a secret's metadata.
func (h *SecretsHandler) GetMetadata(ctx context.Context, in *SecretIDInput) (*SecretOutput, error) {
	if err := h.requireAccess(ctx, in.ID, "read"); err != nil {
		return nil, err
	}
	s, err := h.repo.Get(ctx, in.ID)
	if err != nil {
		return nil, notFoundOr500(err)
	}
	return &SecretOutput{Body: toSecretMetadata(s)}, nil
}

// RevealSecretOutput carries a secret's value.
type RevealSecretOutput struct {
	Body struct {
		Value string `json:"value" doc:"The secret's decrypted value"`
	}
}

// Reveal returns a secret's value, recording it first.
func (h *SecretsHandler) Reveal(ctx context.Context, in *SecretIDInput) (*RevealSecretOutput, error) {
	if err := h.requireAccess(ctx, in.ID, "read"); err != nil {
		return nil, err
	}
	value, version, err := h.repo.RevealVersion(ctx, in.ID)
	if err != nil {
		return nil, notFoundOr500(err)
	}
	// A value is never handed out unrecorded.
	if err := h.audit.Log(ctx, audit.Event{
		Actor: actorFrom(ctx), Action: audit.SecretReveal, ResourceType: "secret", ResourceID: in.ID,
		Details: map[string]string{"via": "api"},
	}); err != nil {
		return nil, huma.Error500InternalServerError("internal error")
	}
	h.recordFetch(ctx, in.ID, version)
	out := &RevealSecretOutput{}
	out.Body.Value = string(value)
	return out, nil
}

// UpdateSecretInput replaces a secret's value.
type UpdateSecretInput struct {
	ID   int64 `path:"id" doc:"Secret ID"`
	Body struct {
		Value string `json:"value" doc:"The secret's new value"`
	}
}

// Update replaces a secret's value.
func (h *SecretsHandler) Update(ctx context.Context, in *UpdateSecretInput) (*SecretOutput, error) {
	if err := h.requireAccess(ctx, in.ID, "write"); err != nil {
		return nil, err
	}
	s, err := h.repo.Update(ctx, in.ID, []byte(in.Body.Value))
	if err != nil {
		return nil, valueErr(err)
	}
	audit.Record(ctx, h.audit, audit.Event{Actor: actorFrom(ctx), Action: audit.SecretUpdate, ResourceType: "secret", ResourceID: in.ID, Details: withPair(s, nil)})
	return &SecretOutput{Body: toSecretMetadata(s)}, nil
}

// RenameSecretInput renames a secret.
type RenameSecretInput struct {
	ID   int64 `path:"id" doc:"Secret ID"`
	Body struct {
		Name string `json:"name" minLength:"1"`
	}
}

const renameEnvNameTaken = "a token granted this secret already uses the environment variable name the new name gives - " +
	"rename to something else, or give one of that token's grants an explicit name"

// Rename changes a secret's name.
func (h *SecretsHandler) Rename(ctx context.Context, in *RenameSecretInput) (*SecretOutput, error) {
	if err := requireSession(ctx); err != nil {
		return nil, err
	}
	old, err := h.repo.Get(ctx, in.ID)
	if err != nil {
		return nil, notFoundOr500(err)
	}
	s, err := h.repo.Rename(ctx, in.ID, in.Body.Name)
	if errors.Is(err, storage.ErrSecretNameTaken) {
		return nil, huma.Error409Conflict("a secret with that name already exists")
	}
	if errors.Is(err, storage.ErrEnvNameTaken) {
		return nil, huma.Error409Conflict(renameEnvNameTaken)
	}
	if err != nil {
		return nil, notFoundOr500(err)
	}
	audit.Record(ctx, h.audit, audit.Event{
		Actor: actorFrom(ctx), Action: audit.SecretRename, ResourceType: "secret", ResourceID: in.ID,
		Details: map[string]string{"from": old.Name, "to": s.Name},
	})
	return &SecretOutput{Body: toSecretMetadata(s)}, nil
}

// Delete removes a secret and its token grants.
func (h *SecretsHandler) Delete(ctx context.Context, in *SecretIDInput) (*struct{}, error) {
	if err := requireSession(ctx); err != nil {
		return nil, err
	}
	old, err := h.repo.Get(ctx, in.ID)
	if err != nil {
		return nil, notFoundOr500(err)
	}
	if err := h.repo.Delete(ctx, in.ID); err != nil {
		return nil, notFoundOr500(err)
	}
	audit.Record(ctx, h.audit, audit.Event{
		Actor: actorFrom(ctx), Action: audit.SecretDelete, ResourceType: "secret", ResourceID: in.ID,
		Details: withPair(old, map[string]string{"name": old.Name}),
	})
	return &struct{}{}, nil
}

// requireAccess allows the signed-in account everything, and a machine
// token only what its grants allow (recording a refusal).
func (h *SecretsHandler) requireAccess(ctx context.Context, secretID int64, permission string) error {
	if mt, grants, ok := token.FromContext(ctx); ok {
		if !token.CanAccess(grants, secretID, permission) {
			audit.Record(ctx, h.audit, audit.Event{
				Actor: audit.Token(mt.ID), Action: audit.AccessDenied, ResourceType: "secret", ResourceID: secretID,
				Details: map[string]string{"permission": permission},
			})
			return huma.Error403Forbidden("token is not granted this secret")
		}
		return nil
	}
	return requireSession(ctx)
}

// requireSession refuses requests authenticated by a machine token.
func requireSession(ctx context.Context) error {
	if _, ok := gosession.FromContext(ctx); ok {
		return nil
	}
	return huma.Error403Forbidden("only the signed-in account can do this, not a machine token")
}

// requireSessionOrProvision admits the signed-in account or a machine token
// flagged for provisioning, which may list and create secrets but nothing
// else.
func requireSessionOrProvision(ctx context.Context) error {
	if _, ok := gosession.FromContext(ctx); ok {
		return nil
	}
	if mt, _, ok := token.FromContext(ctx); ok && mt.Provision {
		return nil
	}
	return huma.Error403Forbidden("only the signed-in account or a provisioning token can do this")
}

func notFoundOr500(err error) error {
	if errors.Is(err, storage.ErrSecretNotFound) {
		return huma.Error404NotFound("secret not found")
	}
	return huma.Error500InternalServerError("internal error", err)
}
