package api

import (
	"context"
	"errors"
	"log"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
	gosession "github.com/voidgrid/voidgrid-secrets/internal/auth/session"
	"github.com/voidgrid/voidgrid-secrets/internal/auth/token"
	"github.com/voidgrid/voidgrid-secrets/internal/generate"
	"github.com/voidgrid/voidgrid-secrets/internal/model"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
)

func registerValues(api huma.API, h *SecretsHandler) {
	tags := []string{"secrets"}
	huma.Register(api, huma.Operation{
		OperationID: "set-can-generate", Method: "PUT", Path: "/secrets/{id}/can-generate",
		Summary: "Allow or stop generating new values for a secret. Session only.", Tags: tags,
	}, h.SetCanGenerate)
	huma.Register(api, huma.Operation{
		OperationID: "generate-secret", Method: "POST", Path: "/secrets/{id}/generate",
		Summary: "Generate a new value (a token needs a write grant)", Tags: tags,
		Description: "The secret must allow generating, or the answer is 409. The new value is used at once, or with hold " +
			"kept aside until it is put to use. The reply has the value only if the caller may read the secret.",
	}, h.Generate)
	huma.Register(api, huma.Operation{
		OperationID: "use-held-value", Method: "POST", Path: "/secrets/{id}/held/use",
		Summary: "Put the held value to use (a token needs a write grant)", Tags: tags,
	}, h.UseHeld)
	huma.Register(api, huma.Operation{
		OperationID: "reveal-held-value", Method: "GET", Path: "/secrets/{id}/held",
		Summary: "Reveal the held value (audited). Session only.", Tags: tags,
	}, h.RevealHeld)
	huma.Register(api, huma.Operation{
		OperationID: "cancel-held-value", Method: "DELETE", Path: "/secrets/{id}/held",
		Summary: "Throw the held value away. Session only.", Tags: tags,
	}, h.CancelHeld)
	huma.Register(api, huma.Operation{
		OperationID: "mark-change-done", Method: "POST", Path: "/secrets/{id}/done",
		Summary: "Mark a change to a generated value as done: the values before it are deleted 30 days later. Session only.", Tags: tags,
	}, h.Done)
	huma.Register(api, huma.Operation{
		OperationID: "list-old-values", Method: "GET", Path: "/secrets/{id}/old",
		Summary: "List a secret's old values (dates, never the values). Session only.", Tags: tags,
	}, h.ListOld)
	huma.Register(api, huma.Operation{
		OperationID: "reveal-old-value", Method: "GET", Path: "/secrets/{id}/old/{old_id}",
		Summary: "Reveal an old value (audited). Session only.", Tags: tags,
	}, h.RevealOld)
	huma.Register(api, huma.Operation{
		OperationID: "restore-old-value", Method: "POST", Path: "/secrets/{id}/old/{old_id}/restore",
		Summary: "Make an old value current again. Session only.", Tags: tags,
	}, h.RestoreOld)
	huma.Register(api, huma.Operation{
		OperationID: "delete-old-value", Method: "DELETE", Path: "/secrets/{id}/old/{old_id}",
		Summary: "Delete an old value now. Session only.", Tags: tags,
	}, h.DeleteOld)
}

// GenerateSpec says what to generate.
type GenerateSpec struct {
	Kind string `json:"kind,omitempty" enum:"alphanumeric,symbols,hex,base64,words,ssh,wireguard" doc:"Default: what was generated last, or alphanumeric. ssh and wireguard make a key pair"`
	Size int    `json:"size,omitempty" minimum:"0" doc:"Characters (16-128, default 32), bits for hex and base64 (128-1024, default 256) or words (6-16, default 8)"`
}

// GeneratedOutput is a secret's metadata, with the new value if the caller
// may read it.
type GeneratedOutput struct {
	Body struct {
		SecretMetadata
		Value string `json:"value,omitempty" doc:"The generated value, if the caller may read this secret"`
	}
}

func (h *SecretsHandler) create(ctx context.Context, in *CreateSecretInput) (s model.Secret, generated bool, err error) {
	b := in.Body
	switch {
	case b.Generate == nil && b.Value == nil:
		return s, false, huma.Error422UnprocessableEntity("give a value, or say what to generate")
	case b.Generate == nil:
		s, err = h.repo.Create(ctx, b.Name, []byte(*b.Value))
		return s, false, err
	case generate.IsPair(b.Generate.Kind) && b.Value != nil:
		s, err = h.repo.CreatePair(ctx, b.Name, b.Generate.Kind, []byte(*b.Value))
		return s, false, err
	case generate.IsPair(b.Generate.Kind):
		s, err = h.repo.CreatePair(ctx, b.Name, b.Generate.Kind, nil)
		return s, true, err
	case b.Value != nil:
		return s, false, huma.Error422UnprocessableEntity("give a value or generate one, not both")
	}
	s, err = h.repo.CreateGenerated(ctx, b.Name, generate.Spec{Kind: b.Generate.Kind, Size: b.Generate.Size})
	return s, true, err
}

func createDetails(s model.Secret, generated bool) map[string]string {
	d := map[string]string{"name": s.Name}
	if generated {
		d["generated"] = s.GenKind
	}
	return withPair(s, d)
}

// withPair adds the other half of a key pair, which changed as well.
func withPair(s model.Secret, details map[string]string) map[string]string {
	if other := s.OtherHalf(); other != 0 {
		if details == nil {
			details = map[string]string{}
		}
		details["key_pair_with"] = strconv.FormatInt(other, 10)
	}
	return details
}

// mayRead reports whether the caller could reveal the secret.
func mayRead(ctx context.Context, id int64) bool {
	if _, grants, ok := token.FromContext(ctx); ok {
		return token.CanAccess(grants, id, "read")
	}
	_, ok := gosession.FromContext(ctx)
	return ok
}

// generatedOutput describes s, with its new value if there is one and the
// caller may read it. Handing it out is recorded like any other reveal.
func (h *SecretsHandler) generatedOutput(ctx context.Context, s model.Secret, generated, held bool) (*GeneratedOutput, error) {
	out := &GeneratedOutput{}
	out.Body.SecretMetadata = toSecretMetadata(s)
	if !generated || !mayRead(ctx, s.ID) {
		return out, nil
	}
	var (
		value   []byte
		version int64
		err     error
		which   = map[string]string{"via": "api"}
	)
	if held {
		value, err = h.repo.RevealHeld(ctx, s.ID)
		which["which"] = "held"
	} else {
		value, version, err = h.repo.RevealVersion(ctx, s.ID)
	}
	if err != nil {
		return nil, valueErr(err)
	}
	if err := h.reveal(ctx, s.ID, which); err != nil {
		return nil, err
	}
	if !held {
		h.recordFetch(ctx, s.ID, version)
	}
	out.Body.Value = string(value)
	return out, nil
}

func (h *SecretsHandler) reveal(ctx context.Context, id int64, details map[string]string) error {
	if err := h.audit.Log(ctx, audit.Event{
		Actor: actorFrom(ctx), Action: audit.SecretReveal, ResourceType: "secret", ResourceID: id, Details: details,
	}); err != nil {
		return huma.Error500InternalServerError("internal error")
	}
	return nil
}

// recordFetch notes that the calling token, if it is one, has the value.
func (h *SecretsHandler) recordFetch(ctx context.Context, id, version int64) {
	mt, _, ok := token.FromContext(ctx)
	if !ok {
		return
	}
	if err := h.repo.RecordFetches(ctx, mt.ID, map[int64]int64{id: version}); err != nil {
		log.Printf("secrets: %v", err)
	}
}

func (h *SecretsHandler) record(ctx context.Context, action string, s model.Secret, details map[string]string) {
	audit.Record(ctx, h.audit, audit.Event{
		Actor: actorFrom(ctx), Action: action, ResourceType: "secret", ResourceID: s.ID, Details: withPair(s, details),
	})
}

// SetCanGenerateInput allows or stops generating.
type SetCanGenerateInput struct {
	ID   int64 `path:"id" doc:"Secret ID"`
	Body struct {
		CanGenerate bool `json:"can_generate"`
	}
}

// SetCanGenerate allows or stops generating new values.
func (h *SecretsHandler) SetCanGenerate(ctx context.Context, in *SetCanGenerateInput) (*SecretOutput, error) {
	if err := requireSession(ctx); err != nil {
		return nil, err
	}
	s, err := h.repo.SetCanGenerate(ctx, in.ID, in.Body.CanGenerate)
	if err != nil {
		return nil, valueErr(err)
	}
	h.record(ctx, audit.SecretGenerateSet, s, map[string]string{"allowed": strconv.FormatBool(s.CanGenerate)})
	return &SecretOutput{Body: toSecretMetadata(s)}, nil
}

// GenerateInput asks for a new value.
type GenerateInput struct {
	ID   int64 `path:"id" doc:"Secret ID"`
	Body struct {
		GenerateSpec
		Hold        bool `json:"hold,omitempty" doc:"Keep the new value aside until it is put to use, for one that must be set somewhere else first"`
		ReplaceHeld bool `json:"replace_held,omitempty" doc:"Throw away a value that is already held; without this that is a 409"`
	}
}

// Generate makes a new value.
func (h *SecretsHandler) Generate(ctx context.Context, in *GenerateInput) (*GeneratedOutput, error) {
	if err := h.requireAccess(ctx, in.ID, "write"); err != nil {
		return nil, err
	}
	s, err := h.repo.Generate(ctx, in.ID, storage.GenerateOptions{
		Spec: generate.Spec{Kind: in.Body.Kind, Size: in.Body.Size}, Hold: in.Body.Hold, ReplaceHeld: in.Body.ReplaceHeld,
	})
	if err != nil {
		return nil, valueErr(err)
	}
	h.record(ctx, audit.SecretGenerate, s, map[string]string{"kind": s.GenKind, "held": strconv.FormatBool(in.Body.Hold)})
	return h.generatedOutput(ctx, s, true, in.Body.Hold)
}

// UseHeld puts the held value to use.
func (h *SecretsHandler) UseHeld(ctx context.Context, in *SecretIDInput) (*SecretOutput, error) {
	if err := h.requireAccess(ctx, in.ID, "write"); err != nil {
		return nil, err
	}
	_, _, isToken := token.FromContext(ctx)
	s, err := h.repo.UseHeld(ctx, in.ID, isToken)
	return h.changed(ctx, audit.SecretUseHeld, s, nil, err)
}

// changed records a finished change and answers with the secret.
func (h *SecretsHandler) changed(ctx context.Context, action string, s model.Secret, details map[string]string, err error) (*SecretOutput, error) {
	if err != nil {
		return nil, valueErr(err)
	}
	h.record(ctx, action, s, details)
	return &SecretOutput{Body: toSecretMetadata(s)}, nil
}

// RevealHeld returns the held value.
func (h *SecretsHandler) RevealHeld(ctx context.Context, in *SecretIDInput) (*RevealSecretOutput, error) {
	if err := requireSession(ctx); err != nil {
		return nil, err
	}
	value, err := h.repo.RevealHeld(ctx, in.ID)
	return h.revealKept(ctx, in.ID, value, map[string]string{"via": "api", "which": "held"}, err)
}

func (h *SecretsHandler) revealKept(ctx context.Context, id int64, value []byte, details map[string]string, err error) (*RevealSecretOutput, error) {
	if err != nil {
		return nil, valueErr(err)
	}
	if err := h.reveal(ctx, id, details); err != nil {
		return nil, err
	}
	out := &RevealSecretOutput{}
	out.Body.Value = string(value)
	return out, nil
}

// CancelHeld throws the held value away.
func (h *SecretsHandler) CancelHeld(ctx context.Context, in *SecretIDInput) (*SecretOutput, error) {
	if err := requireSession(ctx); err != nil {
		return nil, err
	}
	s, err := h.repo.CancelHeld(ctx, in.ID)
	return h.changed(ctx, audit.SecretCancelHeld, s, nil, err)
}

// Done marks a change to a generated value as done.
func (h *SecretsHandler) Done(ctx context.Context, in *SecretIDInput) (*SecretOutput, error) {
	if err := requireSession(ctx); err != nil {
		return nil, err
	}
	s, err := h.repo.MarkDone(ctx, in.ID)
	return h.changed(ctx, audit.SecretDone, s, nil, err)
}

// OldValueInfo is an old value's dates.
type OldValueInfo struct {
	ID          int64      `json:"id"`
	SetAt       time.Time  `json:"set_at" doc:"When it became the secret's value"`
	ReplacedAt  time.Time  `json:"replaced_at"`
	DeleteAfter *time.Time `json:"delete_after,omitempty" doc:"Missing while it is kept until the change is marked done"`
}

// ListOldOutput lists old values.
type ListOldOutput struct {
	Body struct {
		Old []OldValueInfo `json:"old"`
	}
}

// ListOld lists a secret's old values.
func (h *SecretsHandler) ListOld(ctx context.Context, in *SecretIDInput) (*ListOldOutput, error) {
	if err := requireSession(ctx); err != nil {
		return nil, err
	}
	if _, err := h.repo.Get(ctx, in.ID); err != nil {
		return nil, valueErr(err)
	}
	old, err := h.repo.OldValues(ctx, in.ID)
	if err != nil {
		return nil, valueErr(err)
	}
	out := &ListOldOutput{}
	out.Body.Old = []OldValueInfo{}
	for _, v := range old {
		out.Body.Old = append(out.Body.Old, OldValueInfo(v))
	}
	return out, nil
}

// OldValueInput identifies an old value.
type OldValueInput struct {
	ID    int64 `path:"id" doc:"Secret ID"`
	OldID int64 `path:"old_id" doc:"The old value's ID"`
}

func (in OldValueInput) details() map[string]string {
	return map[string]string{"old_id": strconv.FormatInt(in.OldID, 10)}
}

// RevealOld returns an old value.
func (h *SecretsHandler) RevealOld(ctx context.Context, in *OldValueInput) (*RevealSecretOutput, error) {
	if err := requireSession(ctx); err != nil {
		return nil, err
	}
	value, err := h.repo.RevealOld(ctx, in.ID, in.OldID)
	d := in.details()
	d["via"], d["which"] = "api", "old"
	return h.revealKept(ctx, in.ID, value, d, err)
}

// RestoreOld makes an old value current again.
func (h *SecretsHandler) RestoreOld(ctx context.Context, in *OldValueInput) (*SecretOutput, error) {
	if err := requireSession(ctx); err != nil {
		return nil, err
	}
	s, err := h.repo.RestoreOld(ctx, in.ID, in.OldID)
	return h.changed(ctx, audit.SecretRestore, s, in.details(), err)
}

// DeleteOld deletes an old value now.
func (h *SecretsHandler) DeleteOld(ctx context.Context, in *OldValueInput) (*SecretOutput, error) {
	if err := requireSession(ctx); err != nil {
		return nil, err
	}
	s, err := h.repo.DeleteOld(ctx, in.ID, in.OldID)
	return h.changed(ctx, audit.SecretOldDelete, s, in.details(), err)
}

// valueErr turns an error about a secret's values into a response.
func valueErr(err error) error {
	var status huma.StatusError
	switch {
	case errors.As(err, &status):
		return status
	case errors.Is(err, generate.ErrInvalidSpec), errors.Is(err, generate.ErrInvalidKey):
		return huma.Error422UnprocessableEntity(storage.UserMessage(err))
	case errors.Is(err, storage.ErrNoHeldValue), errors.Is(err, storage.ErrNoOldValue):
		return huma.Error404NotFound(storage.UserMessage(err))
	case storage.UserMessage(err) != "":
		return huma.Error409Conflict(storage.UserMessage(err))
	}
	return notFoundOr500(err)
}
