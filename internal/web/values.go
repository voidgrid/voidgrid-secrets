package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
	"github.com/voidgrid/voidgrid-secrets/internal/auth/session"
	"github.com/voidgrid/voidgrid-secrets/internal/generate"
	"github.com/voidgrid/voidgrid-secrets/internal/model"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
)

// errForm is a mistake in a form, with a message for the user.
var errForm = errors.New("check the form")

// pastedPair prefixes the choices that store a pasted key as a pair.
const pastedPair = "paste-"

// create makes the secret a submitted new-secret form describes.
func (h *SecretsHandler) create(r *http.Request, name string) (s model.Secret, generated bool, err error) {
	source, value := r.FormValue("source"), r.FormValue("value")
	kind, pasted := strings.CutPrefix(source, pastedPair)
	if source == "" || pasted {
		if value == "" {
			return s, false, fmt.Errorf("%w: enter a value, or choose what to generate", errForm)
		}
		if pasted {
			s, err = h.secrets.CreatePair(r.Context(), name, kind, []byte(value))
			return s, false, err
		}
		s, err = h.secrets.Create(r.Context(), name, []byte(value))
		return s, false, err
	}
	if value != "" {
		return s, false, fmt.Errorf("%w: a value was entered as well - clear it to generate one", errForm)
	}
	if generate.IsPair(source) {
		s, err = h.secrets.CreatePair(r.Context(), name, source, nil)
		return s, true, err
	}
	size, err := parseSize(r)
	if err != nil {
		return s, false, err
	}
	s, err = h.secrets.CreateGenerated(r.Context(), name, generate.Spec{Kind: source, Size: size})
	return s, true, err
}

func parseSize(r *http.Request) (int, error) {
	v := strings.TrimSpace(r.FormValue("size"))
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%w: the size must be a number", errForm)
	}
	return n, nil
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

// valueFailed shows the secret's page with what went wrong.
func (h *SecretsHandler) valueFailed(w http.ResponseWriter, r *http.Request, err error) {
	msg := storage.UserMessage(err)
	if errors.Is(err, errForm) {
		msg = err.Error()
	}
	if msg == "" {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	h.renderDetail(w, r, http.StatusConflict, msg)
}

// act runs one change to a secret's values, records it and returns to the
// secret's page.
func (h *SecretsHandler) act(w http.ResponseWriter, r *http.Request, action string, do func(s model.Secret) (model.Secret, map[string]string, error)) {
	user, _ := session.FromContext(r.Context())
	s, ok := h.loadForm(w, r)
	if !ok {
		return
	}
	changed, details, err := do(s)
	if err != nil {
		h.valueFailed(w, r, err)
		return
	}
	audit.Record(r.Context(), h.audit, audit.Event{
		Actor: audit.User(user.ID), Action: action, ResourceType: "secret", ResourceID: s.ID, Details: withPair(changed, details),
	})
	http.Redirect(w, r, "/secrets/"+strconv.FormatInt(s.ID, 10), http.StatusSeeOther)
}

// SubmitCanGenerate allows or stops generating new values.
func (h *SecretsHandler) SubmitCanGenerate(w http.ResponseWriter, r *http.Request) {
	h.act(w, r, audit.SecretGenerateSet, func(s model.Secret) (model.Secret, map[string]string, error) {
		allow := r.FormValue("allow") == "yes"
		s, err := h.secrets.SetCanGenerate(r.Context(), s.ID, allow)
		return s, map[string]string{"allowed": strconv.FormatBool(allow)}, err
	})
}

// SubmitGenerate generates a new value, to use now or to hold.
func (h *SecretsHandler) SubmitGenerate(w http.ResponseWriter, r *http.Request) {
	h.act(w, r, audit.SecretGenerate, func(s model.Secret) (model.Secret, map[string]string, error) {
		size, err := parseSize(r)
		if err != nil {
			return s, nil, err
		}
		action := r.FormValue("action")
		if action != "use" && action != "hold" {
			return s, nil, fmt.Errorf("%w: choose to use the new value now or to hold it", errForm)
		}
		hold := action == "hold"
		s, err = h.secrets.Generate(r.Context(), s.ID, storage.GenerateOptions{
			Spec: generate.Spec{Kind: r.FormValue("kind"), Size: size}, Hold: hold, ReplaceHeld: r.FormValue("replace_held") == "yes",
		})
		return s, map[string]string{"kind": s.GenKind, "held": strconv.FormatBool(hold)}, err
	})
}

// SubmitUseHeld puts the held value to use.
func (h *SecretsHandler) SubmitUseHeld(w http.ResponseWriter, r *http.Request) {
	h.act(w, r, audit.SecretUseHeld, func(s model.Secret) (model.Secret, map[string]string, error) {
		s, err := h.secrets.UseHeld(r.Context(), s.ID, false)
		return s, nil, err
	})
}

// SubmitCancelHeld throws the held value away.
func (h *SecretsHandler) SubmitCancelHeld(w http.ResponseWriter, r *http.Request) {
	h.act(w, r, audit.SecretCancelHeld, func(s model.Secret) (model.Secret, map[string]string, error) {
		s, err := h.secrets.CancelHeld(r.Context(), s.ID)
		return s, nil, err
	})
}

// SubmitDone marks a change to a generated value as done.
func (h *SecretsHandler) SubmitDone(w http.ResponseWriter, r *http.Request) {
	h.act(w, r, audit.SecretDone, func(s model.Secret) (model.Secret, map[string]string, error) {
		s, err := h.secrets.MarkDone(r.Context(), s.ID)
		return s, nil, err
	})
}

// SubmitRestore makes an old value current again.
func (h *SecretsHandler) SubmitRestore(w http.ResponseWriter, r *http.Request) {
	h.actOnOld(w, r, audit.SecretRestore, h.secrets.RestoreOld)
}

// SubmitDeleteOld deletes an old value now.
func (h *SecretsHandler) SubmitDeleteOld(w http.ResponseWriter, r *http.Request) {
	h.actOnOld(w, r, audit.SecretOldDelete, h.secrets.DeleteOld)
}

func (h *SecretsHandler) actOnOld(w http.ResponseWriter, r *http.Request, action string, do func(ctx context.Context, id, oldID int64) (model.Secret, error)) {
	oldID, err := oldParam(r)
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	h.act(w, r, action, func(s model.Secret) (model.Secret, map[string]string, error) {
		s, err := do(r.Context(), s.ID, oldID)
		return s, map[string]string{"old_id": strconv.FormatInt(oldID, 10)}, err
	})
}

// HeldValue returns the held value, for its "show" button.
func (h *SecretsHandler) HeldValue(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		http.Error(w, "invalid secret id", http.StatusBadRequest)
		return
	}
	value, err := h.secrets.RevealHeld(r.Context(), id)
	writeValue(w, r, h.audit, id, value, err, map[string]string{"which": "held"})
}

// OldValue returns an old value, for its "show" button.
func (h *SecretsHandler) OldValue(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	oldID, oldErr := oldParam(r)
	if err != nil || oldErr != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	value, err := h.secrets.RevealOld(r.Context(), id, oldID)
	writeValue(w, r, h.audit, id, value, err, map[string]string{"which": "old", "old_id": strconv.FormatInt(oldID, 10)})
}

func oldParam(r *http.Request) (int64, error) {
	return strconv.ParseInt(chi.URLParam(r, "old"), 10, 64)
}
