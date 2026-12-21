package web

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
	"github.com/voidgrid/voidgrid-secrets/internal/auth/session"
	"github.com/voidgrid/voidgrid-secrets/internal/envname"
	"github.com/voidgrid/voidgrid-secrets/internal/model"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
)

// newTokenTTL is how long a just-created token's value waits to be shown.
const newTokenTTL = 5 * time.Minute

// dateFormat is what a date input submits.
const dateFormat = "2006-01-02"

// TokensHandler serves the machine-token pages.
type TokensHandler struct {
	tokens   *storage.TokenRepo
	secrets  *storage.SecretRepo
	groups   *storage.GroupRepo
	settings *storage.SettingsRepo
	audit    audit.Logger

	// unshown holds just-created token values, in memory only, until the
	// "token created" page shows each one, once.
	mu      sync.Mutex
	unshown map[int64]unshownToken
}

type unshownToken struct {
	value   string
	userID  int64
	expires time.Time
}

// NewTokensHandler returns a TokensHandler backed by the given repos.
func NewTokensHandler(tokens *storage.TokenRepo, secrets *storage.SecretRepo, groups *storage.GroupRepo, settings *storage.SettingsRepo, auditLog audit.Logger) *TokensHandler {
	return &TokensHandler{tokens: tokens, secrets: secrets, groups: groups, settings: settings, audit: auditLog, unshown: map[int64]unshownToken{}}
}

// hold keeps a new token's value for its one showing.
func (h *TokensHandler) hold(id, userID int64, value string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, v := range h.unshown {
		if time.Now().After(v.expires) {
			delete(h.unshown, k)
		}
	}
	h.unshown[id] = unshownToken{value: value, userID: userID, expires: time.Now().Add(newTokenTTL)}
}

// take returns a held value and forgets it, or "" if there is none.
func (h *TokensHandler) take(id, userID int64) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.unshown[id]
	if !ok || v.userID != userID {
		return ""
	}
	delete(h.unshown, id)
	if time.Now().After(v.expires) {
		return ""
	}
	return v.value
}

type tokensPage struct {
	basePage
	Tokens []model.MachineToken
}

// List shows every token.
func (h *TokensHandler) List(w http.ResponseWriter, r *http.Request) {
	user, _ := session.FromContext(r.Context())
	tokens, err := h.tokens.List(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_, zone, err := loadSettings(r.Context(), h.settings)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	render(w, http.StatusOK, "tokens", tokensPage{basePage: basePage{User: &user, Zone: zone}, Tokens: tokens})
}

type tokenNewPage struct {
	basePage
	Description string
	Expires     string
	MinExpires  string
	Provision   bool
}

// ShowNew shows the form for a new token.
func (h *TokensHandler) ShowNew(w http.ResponseWriter, r *http.Request) {
	h.renderNew(w, r, http.StatusOK, "")
}

func (h *TokensHandler) renderNew(w http.ResponseWriter, r *http.Request, status int, msg string) {
	user, _ := session.FromContext(r.Context())
	_, zone, err := loadSettings(r.Context(), h.settings)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	render(w, status, "token_new", tokenNewPage{
		basePage:    basePage{User: &user, Error: msg, Zone: zone},
		Description: r.PostFormValue("description"),
		Expires:     r.PostFormValue("expires"),
		MinExpires:  time.Now().In(zone).Format(dateFormat),
		Provision:   r.PostFormValue("provision") != "",
	})
}

// parseExpiry turns the form's date into the token's expiry: the end of
// that day in zone. Blank means the token never expires.
func parseExpiry(s string, zone *time.Location) (*time.Time, error) {
	if s == "" {
		return nil, nil
	}
	day, err := time.Parse(dateFormat, s)
	if err != nil {
		return nil, errors.New("expiry must be a date like 2027-01-31")
	}
	end := time.Date(day.Year(), day.Month(), day.Day(), 23, 59, 59, 0, zone)
	if !end.After(time.Now()) {
		return nil, errors.New("expiry date is in the past")
	}
	return &end, nil
}

// SubmitCreate creates a token and sends the browser to the page that shows
// its value once. The redirect means reloading that page can't create a
// second token.
func (h *TokensHandler) SubmitCreate(w http.ResponseWriter, r *http.Request) {
	user, _ := session.FromContext(r.Context())
	if err := parseForm(w, r); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	_, zone, err := loadSettings(r.Context(), h.settings)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	expires, err := parseExpiry(strings.TrimSpace(r.PostFormValue("expires")), zone)
	if err != nil {
		h.renderNew(w, r, http.StatusBadRequest, err.Error())
		return
	}
	plaintext, mt, err := h.tokens.CreateWith(r.Context(), r.PostFormValue("description"), expires, r.PostFormValue("provision") != "")
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	details := map[string]string{"description": mt.Description}
	if mt.Provision {
		details["provision"] = "true"
	}
	if mt.ExpiresAt != nil {
		details["expires_at"] = mt.ExpiresAt.UTC().Format(time.RFC3339)
	}
	audit.Record(r.Context(), h.audit, audit.Event{
		Actor: audit.User(user.ID), Action: audit.TokenCreate, ResourceType: "token", ResourceID: mt.ID,
		Details: details,
	})
	h.hold(mt.ID, user.ID, plaintext)
	http.Redirect(w, r, tokenPath(mt.ID)+"/created", http.StatusSeeOther)
}

type tokenPage struct {
	basePage
	Token model.MachineToken
}

type tokenCreatedPage struct {
	tokenPage
	Value string // "" once it has been shown
}

// Created shows a new token's value, the first time only.
func (h *TokensHandler) Created(w http.ResponseWriter, r *http.Request) {
	user, mt, ok := h.load(w, r)
	if !ok {
		return
	}
	_, zone, err := loadSettings(r.Context(), h.settings)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	render(w, http.StatusOK, "token_created", tokenCreatedPage{
		tokenPage: tokenPage{basePage: basePage{User: &user, Zone: zone}, Token: mt},
		Value:     h.take(mt.ID, user.ID),
	})
}

// grantRow is one secret on a token's screens.
type grantRow struct {
	SecretID   int64
	Name       string
	Checked    bool
	Permission string
	EnvName    string // explicit name, "" if derived
	Derived    string // the name used when EnvName is blank
}

func newGrantRow(secretID int64, name, permission, envName string) grantRow {
	return grantRow{SecretID: secretID, Name: name, Permission: permission, EnvName: envName, Derived: envname.Derive(name)}
}

// apply overlays what was submitted for this row, so a refused save loses
// nothing typed.
func (g *grantRow) apply(form url.Values) {
	key := strconv.FormatInt(g.SecretID, 10)
	if p := form.Get("perm_" + key); p == "read" || p == "write" {
		g.Permission = p
	}
	if form.Has("env_" + key) {
		g.EnvName = strings.TrimSpace(form.Get("env_" + key))
	}
}

type tokenDetailPage struct {
	tokenPage
	Rows []grantRow
}

// Detail shows a token and the secrets it has access to.
func (h *TokensHandler) Detail(w http.ResponseWriter, r *http.Request) {
	h.renderDetail(w, r, http.StatusOK, "", nil)
}

func (h *TokensHandler) renderDetail(w http.ResponseWriter, r *http.Request, status int, msg string, submitted url.Values) {
	user, mt, ok := h.load(w, r)
	if !ok {
		return
	}
	grants, err := h.tokens.ListGrants(r.Context(), mt.ID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_, zone, err := loadSettings(r.Context(), h.settings)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	page := tokenDetailPage{tokenPage: tokenPage{basePage: basePage{User: &user, Error: msg, Zone: zone}, Token: mt}}
	for _, g := range grants {
		row := newGrantRow(g.SecretID, g.SecretName, g.Permission, g.EnvName)
		row.apply(submitted)
		page.Rows = append(page.Rows, row)
	}
	render(w, status, "token_detail", page)
}

// SubmitGrants saves the permissions and variable names of the secrets the
// token already has. It never adds or removes access: those have their own
// screens, and a stale copy of this page must not undo them.
func (h *TokensHandler) SubmitGrants(w http.ResponseWriter, r *http.Request) {
	user, mt, ok := h.loadLive(w, r)
	if !ok {
		return
	}
	grants, err := h.tokens.ListGrants(r.Context(), mt.ID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	specs := make([]storage.GrantSpec, 0, len(grants))
	for _, g := range grants {
		row := newGrantRow(g.SecretID, g.SecretName, g.Permission, g.EnvName)
		key := strconv.FormatInt(g.SecretID, 10)
		if p := r.PostForm.Get("perm_" + key); p != "" {
			row.Permission = p
		}
		if r.PostForm.Has("env_" + key) {
			row.EnvName = strings.TrimSpace(r.PostForm.Get("env_" + key))
		}
		specs = append(specs, storage.GrantSpec{SecretID: g.SecretID, Permission: row.Permission, EnvName: row.EnvName})
	}
	h.saveGrants(w, r, user, mt.ID, specs, h.renderDetail)
}

// groupChoice is a quick-select toggle: ticking it ticks these secrets.
type groupChoice struct {
	Name    string
	Members string // comma-separated secret ids, for the page's script
	Count   int
}

type tokenAddPage struct {
	tokenPage
	Rows   []grantRow
	Groups []groupChoice
}

// ShowAdd lists the secrets the token doesn't have yet.
func (h *TokensHandler) ShowAdd(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.loadLive(w, r); !ok {
		return
	}
	h.renderAdd(w, r, http.StatusOK, "", nil)
}

func (h *TokensHandler) renderAdd(w http.ResponseWriter, r *http.Request, status int, msg string, submitted url.Values) {
	user, mt, ok := h.load(w, r)
	if !ok {
		return
	}
	grants, err := h.tokens.ListGrants(r.Context(), mt.ID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	secrets, err := h.secrets.List(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	groups, err := h.groups.List(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	settings, err := h.settings.Get(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	granted := map[int64]bool{}
	for _, g := range grants {
		granted[g.SecretID] = true
	}
	ticked := map[string]bool{}
	for _, v := range submitted["secret"] {
		ticked[v] = true
	}

	page := tokenAddPage{tokenPage: tokenPage{basePage: basePage{User: &user, Error: msg}, Token: mt}}
	for _, s := range secrets {
		if granted[s.ID] {
			continue
		}
		row := newGrantRow(s.ID, s.Name, settings.DefaultPermission, "")
		row.Checked = ticked[strconv.FormatInt(s.ID, 10)]
		row.apply(submitted)
		page.Rows = append(page.Rows, row)
	}
	for _, g := range groups {
		var ids []string
		for _, sid := range g.SecretIDs {
			if !granted[sid] {
				ids = append(ids, strconv.FormatInt(sid, 10))
			}
		}
		if len(ids) > 0 {
			page.Groups = append(page.Groups, groupChoice{Name: g.Name, Members: strings.Join(ids, ","), Count: len(ids)})
		}
	}
	render(w, status, "token_add", page)
}

// SubmitAdd grants the ticked secrets on top of what the token already
// has, all or nothing.
func (h *TokensHandler) SubmitAdd(w http.ResponseWriter, r *http.Request) {
	user, mt, ok := h.loadLive(w, r)
	if !ok {
		return
	}
	ids, ok := secretIDs(w, r)
	if !ok {
		return
	}
	if len(ids) == 0 {
		h.renderAdd(w, r, http.StatusBadRequest, "tick at least one secret to add", r.PostForm)
		return
	}
	grants, err := h.tokens.ListGrants(r.Context(), mt.ID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var specs []storage.GrantSpec
	granted := map[int64]bool{}
	for _, g := range grants {
		granted[g.SecretID] = true
		specs = append(specs, storage.GrantSpec{SecretID: g.SecretID, Permission: g.Permission, EnvName: g.EnvName})
	}
	for _, id := range ids {
		if granted[id] {
			continue
		}
		key := strconv.FormatInt(id, 10)
		perm := r.PostForm.Get("perm_" + key)
		if perm == "" {
			perm = "read"
		}
		specs = append(specs, storage.GrantSpec{SecretID: id, Permission: perm, EnvName: strings.TrimSpace(r.PostForm.Get("env_" + key))})
	}
	h.saveGrants(w, r, user, mt.ID, specs, h.renderAdd)
}

// saveGrants makes specs the token's grants and returns to its page, or
// re-renders the submitting screen saying why nothing was saved.
func (h *TokensHandler) saveGrants(w http.ResponseWriter, r *http.Request, user model.User, id int64, specs []storage.GrantSpec,
	refused func(http.ResponseWriter, *http.Request, int, string, url.Values),
) {
	change, err := h.tokens.SetGrants(r.Context(), id, specs)
	switch {
	case err == nil:
	case errors.Is(err, storage.ErrInvalidEnvName):
		refused(w, r, http.StatusBadRequest, "invalid environment variable name: use uppercase letters, digits and underscores, not starting with a digit - nothing was saved", r.PostForm)
		return
	case errors.Is(err, storage.ErrEnvNameTaken):
		name := err.Error()
		if i := strings.LastIndex(name, ": "); i >= 0 {
			name = name[i+2:]
		}
		refused(w, r, http.StatusConflict, "two secrets would use the environment variable name "+name+" - give one a different name; nothing was saved", r.PostForm)
		return
	case errors.Is(err, storage.ErrSecretNotFound):
		refused(w, r, http.StatusNotFound, "a ticked secret no longer exists - nothing was saved", r.PostForm)
		return
	case errors.Is(err, storage.ErrNotFound):
		http.Error(w, "token not found", http.StatusNotFound)
		return
	case errors.Is(err, storage.ErrInvalidPermission):
		http.Error(w, "invalid permission", http.StatusBadRequest)
		return
	default:
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !change.Empty() {
		audit.Record(r.Context(), h.audit, audit.Event{
			Actor: audit.User(user.ID), Action: audit.TokenGrantsSet, ResourceType: "token", ResourceID: id,
			Details: change.AuditDetails(),
		})
	}
	http.Redirect(w, r, tokenPath(id), http.StatusSeeOther)
}

// ShowRemove lists the token's secrets for removal, with the warning.
func (h *TokensHandler) ShowRemove(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.loadLive(w, r); !ok {
		return
	}
	h.renderRemove(w, r, http.StatusOK, "")
}

func (h *TokensHandler) renderRemove(w http.ResponseWriter, r *http.Request, status int, msg string) {
	user, mt, ok := h.load(w, r)
	if !ok {
		return
	}
	grants, err := h.tokens.ListGrants(r.Context(), mt.ID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	page := tokenDetailPage{tokenPage: tokenPage{basePage: basePage{User: &user, Error: msg}, Token: mt}}
	for _, g := range grants {
		page.Rows = append(page.Rows, newGrantRow(g.SecretID, g.SecretName, g.Permission, g.EnvName))
	}
	render(w, status, "token_remove", page)
}

// SubmitRemove takes the ticked secrets away from the token.
func (h *TokensHandler) SubmitRemove(w http.ResponseWriter, r *http.Request) {
	user, mt, ok := h.loadLive(w, r)
	if !ok {
		return
	}
	ids, ok := secretIDs(w, r)
	if !ok {
		return
	}
	if len(ids) == 0 {
		h.renderRemove(w, r, http.StatusBadRequest, "tick at least one secret to remove")
		return
	}
	removed, err := h.tokens.RemoveGrants(r.Context(), mt.ID, ids)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if len(removed) > 0 {
		audit.Record(r.Context(), h.audit, audit.Event{
			Actor: audit.User(user.ID), Action: audit.TokenGrantsSet, ResourceType: "token", ResourceID: mt.ID,
			Details: storage.GrantChange{Removed: removed}.AuditDetails(),
		})
	}
	http.Redirect(w, r, tokenPath(mt.ID), http.StatusSeeOther)
}

// SubmitRevoke revokes a token.
func (h *TokensHandler) SubmitRevoke(w http.ResponseWriter, r *http.Request) {
	user, _ := session.FromContext(r.Context())
	id, err := idParam(r)
	if err != nil {
		http.Error(w, "invalid token id", http.StatusBadRequest)
		return
	}
	if err := h.tokens.Revoke(r.Context(), id); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	audit.Record(r.Context(), h.audit, audit.Event{Actor: audit.User(user.ID), Action: audit.TokenRevoke, ResourceType: "token", ResourceID: id})
	http.Redirect(w, r, "/tokens", http.StatusSeeOther)
}

type tokenDeletePage struct {
	tokenPage
	Grants int
}

const activeTokenMsg = "this token is still active - revoke it before deleting it"

// ShowDelete asks to confirm deleting a revoked or expired token.
func (h *TokensHandler) ShowDelete(w http.ResponseWriter, r *http.Request) {
	user, mt, ok := h.load(w, r)
	if !ok {
		return
	}
	if !mt.Dead() {
		http.Error(w, activeTokenMsg, http.StatusConflict)
		return
	}
	grants, err := h.tokens.ListGrants(r.Context(), mt.ID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	render(w, http.StatusOK, "token_delete", tokenDeletePage{
		tokenPage: tokenPage{basePage: basePage{User: &user}, Token: mt}, Grants: len(grants),
	})
}

// SubmitDelete permanently deletes a revoked or expired token.
func (h *TokensHandler) SubmitDelete(w http.ResponseWriter, r *http.Request) {
	user, mt, ok := h.load(w, r)
	if !ok {
		return
	}
	err := h.tokens.Delete(r.Context(), mt.ID)
	switch {
	case err == nil:
	case errors.Is(err, storage.ErrTokenActive):
		http.Error(w, activeTokenMsg, http.StatusConflict)
		return
	case errors.Is(err, storage.ErrNotFound):
		http.Error(w, "token not found", http.StatusNotFound)
		return
	default:
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	audit.Record(r.Context(), h.audit, audit.Event{
		Actor: audit.User(user.ID), Action: audit.TokenDelete, ResourceType: "token", ResourceID: mt.ID,
		Details: map[string]string{"description": mt.Description},
	})
	http.Redirect(w, r, "/tokens", http.StatusSeeOther)
}

// load fetches the token named in the URL, answering the request itself
// when it can't.
func (h *TokensHandler) load(w http.ResponseWriter, r *http.Request) (model.User, model.MachineToken, bool) {
	user, _ := session.FromContext(r.Context())
	id, err := idParam(r)
	if err != nil {
		http.Error(w, "invalid token id", http.StatusBadRequest)
		return user, model.MachineToken{}, false
	}
	mt, err := h.tokens.Get(r.Context(), id)
	if errors.Is(err, storage.ErrNotFound) {
		http.Error(w, "token not found", http.StatusNotFound)
		return user, mt, false
	}
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return user, mt, false
	}
	return user, mt, true
}

// loadLive is load for changes to a token's access, which a revoked or
// expired token refuses. It also parses a submitted form.
func (h *TokensHandler) loadLive(w http.ResponseWriter, r *http.Request) (model.User, model.MachineToken, bool) {
	user, mt, ok := h.load(w, r)
	if !ok {
		return user, mt, false
	}
	if mt.Dead() {
		http.Error(w, "this token is revoked or expired - its access can't be changed", http.StatusConflict)
		return user, mt, false
	}
	if r.Method == http.MethodPost {
		if err := parseForm(w, r); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return user, mt, false
		}
	}
	return user, mt, true
}

// secretIDs reads the ticked "secret" boxes.
func secretIDs(w http.ResponseWriter, r *http.Request) ([]int64, bool) {
	var ids []int64
	for _, v := range r.PostForm["secret"] {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			http.Error(w, "invalid secret id", http.StatusBadRequest)
			return nil, false
		}
		ids = append(ids, id)
	}
	return ids, true
}

func tokenPath(id int64) string { return "/tokens/" + strconv.FormatInt(id, 10) }
