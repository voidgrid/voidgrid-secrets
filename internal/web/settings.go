package web

import (
	"context"
	"log"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
	"github.com/voidgrid/voidgrid-secrets/internal/auth/session"
	"github.com/voidgrid/voidgrid-secrets/internal/model"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
	"github.com/voidgrid/voidgrid-secrets/internal/timezone"
)

// The choices the settings page offers.
var (
	retentionChoices = []int{7, 14, 30, 90, 180, 365}
	sessionChoices   = []choice{{1, "1 hour"}, {8, "8 hours"}, {24, "24 hours"}, {168, "7 days"}}
)

type choice struct {
	Value int
	Label string
}

// loadSettings returns the settings and their time zone, which is UTC if
// the saved one can't be loaded.
func loadSettings(ctx context.Context, repo *storage.SettingsRepo) (model.Settings, *time.Location, error) {
	s, err := repo.Get(ctx)
	if err != nil {
		return s, nil, err
	}
	loc, err := timezone.Load(s.TimeZone)
	if err != nil {
		log.Printf("web: %v; using UTC", err)
		s.TimeZone, loc = timezone.Default, time.UTC
	}
	return s, loc, nil
}

// SettingsHandler serves the settings page.
type SettingsHandler struct {
	settings *storage.SettingsRepo
	auditLog *storage.AuditRepo
}

// NewSettingsHandler returns a SettingsHandler backed by the given repos.
func NewSettingsHandler(settings *storage.SettingsRepo, auditLog *storage.AuditRepo) *SettingsHandler {
	return &SettingsHandler{settings: settings, auditLog: auditLog}
}

type settingsPage struct {
	basePage
	Settings  model.Settings
	Zones     []string
	Retention []int
	Sessions  []choice
	Saved     bool
}

type retentionPage struct {
	basePage
	Settings model.Settings
	// Doomed is how many audit entries the new retention deletes.
	Doomed int64
}

// Show renders the settings page.
func (h *SettingsHandler) Show(w http.ResponseWriter, r *http.Request) {
	h.render(w, r, http.StatusOK, "", r.URL.Query().Has("saved"))
}

func (h *SettingsHandler) render(w http.ResponseWriter, r *http.Request, status int, msg string, saved bool) {
	user, _ := session.FromContext(r.Context())
	s, _, err := loadSettings(r.Context(), h.settings)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	render(w, status, "settings", settingsPage{
		basePage: basePage{User: &user, Error: msg}, Settings: s, Saved: saved,
		Zones: timezone.Names(), Retention: retentionChoices, Sessions: sessionChoices,
	})
}

// Submit saves the settings. Keeping the audit log for less time deletes
// entries for good, so that asks for confirmation first.
func (h *SettingsHandler) Submit(w http.ResponseWriter, r *http.Request) {
	user, _ := session.FromContext(r.Context())
	if err := parseForm(w, r); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	s := model.Settings{TimeZone: r.PostFormValue("time_zone"), DefaultPermission: r.PostFormValue("default_permission")}
	s.AuditRetentionDays, _ = strconv.Atoi(r.PostFormValue("audit_retention_days"))
	s.SessionHours, _ = strconv.Atoi(r.PostFormValue("session_hours"))
	_, zoneErr := timezone.Load(s.TimeZone)
	if zoneErr != nil ||
		!slices.Contains(retentionChoices, s.AuditRetentionDays) ||
		!slices.ContainsFunc(sessionChoices, func(c choice) bool { return c.Value == s.SessionHours }) ||
		(s.DefaultPermission != "read" && s.DefaultPermission != "write") {
		h.render(w, r, http.StatusBadRequest, "pick each setting from its list - nothing was saved", false)
		return
	}
	old, err := h.settings.Get(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	shorter := s.AuditRetentionDays < old.AuditRetentionDays
	if shorter && r.PostFormValue("confirm") != "yes" {
		n, err := h.auditLog.CountOlderThan(r.Context(), s.AuditRetentionDays)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		render(w, http.StatusOK, "settings_retention", retentionPage{basePage: basePage{User: &user}, Settings: s, Doomed: n})
		return
	}
	if err := h.settings.Save(r.Context(), s); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	audit.Record(r.Context(), h.auditLog, audit.Event{
		Actor: audit.User(user.ID), Action: audit.SettingsUpdate, ResourceType: "settings",
		Details: map[string]string{
			"time_zone":            s.TimeZone,
			"audit_retention_days": strconv.Itoa(s.AuditRetentionDays),
			"session_hours":        strconv.Itoa(s.SessionHours),
			"default_permission":   s.DefaultPermission,
		},
	})
	if shorter {
		if err := h.auditLog.PruneOlderThan(r.Context(), s.AuditRetentionDays); err != nil {
			// The setting is saved; the daily prune will try again.
			log.Printf("audit: prune failed: %v", err)
		}
	}
	http.Redirect(w, r, "/settings?saved", http.StatusSeeOther)
}
