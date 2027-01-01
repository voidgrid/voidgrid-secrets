// Package web serves the terminal-themed, server-rendered HTML UI: the
// setup wizard, sign-in and account recovery, the secrets browser,
// machine tokens, and the audit log.
//
// Plain html/template + forms were chosen over a JS framework or even
// htmx, per the project's simplicity priority: one language/toolchain, no separate frontend build, and a secrets
// manager's UI doesn't need heavy client-side interactivity.
package web

import (
	"html/template"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/model"
	webassets "github.com/voidgrid/voidgrid-secrets/web"
)

// basePage carries the fields every page template can rely on: the
// logged-in user (nil if anonymous, e.g. on /login) and an optional
// flash error shown at the top of the page.
type basePage struct {
	User  *model.User
	Error string
	// RefreshTo, when set, makes the page immediately refresh to that
	// path (see continueSignIn for why that's sometimes needed instead
	// of a redirect).
	RefreshTo string
	// Zone is the time zone pages show times in; nil means UTC.
	Zone *time.Location
}

// When formats a time for display, in the page's time zone.
func (b basePage) When(t time.Time) string { return b.stamp(t, "2006-01-02 15:04 MST") }

// WhenExact is When to the second.
func (b basePage) WhenExact(t time.Time) string { return b.stamp(t, "2006-01-02 15:04:05 MST") }

func (b basePage) stamp(t time.Time, layout string) string {
	zone := b.Zone
	if zone == nil {
		zone = time.UTC
	}
	return t.In(zone).Format(layout)
}

var pages = map[string]*template.Template{}

// pageNotices returns the warnings the layout shows on every page. It is
// Deps.Notices, kept here because templates are parsed before any router
// exists; a process has one router.
var pageNotices atomic.Pointer[func() []string]

func notices() []string {
	if f := pageNotices.Load(); f != nil && *f != nil {
		return (*f)()
	}
	return nil
}

func init() {
	for _, name := range []string{
		"setup_init", "setup_confirm", "setup_oidc", "setup_oidc_done",
		"recovery_codes", "login", "signin_continue", "recover", "recover_reset",
		"secrets_list", "secret_new", "secret_detail",
		"tokens", "token_new", "token_created", "token_detail", "token_add", "token_remove", "token_delete", "groups", "group_detail", "audit", "account", "settings", "settings_retention",
	} {
		pages[name] = template.Must(template.New("layout").Funcs(template.FuncMap{"notices": notices}).ParseFS(
			webassets.FS, "templates/layout.html", "templates/"+name+".html",
		))
	}
}

// render executes the named page template (see the list in init above)
// into w. data must be (or embed) basePage.
func render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Every page of a secrets manager can carry something sensitive (TOTP
	// secrets, recovery codes, revealed values, fresh machine tokens), so
	// none of them may land in a browser or proxy cache.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := pages[name].ExecuteTemplate(w, "layout", data); err != nil {
		http.Error(w, "template error: "+err.Error(), http.StatusInternalServerError)
	}
}
