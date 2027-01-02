package web

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/voidgrid/voidgrid-secrets/internal/auth/session"
	webassets "github.com/voidgrid/voidgrid-secrets/web"
)

// Deps collects everything NewRouter needs to wire up the web UI.
type Deps struct {
	SetupChecker setupChecker
	SessionAuth  session.Authenticator
	Setup        *SetupHandler
	Auth         *AuthHandler
	Recover      *RecoverHandler
	Secrets      *SecretsHandler
	Tokens       *TokensHandler
	Groups       *GroupsHandler
	Audit        *AuditHandler
	Account      *AccountHandler
	Settings     *SettingsHandler
	// Notices returns warnings to show on every page; nil means none.
	Notices func() []string
}

// NewRouter builds the web UI's router: the setup wizard (reachable only
// while setup is incomplete), sign-in and recovery (only once it's
// complete), and everything else behind the account's session.
func NewRouter(deps Deps) http.Handler {
	if deps.Account != nil {
		deps.Auth.reauth = deps.Account.FinishOIDCReauth
	}

	r := chi.NewMux()
	r.Use(securityHeaders)
	pageNotices.Store(&deps.Notices)

	r.Handle("/static/*", http.FileServerFS(webassets.FS))

	// The OIDC callback serves both setup (claiming the account) and
	// sign-in afterwards, so it sits outside both gates.
	r.Get("/login/oidc/callback", deps.Auth.OIDCCallback)

	r.Group(func(r chi.Router) {
		r.Use(redirectIfSetupComplete(deps.SetupChecker))
		r.Get("/setup", deps.Setup.ShowInit)
		r.Post("/setup", deps.Setup.SubmitInit)
		r.Post("/setup/confirm", deps.Setup.SubmitConfirm)
		r.Get("/setup/oidc", deps.Setup.ShowOIDCSetup)
		r.Post("/setup/oidc", deps.Setup.SubmitOIDCSetup)
		r.Get("/setup/oidc/signin", deps.Setup.StartOIDCClaim)
	})

	r.Group(func(r chi.Router) {
		r.Use(requireSetupComplete(deps.SetupChecker))
		r.Get("/login", deps.Auth.ShowLogin)
		r.Post("/login", deps.Auth.SubmitLogin)
		r.Post("/logout", deps.Auth.SubmitLogout)
		r.Get("/login/oidc", deps.Auth.StartOIDCLogin)
		r.Get("/recover", deps.Recover.ShowStart)
		r.Post("/recover", deps.Recover.SubmitStart)
		r.Get("/recover/reset", deps.Recover.ShowReset)
		r.Post("/recover/reset", deps.Recover.SubmitReset)

		r.Group(func(r chi.Router) {
			r.Use(requireSession(deps.SessionAuth))

			r.Get("/", func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/secrets", http.StatusSeeOther)
			})

			r.Get("/secrets", deps.Secrets.List)
			r.Get("/secrets/new", deps.Secrets.ShowNew)
			r.Post("/secrets/new", deps.Secrets.SubmitNew)
			r.Get("/secrets/{id}", deps.Secrets.Detail)
			r.Get("/secrets/{id}/value", deps.Secrets.Value)
			r.Post("/secrets/{id}/update", deps.Secrets.SubmitUpdate)
			r.Post("/secrets/{id}/rename", deps.Secrets.SubmitRename)
			r.Post("/secrets/{id}/delete", deps.Secrets.SubmitDelete)
			r.Post("/secrets/{id}/grants", deps.Secrets.SubmitGrant)
			r.Post("/secrets/{id}/can-generate", deps.Secrets.SubmitCanGenerate)
			r.Post("/secrets/{id}/generate", deps.Secrets.SubmitGenerate)
			r.Get("/secrets/{id}/held/value", deps.Secrets.HeldValue)
			r.Post("/secrets/{id}/held/use", deps.Secrets.SubmitUseHeld)
			r.Post("/secrets/{id}/held/cancel", deps.Secrets.SubmitCancelHeld)
			r.Post("/secrets/{id}/done", deps.Secrets.SubmitDone)
			r.Get("/secrets/{id}/old/{old}/value", deps.Secrets.OldValue)
			r.Post("/secrets/{id}/old/{old}/restore", deps.Secrets.SubmitRestore)
			r.Post("/secrets/{id}/old/{old}/delete", deps.Secrets.SubmitDeleteOld)

			r.Get("/tokens", deps.Tokens.List)
			r.Post("/tokens", deps.Tokens.SubmitCreate)
			r.Get("/tokens/new", deps.Tokens.ShowNew)
			r.Get("/tokens/{id}", deps.Tokens.Detail)
			r.Get("/tokens/{id}/created", deps.Tokens.Created)
			r.Get("/tokens/{id}/add", deps.Tokens.ShowAdd)
			r.Post("/tokens/{id}/add", deps.Tokens.SubmitAdd)
			r.Get("/tokens/{id}/remove", deps.Tokens.ShowRemove)
			r.Post("/tokens/{id}/remove", deps.Tokens.SubmitRemove)
			r.Get("/tokens/{id}/delete", deps.Tokens.ShowDelete)
			r.Post("/tokens/{id}/delete", deps.Tokens.SubmitDelete)
			r.Post("/tokens/{id}/revoke", deps.Tokens.SubmitRevoke)
			r.Post("/tokens/{id}/grants", deps.Tokens.SubmitGrants)

			r.Get("/groups", deps.Groups.List)
			r.Post("/groups", deps.Groups.SubmitCreate)
			r.Get("/groups/{id}", deps.Groups.Detail)
			r.Post("/groups/{id}/rename", deps.Groups.SubmitRename)
			r.Post("/groups/{id}/delete", deps.Groups.SubmitDelete)
			r.Post("/groups/{id}/members", deps.Groups.SubmitMembers)

			r.Get("/audit", deps.Audit.List)

			r.Get("/settings", deps.Settings.Show)
			r.Post("/settings", deps.Settings.Submit)

			r.Get("/account", deps.Account.Show)
			r.Post("/account/recovery-codes", deps.Account.SubmitRegenerate)
			r.Get("/account/recovery-codes/oidc", deps.Account.StartOIDCReauth)
		})
	})

	return crossOriginProtection(r)
}

// crossOriginProtection rejects state-changing requests (anything but
// GET/HEAD/OPTIONS) that a browser marks as coming from another origin,
// using Sec-Fetch-Site, falling back to comparing Origin with Host.
// SameSite=Strict on the session cookie isn't enough on its own: a sibling
// subdomain (other.example.com) is the same *site*, so its pages could
// otherwise submit forms with a logged-in admin's cookie. Requests with
// neither header (curl, `voidgrid-secrets run`) are not browser requests
// and pass through.
func crossOriginProtection(h http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
	}))
	return cop.Handler(h)
}

// webCSP allows only this origin's own assets. img-src also allows data:
// URIs for the server-rendered TOTP QR code; no template uses inline
// scripts or styles, so neither needs an exception.
const webCSP = "default-src 'self'; img-src 'self' data:; object-src 'none'; " +
	"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// securityHeaders sets the hardening headers every web UI response gets:
// no framing (clickjacking), no MIME sniffing, no cross-origin Referer
// (the OIDC callback URL carries the auth code in its query string).
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", webCSP)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}
