// Package httpsec limits what plain HTTP can be used for while the operator
// has switched it on (VOIDGRID_ALLOW_HTTP), for containers that haven't
// moved to HTTPS yet. Everything a person does needs HTTPS regardless.
package httpsec

import (
	"net/http"
	"strings"
)

// Middleware refuses plain HTTP for everything but the API routes machine
// tokens use. Only the connection itself counts as HTTPS: anyone can send
// an X-Forwarded-Proto header, so a reverse proxy has to use HTTPS too.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil && !plainAllowed(r) {
			http.Error(w, "This page needs HTTPS. If you came through a reverse proxy, the proxy itself has to connect to voidgrid-secrets over HTTPS.", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func plainAllowed(r *http.Request) bool {
	if r.URL.Path == "/api/v1/setup/status" { // read-only and public
		return true
	}
	return strings.HasPrefix(r.URL.Path, "/api/v1/") &&
		strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") &&
		r.Header.Get("Cookie") == "" && !isSignInPath(r.URL.Path)
}

// isSignInPath reports whether an API route issues or completes a sign-in.
func isSignInPath(p string) bool {
	for _, prefix := range []string{"/api/v1/auth", "/api/v1/recover", "/api/v1/setup"} {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return true
		}
	}
	return false
}
