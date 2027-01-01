package httpsec

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func status(path string, mod func(*http.Request)) int {
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	req := httptest.NewRequest(http.MethodPost, path, nil)
	if mod != nil {
		mod(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func bearer(r *http.Request) { r.Header.Set("Authorization", "Bearer x") }

func TestPlainHTTPIsForMachineTokensOnly(t *testing.T) {
	for _, p := range []string{"/api/v1/env", "/api/v1/secrets", "/api/v1/secrets/3"} {
		if c := status(p, bearer); c != http.StatusNoContent {
			t.Errorf("%s with a token: %d", p, c)
		}
		if c := status(p, nil); c != http.StatusForbidden {
			t.Errorf("%s without a token: %d", p, c)
		}
	}
	if c := status("/api/v1/setup/status", nil); c != http.StatusNoContent {
		t.Errorf("status route: %d", c)
	}
	for _, p := range []string{
		"/", "/login", "/login/oidc", "/recover/reset", "/setup", "/secrets", "/static/app.js", "/docs",
		"/api/v1/auth/login", "/api/v1/recover", "/api/v1/recover/complete", "/api/v1/setup/oidc",
	} {
		for name, mod := range map[string]func(*http.Request){
			"nothing": nil, "a token": bearer,
			"a proxy header": func(r *http.Request) { bearer(r); r.Header.Set("X-Forwarded-Proto", "https") },
		} {
			if c := status(p, mod); c != http.StatusForbidden {
				t.Errorf("%s with %s: %d, want 403", p, name, c)
			}
		}
	}
	if c := status("/api/v1/secrets", func(r *http.Request) { bearer(r); r.Header.Set("Cookie", "vgs_session=x") }); c != http.StatusForbidden {
		t.Errorf("a session cookie over plain HTTP: %d", c)
	}
}

func TestHTTPSIsUntouched(t *testing.T) {
	for _, p := range []string{"/", "/login", "/api/v1/env", "/api/v1/auth/login"} {
		if c := status(p, func(r *http.Request) { r.TLS = &tls.ConnectionState{} }); c != http.StatusNoContent {
			t.Errorf("%s: %d", p, c)
		}
	}
}
