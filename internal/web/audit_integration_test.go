package web_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
	gosession "github.com/voidgrid/voidgrid-secrets/internal/auth/session"
)

func ownerSession(t *testing.T, e env) *http.Cookie {
	t.Helper()
	tok, _, err := e.sessions.Create(context.Background(), 1, gosession.DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: gosession.CookieName, Value: tok} //nolint:gosec // request cookie in a test; Secure/HttpOnly/SameSite are response-cookie attributes and don't apply here
}

func get(t *testing.T, e env, path string, c *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if c != nil {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func TestWebAuditRecordsOnlyActualReveals(t *testing.T) {
	e := newEnv(t)
	completeSetupDirect(t, e)
	cookie := ownerSession(t, e)
	secret, err := e.secrets.Create(context.Background(), "viewer-secret", []byte("viewer-value"))
	if err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(secret.ID, 10)

	// Opening the page is not a reveal.
	get(t, e, "/secrets/"+id, cookie)
	if page := get(t, e, "/audit?action=reveal", cookie).Body.String(); strings.Contains(page, "viewer-secret") {
		t.Fatal("opening the secret's page was recorded as a reveal")
	}
	// Clicking show is.
	if rec := get(t, e, "/secrets/"+id+"/value", cookie); rec.Code != http.StatusOK {
		t.Fatalf("value: %d", rec.Code)
	}
	page := get(t, e, "/audit?action=reveal", cookie).Body.String()
	if !strings.Contains(page, "viewer-secret") || !strings.Contains(page, "via=web") {
		t.Fatalf("reveal not recorded: %s", page)
	}
	if strings.Contains(page, "viewer-value") {
		t.Fatal("audit page shows a secret value")
	}
	if rec := get(t, e, "/audit", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("audit without a session: %d", rec.Code)
	}
}

func TestWebSecretRenameAndDelete(t *testing.T) {
	e := newEnv(t)
	completeSetupDirect(t, e)
	cookie := ownerSession(t, e)
	ctx := context.Background()
	secret, err := e.secrets.Create(ctx, "old-name", []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.secrets.Create(ctx, "taken", []byte("v")); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(secret.ID, 10)

	if rec := doForm(t, e.handler, "/secrets/"+id+"/rename", url.Values{"name": {"taken"}}, cookie); rec.Code != http.StatusConflict {
		t.Fatalf("rename onto a taken name: %d", rec.Code)
	}
	if rec := doForm(t, e.handler, "/secrets/"+id+"/rename", url.Values{"name": {"new-name"}}, cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("rename: %d", rec.Code)
	}
	if got, _ := e.secrets.Get(ctx, secret.ID); got.Name != "new-name" {
		t.Fatalf("name = %q", got.Name)
	}
	if rec := doForm(t, e.handler, "/secrets/"+id+"/delete", url.Values{}, cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec := get(t, e, "/secrets/"+id, cookie); rec.Code != http.StatusNotFound {
		t.Fatalf("after delete: %d", rec.Code)
	}
}

func TestWebNewTokenPointsAtItsAddScreen(t *testing.T) {
	e := newEnv(t)
	completeSetupDirect(t, e)
	cookie := ownerSession(t, e)

	rec := doForm(t, e.handler, "/tokens", url.Values{"description": {"my-service"}}, cookie)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("create: %d", rec.Code)
	}
	toks, err := e.tokens.List(context.Background())
	if err != nil || len(toks) != 1 {
		t.Fatalf("tokens = %+v, %v", toks, err)
	}
	link := `href="/tokens/` + strconv.FormatInt(toks[0].ID, 10) + `/add"`
	if body := get(t, e, rec.Header().Get("Location"), cookie).Body.String(); !strings.Contains(body, link) {
		t.Fatalf("created page lacks the add-secrets link (%s): %s", link, body)
	}
}

func TestAuditPageShowsTheCheck(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	completeSetupDirect(t, e)
	c := ownerSession(t, e)
	if strings.Contains(get(t, e, "/audit", c).Body.String(), "outside the app") {
		t.Fatal("a result is shown before the first check")
	}
	if err := e.audit.Log(ctx, audit.Event{Actor: audit.User(1), Action: audit.Login, ResourceType: "user"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.audit.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if body := get(t, e, "/audit", c).Body.String(); !strings.Contains(body, "no entry was changed or removed") {
		t.Fatal("the good result isn't shown")
	}
	if _, err := e.db.SQL().Exec(`UPDATE audit_log SET action = 'logout'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.audit.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if body := get(t, e, "/audit", c).Body.String(); !strings.Contains(body, "This log was changed outside the app") {
		t.Fatal("the problem isn't shown")
	}
	if err := e.audit.AcceptProblem(ctx); err != nil {
		t.Fatal(err)
	}
	if body := get(t, e, "/audit", c).Body.String(); strings.Contains(body, "This log was changed outside the app") {
		t.Fatal("an accepted problem is still shown")
	}
}

func TestSecretsListMarksAnUnreadableSecret(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	completeSetupDirect(t, e)
	c := ownerSession(t, e)
	for _, name := range []string{"good", "bad"} {
		if _, err := e.secrets.Create(ctx, name, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(get(t, e, "/secrets", c).Body.String(), "no readable value") {
		t.Fatal("a good secret is marked")
	}
	if _, err := e.db.SQL().Exec(`UPDATE secrets SET wrapped_dek = '', dek_nonce = '', ciphertext = '', value_nonce = '' WHERE name = 'bad'`); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(get(t, e, "/secrets", c).Body.String(), "no readable value"); n != 1 {
		t.Fatalf("%d secrets marked, want 1", n)
	}
}
