package web_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/voidgrid/voidgrid-secrets/internal/generate"
)

func TestGenerateOnThePage(t *testing.T) {
	e := newEnv(t)
	cookie := passwordAccount(t, e)
	ctx := context.Background()
	get := func(path string) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		e.handler.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body)
		}
		return rec.Body.String()
	}
	post := func(path string, want int, kv ...string) string {
		t.Helper()
		form := url.Values{}
		for i := 0; i < len(kv); i += 2 {
			form.Set(kv[i], kv[i+1])
		}
		rec := doForm(t, e.handler, path, form, cookie)
		if rec.Code != want {
			t.Errorf("POST %s %v = %d, want %d: %s", path, kv, rec.Code, want, rec.Body)
		}
		return rec.Body.String()
	}

	post("/secrets/new", 303, "name", "db", "source", "words", "size", "6")
	post("/secrets/new", 303, "name", "typed", "value", "v1")
	post("/secrets/new", 303, "name", "key", "source", "ssh")
	private, _, err := generate.Pair("wireguard")
	if err != nil {
		t.Fatal(err)
	}
	post("/secrets/new", 303, "name", "wg", "source", "paste-wireguard", "value", string(private))
	for want, kv := range map[string][]string{
		"enter a value":                   {"name", "n"},
		"clear it":                        {"name", "n", "source", "hex", "value", "x"},
		"multiple of 8":                   {"name", "n", "source", "hex", "size", "129"},
		"must be a number":                {"name", "n", "source", "hex", "size", "many"},
		"expected an OpenSSH private key": {"name", "n", "source", "paste-ssh", "value", "x"},
		"_pub after it":                   {"name", "key", "source", "ssh"},
	} {
		if body := post("/secrets/new", 400, kv...); !strings.Contains(body, want) {
			t.Errorf("%v: no %q in the page", kv, want)
		}
	}
	all, err := e.secrets.List(ctx)
	if err != nil || len(all) != 6 {
		t.Fatalf("%d secrets, %v; want db, typed and two pairs", len(all), err)
	}

	p := "/secrets/1"
	page := get(p)
	if !strings.Contains(page, "allow generating") || strings.Contains(page, "generate and use now") || strings.Contains(page, "old values") {
		t.Error("a new secret doesn't start as replaced by hand")
	}
	if body := post(p+"/generate", 409, "action", "use"); !strings.Contains(body, "replaced by hand") {
		t.Error("generated without being allowed")
	}
	post(p+"/can-generate", 303, "allow", "yes")
	first, _ := e.secrets.Reveal(ctx, 1)
	post(p+"/generate", 303, "action", "hold", "kind", "alphanumeric")
	page = get(p)
	held, err := e.secrets.RevealHeld(ctx, 1)
	if err != nil || !strings.Contains(page, "A new value is waiting") || strings.Contains(page, string(held)) {
		t.Errorf("held value on the page: %v", err)
	}
	if got := get(p + "/held/value"); !strings.Contains(got, string(held)) {
		t.Errorf("show held = %s", got)
	}
	post(p+"/generate", 409, "action", "hold")
	post(p+"/generate", 409, "action", "else")
	if strings.Contains(page, `name="size" value="32"`) {
		t.Error("the normal size is filled in")
	}
	post(p+"/held/use", 303)
	page = get(p)
	if !strings.Contains(page, "mark the change as done") || !strings.Contains(page, "days after you mark the change as done") || strings.Contains(page, string(first)) {
		t.Error("the page doesn't say the change is waiting for done")
	}
	if !strings.Contains(get("/secrets"), "change not marked done") {
		t.Error("the list doesn't say so")
	}
	old, _ := e.secrets.OldValues(ctx, 1)
	o := fmt.Sprintf("%s/old/%d", p, old[0].ID)
	if got := get(o + "/value"); !strings.Contains(got, string(first)) {
		t.Errorf("show old = %s", got)
	}
	post(p+"/done", 303)
	post(p+"/done", 409)
	post(o+"/restore", 303)
	if v, _ := e.secrets.Reveal(ctx, 1); string(v) != string(first) {
		t.Error("not restored")
	}
	old, _ = e.secrets.OldValues(ctx, 1)
	post(fmt.Sprintf("%s/old/%d/delete", p, old[0].ID), 303)
	post(o+"/delete", 409)
	post(p+"/generate", 303, "action", "hold")
	post(p+"/held/cancel", 303)
	post(p+"/held/cancel", 409)

	// Key pairs: the public half points at the private one.
	if page := get("/secrets/4"); !strings.Contains(page, "The public half") || strings.Contains(page, `action="/secrets/4/update"`) {
		t.Error("the public half offers to be changed")
	}
	if body := post("/secrets/3/update", 409, "value", "junk"); !strings.Contains(body, "expected an OpenSSH private key") {
		t.Error("a broken key was accepted")
	}
	if page := get("/secrets/3"); !strings.Contains(page, "Delete key and the other half of its key pair, key_pub?") {
		t.Error("deleting doesn't name both halves")
	}
	post("/secrets/3/delete", 303)
	if all, _ := e.secrets.List(ctx); len(all) != 4 {
		t.Errorf("%d secrets left, want 4", len(all))
	}
}
