package web_test

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
)

// addSection is the "add to a token" part of a secret's page, apart from
// the list of tokens that already have access.
func addSection(page string) string {
	start := strings.Index(page, "<h2>add to a token</h2>")
	end := strings.Index(page, "<h2>rename</h2>")
	if start < 0 || end < start {
		return page
	}
	return page[start:end]
}

func idStr(n int64) string { return strconv.FormatInt(n, 10) }

func TestWebTokenScreensAddEditRemove(t *testing.T) {
	e := newEnv(t)
	completeSetupDirect(t, e)
	cookie := ownerSession(t, e)
	ctx := context.Background()
	a, _ := e.secrets.Create(ctx, "tmdb", []byte("v"))
	b, _ := e.secrets.Create(ctx, "seerr", []byte("v"))
	c, _ := e.secrets.Create(ctx, "other", []byte("v"))
	_, mt, err := e.tokens.Create(ctx, "svc", nil)
	if err != nil {
		t.Fatal(err)
	}
	g, err := e.groups.Create(ctx, "arr")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.groups.SetMembers(ctx, g.ID, []int64{a.ID, b.ID}); err != nil {
		t.Fatal(err)
	}
	base := "/tokens/" + idStr(mt.ID)
	box := func(id int64) string { return `name="secret" value="` + idStr(id) + `"` }
	body := func(path string) string { return get(t, e, path, cookie).Body.String() }
	grantsByID := func() map[int64]string {
		grants, err := e.tokens.ListGrants(ctx, mt.ID)
		if err != nil {
			t.Fatal(err)
		}
		m := map[int64]string{}
		for _, gr := range grants {
			m[gr.SecretID] = gr.Permission + "/" + gr.EnvName
		}
		return m
	}

	// The add screen offers every secret and group while there are no grants.
	page := body(base + "/add")
	for _, want := range []string{`data-group-members="` + idStr(a.ID) + "," + idStr(b.ID) + `"`, "arr (2 to add)", box(c.ID), `placeholder="TMDB"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("add screen lacks %q:\n%s", want, page)
		}
	}

	// Signed out: refused, nothing changes.
	form := url.Values{"secret": {idStr(a.ID)}}
	for _, p := range []string{base + "/add", base + "/remove", base + "/grants", base + "/delete"} {
		if rec := doForm(t, e.handler, p, form, nil); rec.Header().Get("Location") != "/login" {
			t.Fatalf("signed-out %s: %d to %q", p, rec.Code, rec.Header().Get("Location"))
		}
	}
	if len(grantsByID()) != 0 {
		t.Fatal("a signed-out request changed grants")
	}

	if rec := doForm(t, e.handler, base+"/add", url.Values{}, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("adding nothing: %d", rec.Code)
	}
	form = url.Values{"secret": {idStr(a.ID)}, "env_" + idStr(a.ID): {"TMDB_API_KEY"}}
	if rec := doForm(t, e.handler, base+"/add", form, cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("add: %d %s", rec.Code, rec.Body.String())
	}

	// The token page lists only what's granted; the add screen only the rest.
	page = body(base)
	if !strings.Contains(page, "tmdb") || strings.Contains(page, "seerr") || strings.Contains(page, "other") {
		t.Fatalf("token page should list only the granted secret:\n%s", page)
	}
	page = body(base + "/add")
	if strings.Contains(page, box(a.ID)) || !strings.Contains(page, box(b.ID)) || !strings.Contains(page, "arr (1 to add)") {
		t.Fatalf("add screen should leave out the granted secret:\n%s", page)
	}

	// A clashing name is refused and keeps what was ticked.
	clash := url.Values{"secret": {idStr(b.ID)}, "env_" + idStr(b.ID): {"TMDB_API_KEY"}}
	rec := doForm(t, e.handler, base+"/add", clash, cookie)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "nothing was saved") || !strings.Contains(rec.Body.String(), `data-secret="`+idStr(b.ID)+`" checked`) {
		t.Fatalf("clash: %d %s", rec.Code, rec.Body.String())
	}
	if len(grantsByID()) != 1 {
		t.Fatal("a refused add changed grants")
	}
	form = url.Values{"secret": {idStr(b.ID)}, "perm_" + idStr(b.ID): {"write"}}
	if rec := doForm(t, e.handler, base+"/add", form, cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("second add: %d", rec.Code)
	}
	if got := grantsByID(); got[a.ID] != "read/TMDB_API_KEY" || got[b.ID] != "write/" || len(got) != 2 {
		t.Fatalf("grants = %v", got)
	}

	// Saving the token page edits existing grants but can't add one.
	form = url.Values{"perm_" + idStr(a.ID): {"write"}, "env_" + idStr(a.ID): {""}, "secret": {idStr(c.ID)}, "perm_" + idStr(c.ID): {"read"}}
	if rec := doForm(t, e.handler, base+"/grants", form, cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("edit: %d %s", rec.Code, rec.Body.String())
	}
	if got := grantsByID(); got[a.ID] != "write/" || got[b.ID] != "write/" || len(got) != 2 {
		t.Fatalf("grants after edit = %v", got)
	}
	if rec := doForm(t, e.handler, base+"/grants", url.Values{"env_" + idStr(a.ID): {"lower"}}, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad env name: %d", rec.Code)
	}

	// The removal screen warns, and removes only what's ticked.
	if page := body(base + "/remove"); !strings.Contains(page, "WARNING") || !strings.Contains(page, box(a.ID)) || strings.Contains(page, box(c.ID)) {
		t.Fatalf("remove screen:\n%s", page)
	}
	if rec := doForm(t, e.handler, base+"/remove", url.Values{}, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("removing nothing: %d", rec.Code)
	}
	if rec := doForm(t, e.handler, base+"/remove", url.Values{"secret": {idStr(a.ID), idStr(c.ID)}}, cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("remove: %d", rec.Code)
	}
	if got := grantsByID(); got[b.ID] != "write/" || len(got) != 1 {
		t.Fatalf("grants after removal = %v", got)
	}
	entries, err := e.audit.List(ctx, storage.AuditFilter{Action: audit.TokenGrantsSet, Limit: 10})
	if err != nil || len(entries) != 4 {
		t.Fatalf("audit entries = %d (%v), want 4 (two adds, an edit, a removal)", len(entries), err)
	}

	// A revoked token's access is read-only.
	if err := e.tokens.Revoke(ctx, mt.ID); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{base + "/add", base + "/remove", base + "/grants"} {
		if rec := doForm(t, e.handler, p, url.Values{"secret": {idStr(b.ID)}}, cookie); rec.Code != http.StatusConflict {
			t.Fatalf("revoked token, %s: %d", p, rec.Code)
		}
	}
	if page := body(base); strings.Contains(page, "add secrets") || strings.Contains(page, "<select") || !strings.Contains(page, "seerr") {
		t.Fatalf("revoked token page should be read-only:\n%s", page)
	}
}

func TestWebTokenCreateShowsValueOnceAndExpiry(t *testing.T) {
	e := newEnv(t)
	completeSetupDirect(t, e)
	cookie := ownerSession(t, e)
	ctx := context.Background()

	rec := doForm(t, e.handler, "/tokens", url.Values{"description": {"forever"}}, cookie)
	if rec.Code != http.StatusSeeOther || !strings.HasSuffix(rec.Header().Get("Location"), "/created") {
		t.Fatalf("create: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	created := rec.Header().Get("Location")
	first := get(t, e, created, cookie).Body.String()
	if !strings.Contains(first, `id="new-token"`) || !strings.Contains(first, `data-copy="new-token"`) || !strings.Contains(first, "expires: never") {
		t.Fatalf("first showing:\n%s", first)
	}
	second := get(t, e, created, cookie).Body.String()
	if strings.Contains(second, `id="new-token"`) || !strings.Contains(second, "already displayed") {
		t.Fatalf("second showing must not have the value:\n%s", second)
	}

	day := time.Now().UTC().AddDate(0, 0, 30).Format("2006-01-02")
	if rec := doForm(t, e.handler, "/tokens", url.Values{"description": {"dated"}, "expires": {day}}, cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("create with expiry: %d", rec.Code)
	}
	for _, bad := range []string{"2000-01-01", "soon"} {
		if rec := doForm(t, e.handler, "/tokens", url.Values{"expires": {bad}}, cookie); rec.Code != http.StatusBadRequest {
			t.Fatalf("expiry %q: %d", bad, rec.Code)
		}
	}
	tokens, _ := e.tokens.List(ctx)
	if len(tokens) != 2 {
		t.Fatalf("tokens = %d, want 2", len(tokens))
	}
	for _, mt := range tokens {
		switch {
		case mt.Description == "forever" && mt.ExpiresAt != nil:
			t.Fatalf("default should never expire, got %v", mt.ExpiresAt)
		case mt.Description == "dated" && (mt.ExpiresAt == nil || mt.ExpiresAt.Format("2006-01-02 15:04:05") != day+" 23:59:59"):
			t.Fatalf("dated expiry = %v", mt.ExpiresAt)
		}
	}
}

func settingsForm(zone, days, hours, perm string) url.Values {
	return url.Values{"time_zone": {zone}, "audit_retention_days": {days}, "session_hours": {hours}, "default_permission": {perm}}
}

func TestWebSettings(t *testing.T) {
	e := newEnv(t)
	completeSetupDirect(t, e)
	cookie := ownerSession(t, e)
	ctx := context.Background()
	body := func(p string) string { return get(t, e, p, cookie).Body.String() }

	for _, want := range []string{`<option value="UTC" selected>`, `<option value="14" selected>`, `<option value="24" selected>`, `<option value="read" selected>`} {
		if page := body("/settings"); !strings.Contains(page, want) {
			t.Fatalf("default %q missing:\n%s", want, page)
		}
	}
	form := settingsForm("Asia/Tokyo", "30", "1", "write")
	if rec := doForm(t, e.handler, "/settings", form, nil); rec.Header().Get("Location") != "/login" {
		t.Fatalf("signed-out change: %d", rec.Code)
	}
	for _, bad := range []url.Values{
		settingsForm("Nowhere/Town", "30", "1", "write"), settingsForm("UTC", "0", "1", "write"),
		settingsForm("UTC", "30", "9999", "write"), settingsForm("UTC", "30", "1", "admin"),
	} {
		if rec := doForm(t, e.handler, "/settings", bad, cookie); rec.Code != http.StatusBadRequest {
			t.Fatalf("%v: %d", bad, rec.Code)
		}
	}
	if rec := doForm(t, e.handler, "/settings", form, cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("save: %d %s", rec.Code, rec.Body.String())
	}

	// The default permission is preselected.
	s, _ := e.secrets.Create(ctx, "db-password", []byte("v"))
	day := time.Now().UTC().AddDate(0, 0, 30).Format("2006-01-02")
	if rec := doForm(t, e.handler, "/tokens", url.Values{"expires": {day}}, cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("create: %d", rec.Code)
	}
	tokens, _ := e.tokens.List(ctx)
	// Tokyo is UTC+9 all year.
	if len(tokens) != 1 || tokens[0].ExpiresAt.UTC().Format("2006-01-02 15:04:05") != day+" 14:59:59" {
		t.Fatalf("expiry = %+v", tokens)
	}
	tokenPage := "/tokens/" + idStr(tokens[0].ID)
	for _, p := range []string{tokenPage + "/add", "/secrets/" + idStr(s.ID), "/secrets/new"} {
		if page := body(p); !strings.Contains(page, `<option value="write" selected>`) {
			t.Fatalf("%s should preselect write:\n%s", p, page)
		}
	}
	// Times are shown in the chosen zone.
	for _, p := range []string{"/tokens", tokenPage} {
		if page := body(p); !strings.Contains(page, day+" 23:59 JST") {
			t.Fatalf("%s should show the expiry in Tokyo time:\n%s", p, page)
		}
	}
	for _, p := range []string{"/tokens", "/secrets", "/secrets/" + idStr(s.ID), "/audit"} {
		if page := body(p); !strings.Contains(page, " JST") || strings.Contains(page, " UTC") {
			t.Fatalf("%s should show times in Tokyo time:\n%s", p, page)
		}
	}
	if page := body("/audit"); !strings.Contains(page, "kept for 30 days") {
		t.Fatalf("audit page retention:\n%s", page)
	}

	// New sign-ins last as long as chosen.
	_, expires, err := e.sessions.Create(ctx, 1, 0)
	if err != nil || time.Until(expires) > time.Hour || time.Until(expires) < 59*time.Minute {
		t.Fatalf("session expiry = %v (%v), want in about an hour", expires, err)
	}

	// Shortening retention asks first, and changes nothing until confirmed.
	shorter := settingsForm("Asia/Tokyo", "7", "1", "write")
	rec := doForm(t, e.handler, "/settings", shorter, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "WARNING") {
		t.Fatalf("shorten without confirm: %d %s", rec.Code, rec.Body.String())
	}
	if page := body("/settings"); !strings.Contains(page, `<option value="30" selected>`) {
		t.Fatal("retention changed without confirmation")
	}
	shorter.Set("confirm", "yes")
	if rec := doForm(t, e.handler, "/settings", shorter, cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("confirmed: %d", rec.Code)
	}
	if page := body("/settings"); !strings.Contains(page, `<option value="7" selected>`) {
		t.Fatalf("retention not saved:\n%s", page)
	}
}

func TestWebTokenDeleteOnlyWhenDead(t *testing.T) {
	e := newEnv(t)
	completeSetupDirect(t, e)
	cookie := ownerSession(t, e)
	ctx := context.Background()
	s, _ := e.secrets.Create(ctx, "db-password", []byte("v"))
	_, live, _ := e.tokens.Create(ctx, "live", nil)
	past := time.Now().Add(-time.Hour)
	_, expired, _ := e.tokens.Create(ctx, "expired", &past)
	if err := e.tokens.AddGrant(ctx, live.ID, s.ID, "read", ""); err != nil {
		t.Fatal(err)
	}
	path := "/tokens/" + idStr(live.ID) + "/delete"

	if rec := doForm(t, e.handler, path, url.Values{}, cookie); rec.Code != http.StatusConflict {
		t.Fatalf("deleting an active token: %d", rec.Code)
	}
	if err := e.tokens.Revoke(ctx, live.ID); err != nil {
		t.Fatal(err)
	}
	if body := get(t, e, path, cookie).Body.String(); !strings.Contains(body, "access to 1 secret(s)") {
		t.Fatalf("confirm screen:\n%s", body)
	}
	for _, p := range []string{path, "/tokens/" + idStr(expired.ID) + "/delete"} {
		if rec := doForm(t, e.handler, p, url.Values{}, cookie); rec.Code != http.StatusSeeOther {
			t.Fatalf("delete %s: %d %s", p, rec.Code, rec.Body.String())
		}
	}
	if tokens, _ := e.tokens.List(ctx); len(tokens) != 0 {
		t.Fatalf("tokens left = %+v", tokens)
	}
	if grants, _ := e.tokens.ListGrants(ctx, live.ID); len(grants) != 0 {
		t.Fatalf("grants left = %+v", grants)
	}
	if _, err := e.secrets.Get(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	entries, _ := e.audit.List(ctx, storage.AuditFilter{Action: audit.TokenDelete, Limit: 10})
	if len(entries) != 2 {
		t.Fatalf("delete audit entries = %d, want 2", len(entries))
	}
}

func TestWebGroupsPages(t *testing.T) {
	e := newEnv(t)
	completeSetupDirect(t, e)
	cookie := ownerSession(t, e)
	ctx := context.Background()
	a, _ := e.secrets.Create(ctx, "a", []byte("v"))
	b, _ := e.secrets.Create(ctx, "b", []byte("v"))
	_, mt, _ := e.tokens.Create(ctx, "svc", nil)
	if err := e.tokens.AddGrant(ctx, mt.ID, a.ID, "read", ""); err != nil {
		t.Fatal(err)
	}

	if rec := get(t, e, "/groups", nil); rec.Header().Get("Location") != "/login" {
		t.Fatalf("signed-out groups page: %d", rec.Code)
	}
	rec := doForm(t, e.handler, "/groups", url.Values{"name": {"arr"}}, cookie)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	groups, _ := e.groups.List(ctx)
	if len(groups) != 1 {
		t.Fatalf("groups = %+v", groups)
	}
	gid := idStr(groups[0].ID)
	if rec := doForm(t, e.handler, "/groups", url.Values{"name": {"ARR"}}, cookie); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate: %d", rec.Code)
	}
	if rec := doForm(t, e.handler, "/groups", url.Values{"name": {"  "}}, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("blank: %d", rec.Code)
	}

	if rec := doForm(t, e.handler, "/groups/"+gid+"/members", url.Values{"secret": {idStr(a.ID), idStr(b.ID)}}, cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("members: %d", rec.Code)
	}
	if g, _ := e.groups.Get(ctx, groups[0].ID); len(g.SecretIDs) != 2 {
		t.Fatalf("members = %v", g.SecretIDs)
	}
	if rec := doForm(t, e.handler, "/groups/"+gid+"/members", url.Values{"secret": {"9999"}}, cookie); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown secret: %d", rec.Code)
	}
	if body := get(t, e, "/groups/"+gid, cookie).Body.String(); !strings.Contains(body, `value="`+idStr(a.ID)+`" checked`) {
		t.Fatalf("group page doesn't show members: %s", body)
	}
	if rec := doForm(t, e.handler, "/groups/"+gid+"/rename", url.Values{"name": {"media"}}, cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("rename: %d", rec.Code)
	}

	// Deleting a group touches no secret and no grant.
	if rec := doForm(t, e.handler, "/groups/"+gid+"/delete", url.Values{}, cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec := get(t, e, "/groups/"+gid, cookie); rec.Code != http.StatusNotFound {
		t.Fatalf("deleted group page: %d", rec.Code)
	}
	if _, err := e.secrets.Get(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if g, _ := e.tokens.ListGrants(ctx, mt.ID); len(g) != 1 {
		t.Fatalf("deleting a group changed grants: %+v", g)
	}
}

func TestWebSecretPageAddsItToATokenOnlyOnce(t *testing.T) {
	e := newEnv(t)
	completeSetupDirect(t, e)
	cookie := ownerSession(t, e)
	ctx := context.Background()
	s, _ := e.secrets.Create(ctx, "db-password", []byte("v"))
	_, free, _ := e.tokens.Create(ctx, "free-one", nil)
	_, granted, _ := e.tokens.Create(ctx, "has-it", nil)
	_, revoked, _ := e.tokens.Create(ctx, "revoked-one", nil)
	if err := e.tokens.AddGrant(ctx, granted.ID, s.ID, "read", ""); err != nil {
		t.Fatal(err)
	}
	if err := e.tokens.Revoke(ctx, revoked.ID); err != nil {
		t.Fatal(err)
	}
	path := "/secrets/" + idStr(s.ID)

	page := addSection(get(t, e, path, cookie).Body.String())
	if !strings.Contains(page, "free-one") || strings.Contains(page, "has-it") || strings.Contains(page, "revoked-one") {
		t.Fatalf("dropdown should list only the free token:\n%s", page)
	}
	if !strings.Contains(page, `placeholder="DB_PASSWORD"`) {
		t.Fatalf("derived name not shown")
	}

	form := url.Values{"token_id": {idStr(free.ID)}, "permission": {"write"}, "env_name": {"DB_PASS"}}
	if rec := doForm(t, e.handler, path+"/grants", form, nil); rec.Header().Get("Location") != "/login" {
		t.Fatalf("signed-out add: %d", rec.Code)
	}
	if rec := doForm(t, e.handler, path+"/grants", form, cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("add: %d %s", rec.Code, rec.Body.String())
	}
	grants, _ := e.tokens.ListGrants(ctx, free.ID)
	if len(grants) != 1 || grants[0].Permission != "write" || grants[0].EnvName != "DB_PASS" {
		t.Fatalf("grants = %+v", grants)
	}
	if page := addSection(get(t, e, path, cookie).Body.String()); strings.Contains(page, "free-one") || !strings.Contains(page, "already has this secret") {
		t.Fatalf("token should be gone from the dropdown after adding:\n%s", page)
	}

	// A bad name is refused and nothing is added.
	_, second, _ := e.tokens.Create(ctx, "second", nil)
	bad := url.Values{"token_id": {idStr(second.ID)}, "permission": {"read"}, "env_name": {"lower"}}
	if rec := doForm(t, e.handler, path+"/grants", bad, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad env name: %d", rec.Code)
	}
	if g, _ := e.tokens.ListGrants(ctx, second.ID); len(g) != 0 {
		t.Fatalf("a refused add created a grant: %+v", g)
	}
	entries, _ := e.audit.List(ctx, storage.AuditFilter{Action: audit.TokenGrant, Limit: 10})
	if len(entries) != 1 {
		t.Fatalf("grant audit entries = %d, want 1", len(entries))
	}
}

func TestWebNewSecretGroupsAndAddAnother(t *testing.T) {
	e := newEnv(t)
	completeSetupDirect(t, e)
	cookie := ownerSession(t, e)
	ctx := context.Background()
	arr, err := e.groups.Create(ctx, "arr")
	if err != nil {
		t.Fatal(err)
	}

	if rec := get(t, e, "/secrets/new", cookie); !strings.Contains(rec.Body.String(), `name="group" value="`+idStr(arr.ID)+`"`) || !strings.Contains(rec.Body.String(), `value="another"`) {
		t.Fatalf("form lacks the group box or the add-another button: %s", rec.Body.String())
	}

	// Save and add another: stays on the form, flashes, keeps the tick.
	rec := doForm(t, e.handler, "/secrets/new", url.Values{
		"name": {"one"}, "value": {"v"}, "group": {idStr(arr.ID)}, "action": {"another"},
	}, cookie)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "created one") || !strings.Contains(body, `value="`+idStr(arr.ID)+`" checked`) {
		t.Fatalf("add another: status=%d body=%s", rec.Code, body)
	}

	// Save with a new group, plus the ticked one: back to the list.
	rec = doForm(t, e.handler, "/secrets/new", url.Values{
		"name": {"two"}, "value": {"v"}, "group": {idStr(arr.ID)}, "new_group": {" fresh "}, "action": {"save"},
	}, cookie)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/secrets" {
		t.Fatalf("save: status=%d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	groups, _ := e.groups.List(ctx)
	byName := map[string]int{}
	for _, g := range groups {
		byName[g.Name] = len(g.SecretIDs)
	}
	if byName["arr"] != 2 || byName["fresh"] != 1 {
		t.Fatalf("members by group = %v, want arr=2 fresh=1", byName)
	}

	// A new group named like an existing one (any case) reuses it.
	doForm(t, e.handler, "/secrets/new", url.Values{"name": {"three"}, "value": {"v"}, "new_group": {"ARR"}}, cookie)
	if got, _ := e.groups.Get(ctx, arr.ID); len(got.SecretIDs) != 3 {
		t.Fatalf("arr members = %v, want 3", got.SecretIDs)
	}

	// A duplicate name is still refused and adds nothing.
	rec = doForm(t, e.handler, "/secrets/new", url.Values{"name": {"one"}, "value": {"v"}, "group": {idStr(arr.ID)}}, cookie)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "already exists") {
		t.Fatalf("duplicate: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// An invalid new-group name keeps the secret and says so.
	rec = doForm(t, e.handler, "/secrets/new", url.Values{"name": {"four"}, "value": {"v"}, "new_group": {strings.Repeat("x", 65)}}, cookie)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "four was created") {
		t.Fatalf("invalid group: status=%d body=%s", rec.Code, rec.Body.String())
	}
	all, _ := e.secrets.List(ctx)
	found := false
	for _, s := range all {
		found = found || s.Name == "four"
	}
	if !found {
		t.Fatal("secret four should exist")
	}
}

func TestWebNewSecretGrantsTokens(t *testing.T) {
	e := newEnv(t)
	completeSetupDirect(t, e)
	cookie := ownerSession(t, e)
	ctx := context.Background()
	_, one, _ := e.tokens.Create(ctx, "svc-one", nil)
	_, two, _ := e.tokens.Create(ctx, "svc-two", nil)
	_, gone, _ := e.tokens.Create(ctx, "revoked-svc", nil)
	if err := e.tokens.Revoke(ctx, gone.ID); err != nil {
		t.Fatal(err)
	}

	page := get(t, e, "/secrets/new", cookie).Body.String()
	if !strings.Contains(page, `name="token" value="`+idStr(one.ID)+`"`) || !strings.Contains(page, `name="permission"`) || strings.Contains(page, "revoked-svc") {
		t.Fatalf("form should list only usable tokens:\n%s", page)
	}

	// Two tokens at once, read by default.
	rec := doForm(t, e.handler, "/secrets/new", url.Values{
		"name": {"db-password"}, "value": {"v"}, "token": {idStr(one.ID), idStr(two.ID)},
	}, cookie)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/secrets" {
		t.Fatalf("save: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	for _, tok := range []int64{one.ID, two.ID} {
		grants, _ := e.tokens.ListGrants(ctx, tok)
		if len(grants) != 1 || grants[0].Permission != "read" || grants[0].SecretName != "db-password" {
			t.Fatalf("token %d grants = %+v", tok, grants)
		}
	}

	// Write permission; add another resets the grant ticks.
	rec = doForm(t, e.handler, "/secrets/new", url.Values{
		"name": {"api-key"}, "value": {"v"}, "token": {idStr(one.ID)}, "permission": {"write"}, "action": {"another"},
	}, cookie)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `name="token" value="`+idStr(one.ID)+`" checked`) {
		t.Fatalf("add another: %d, grant ticks should be reset:\n%s", rec.Code, rec.Body.String())
	}
	grants, _ := e.tokens.ListGrants(ctx, one.ID)
	if len(grants) != 2 {
		t.Fatalf("grants = %+v", grants)
	}

	// A refused submit keeps the ticks.
	rec = doForm(t, e.handler, "/secrets/new", url.Values{
		"name": {"api-key"}, "value": {"v"}, "token": {idStr(two.ID)}, "permission": {"write"},
	}, cookie)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `value="`+idStr(two.ID)+`" checked`) || !strings.Contains(rec.Body.String(), `value="write" selected`) {
		t.Fatalf("duplicate name: %d\n%s", rec.Code, rec.Body.String())
	}

	if rec := doForm(t, e.handler, "/secrets/new", url.Values{"name": {"x"}, "value": {"v"}, "permission": {"admin"}}, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad permission: %d", rec.Code)
	}
}

func TestWebSecretPageShowsTokensWithAccessAndSearchBoxes(t *testing.T) {
	e := newEnv(t)
	completeSetupDirect(t, e)
	cookie := ownerSession(t, e)
	ctx := context.Background()
	s, _ := e.secrets.Create(ctx, "db-password", []byte("v"))
	_, a, _ := e.tokens.Create(ctx, "postgres", nil)
	_, b, _ := e.tokens.Create(ctx, "app", nil)
	if err := e.tokens.AddGrant(ctx, a.ID, s.ID, "write", "POSTGRES_PASSWORD"); err != nil {
		t.Fatal(err)
	}
	if err := e.tokens.AddGrant(ctx, b.ID, s.ID, "read", ""); err != nil {
		t.Fatal(err)
	}

	page := get(t, e, "/secrets/"+idStr(s.ID), cookie).Body.String()
	for _, want := range []string{"tokens with access", `href="/tokens/` + idStr(a.ID) + `"`, "#" + idStr(a.ID) + " postgres", "<code>POSTGRES_PASSWORD</code>", "<code>DB_PASSWORD</code> <span class=\"muted\">(derived)</span>"} {
		if !strings.Contains(page, want) {
			t.Fatalf("secret page lacks %q:\n%s", want, page)
		}
	}
	if err := e.tokens.Revoke(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	page = get(t, e, "/secrets/"+idStr(s.ID), cookie).Body.String()
	if strings.Contains(page, "POSTGRES_PASSWORD") || !strings.Contains(page, "DB_PASSWORD") {
		t.Fatalf("a revoked token should drop off the list:\n%s", page)
	}

	list := get(t, e, "/secrets", cookie).Body.String()
	if !strings.Contains(list, `data-filter="secrets-table"`) || !strings.Contains(list, `data-search="db-password"`) {
		t.Fatalf("secrets list lacks its search box:\n%s", list)
	}
	toks := get(t, e, "/tokens", cookie).Body.String()
	if !strings.Contains(toks, `data-filter="tokens-table"`) || !strings.Contains(toks, `data-search="`+idStr(b.ID)+` app"`) {
		t.Fatalf("tokens list lacks its search box:\n%s", toks)
	}
}
