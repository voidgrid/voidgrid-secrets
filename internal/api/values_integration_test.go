package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/voidgrid/voidgrid-secrets/internal/audit"
)

type generated struct {
	ID           int64  `json:"id"`
	Value        string `json:"value"`
	CanGenerate  bool   `json:"can_generate"`
	AwaitingDone bool   `json:"awaiting_done"`
	HeldAt       string `json:"held_at"`
	KeyPair      struct {
		PublicID int64 `json:"public_id"`
	} `json:"key_pair"`
}

func TestGenerateOverAPI(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	owner := ownerCookie(t, e)
	do := func(method, path, body, token string, want int) generated {
		t.Helper()
		rec := bearerRequest(t, e, method, path, body, token)
		if token == "" {
			rec = doJSON(t, e.handler, method, path, body, owner)
		}
		var g generated
		if rec.Code != want {
			t.Errorf("%s %s %s = %d, want %d: %s", method, path, body, rec.Code, want, rec.Body)
		} else if rec.Code < 300 && rec.Body.Len() > 0 {
			if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
				t.Fatal(err)
			}
		}
		return g
	}

	// A provisioning token makes the value without getting to see it.
	prov, _, err := e.tokens.CreateWith(ctx, "loader", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	g := do("POST", "/api/v1/secrets", `{"name":"db","generate":{"kind":"hex"}}`, prov, 200)
	if g.ID == 0 || g.Value != "" || g.CanGenerate || g.AwaitingDone {
		t.Errorf("created by a provisioning token: %+v", g)
	}
	if v, err := e.secrets.Reveal(ctx, g.ID); err != nil || len(v) != 64 {
		t.Errorf("value = %d characters, %v", len(v), err)
	}
	if o := do("POST", "/api/v1/secrets", `{"name":"mine","generate":{}}`, "", 200); len(o.Value) != 32 {
		t.Errorf("created by the owner: %+v", o)
	}
	for _, body := range []string{
		`{"name":"n"}`, `{"name":"n","value":"v","generate":{"kind":"hex"}}`, `{"name":"n","generate":{"kind":"hex","size":9}}`,
		`{"name":"n","generate":{"kind":"rot13"}}`, `{"name":"n","value":"junk","generate":{"kind":"ssh"}}`,
	} {
		do("POST", "/api/v1/secrets", body, prov, 422)
	}

	reader, rt, _ := e.tokens.Create(ctx, "reader", nil)
	writer, wt, _ := e.tokens.Create(ctx, "writer", nil)
	for id, perm := range map[int64]string{rt.ID: "read", wt.ID: "write"} {
		if err := e.tokens.AddGrant(ctx, id, g.ID, perm, ""); err != nil {
			t.Fatal(err)
		}
	}
	base := fmt.Sprintf("/api/v1/secrets/%d", g.ID)
	allow := `{"can_generate":true}`
	do("POST", base+"/generate", `{}`, writer, 409) // still replaced by hand
	for _, token := range []string{prov, reader, writer} {
		do("PUT", base+"/can-generate", allow, token, 403)
	}
	do("PUT", base+"/can-generate", allow, "", 200)
	do("POST", base+"/generate", `{}`, reader, 403)
	do("POST", base+"/generate", `{}`, prov, 403)

	current, _ := e.secrets.Reveal(ctx, g.ID)
	held := do("POST", base+"/generate", `{"hold":true}`, writer, 200)
	if len(held.Value) != 64 || held.HeldAt == "" || held.Value == string(current) {
		t.Errorf("held = %+v", held)
	}
	if v, _ := e.secrets.Reveal(ctx, g.ID); string(v) != string(current) {
		t.Error("holding changed the current value")
	}
	do("POST", base+"/generate", `{"hold":true}`, writer, 409)
	do("POST", base+"/held/use", "", reader, 403)
	used := do("POST", base+"/held/use", "", writer, 200)
	if v, _ := e.secrets.Reveal(ctx, g.ID); string(v) != held.Value || !used.AwaitingDone {
		t.Error("the held value isn't in use")
	}
	do("POST", base+"/held/use", "", writer, 404)

	// Everything about old values is for the owner.
	rec := doJSON(t, e.handler, "GET", base+"/old", "", owner)
	var list struct{ Old []struct{ ID int64 } }
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Old) != 1 || strings.Contains(rec.Body.String(), string(current)) {
		t.Fatalf("old = %s, %v", rec.Body, err)
	}
	oldPath := fmt.Sprintf("%s/old/%d", base, list.Old[0].ID)
	for _, r := range [][2]string{
		{"GET", base + "/old"}, {"GET", oldPath}, {"POST", oldPath + "/restore"}, {"DELETE", oldPath},
		{"POST", base + "/done"}, {"GET", base + "/held"}, {"DELETE", base + "/held"},
	} {
		for _, token := range []string{prov, reader, writer} {
			do(r[0], r[1], "", token, 403)
		}
	}
	if o := do("GET", oldPath, "", "", 200); o.Value != string(current) {
		t.Errorf("old value = %q", o.Value)
	}
	do("POST", base+"/done", "", "", 200)
	do("POST", base+"/done", "", "", 409)
	do("POST", oldPath+"/restore", "", "", 200)
	do("DELETE", oldPath, "", "", 404)

	pair := do("POST", "/api/v1/secrets", `{"name":"wg","generate":{"kind":"wireguard"}}`, "", 200)
	do("PUT", fmt.Sprintf("/api/v1/secrets/%d", pair.KeyPair.PublicID), `{"value":"x"}`, "", 409)
	do("PUT", fmt.Sprintf("/api/v1/secrets/%d", pair.ID), `{"value":"x"}`, "", 422)

	// Each step is in the audit log, no value is.
	rows, err := e.db.SQL().Query(`SELECT action, metadata FROM audit_log`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	seen := map[string]bool{}
	for rows.Next() {
		var action, meta string
		if err := rows.Scan(&action, &meta); err != nil {
			t.Fatal(err)
		}
		seen[action] = true
		for _, v := range []string{held.Value, string(current), pair.Value} {
			if strings.Contains(meta, v) {
				t.Errorf("%s has a value in its details", action)
			}
		}
	}
	for _, a := range []string{audit.SecretGenerate, audit.SecretGenerateSet, audit.SecretUseHeld, audit.SecretDone, audit.SecretRestore, audit.SecretReveal} {
		if !seen[a] {
			t.Errorf("no %s entry", a)
		}
	}
}

func TestEnvRecordsWhoHasTheCurrentValue(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	s, err := e.secrets.Create(ctx, "s", []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	plain, mt, _ := e.tokens.Create(ctx, "app", nil)
	if err := e.tokens.AddGrant(ctx, mt.ID, s.ID, "read", ""); err != nil {
		t.Fatal(err)
	}
	has := func() bool {
		a, err := e.tokens.AccessTo(ctx, s.ID)
		if err != nil || len(a) != 1 {
			t.Fatalf("%v, %v", a, err)
		}
		return a[0].FetchedAt != nil
	}
	if has() {
		t.Error("before any fetch")
	}
	for _, path := range []string{"/api/v1/env", fmt.Sprintf("/api/v1/secrets/%d", s.ID)} {
		if rec := bearerRequest(t, e, "GET", path, "", plain); rec.Code != 200 || !has() {
			t.Errorf("%s: %d, recorded %v", path, rec.Code, has())
		}
		if _, err := e.secrets.Update(ctx, s.ID, []byte("next "+path)); err != nil || has() {
			t.Errorf("after a change: recorded %v, %v", has(), err)
		}
	}
}
