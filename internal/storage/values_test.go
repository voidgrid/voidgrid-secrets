package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/generate"
	"github.com/voidgrid/voidgrid-secrets/internal/model"
)

type valuesTest struct {
	*testing.T
	db   *DB
	repo *SecretRepo
}

func newValuesTest(t *testing.T) valuesTest {
	db := upgraded(t)
	return valuesTest{t, db, NewSecretRepo(db, keyA)}
}

func (v valuesTest) must(s model.Secret, err error) model.Secret {
	v.Helper()
	if err != nil {
		v.Fatal(err)
	}
	return s
}

func (v valuesTest) value(id int64) string {
	v.Helper()
	b, err := v.repo.Reveal(context.Background(), id)
	if err != nil {
		v.Fatal(err)
	}
	return string(b)
}

// old returns the old values, the latest first, each with "+" if it is
// counting down to its deletion.
func (v valuesTest) old(id int64) string {
	v.Helper()
	ctx := context.Background()
	list, err := v.repo.OldValues(ctx, id)
	if err != nil {
		v.Fatal(err)
	}
	var out []string
	for _, o := range list {
		b, err := v.repo.RevealOld(ctx, id, o.ID)
		if err != nil {
			v.Fatal(err)
		}
		s := string(b)
		if o.DeleteAfter != nil {
			if d := time.Until(*o.DeleteAfter); d < 29*24*time.Hour || d > 31*24*time.Hour {
				v.Errorf("%s is deleted in %s", s, d)
			}
			s += "+"
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func (v valuesTest) wantOld(id int64, want string) {
	v.Helper()
	if got := v.old(id); got != want {
		v.Errorf("old values = %q, want %q", got, want)
	}
}

func TestChangesByHandKeepThreeOldValues(t *testing.T) {
	v, ctx := newValuesTest(t), context.Background()
	v.wantOld(1, "")
	for i := range 5 {
		v.must(v.repo.Update(ctx, 1, fmt.Appendf(nil, "v%d", i)))
	}
	v.wantOld(1, "v3+ v2+ v1+")
	s := v.must(v.repo.Update(ctx, 1, []byte("v4")))
	v.wantOld(1, "v3+ v2+ v1+") // the same value again is no change
	if s.AwaitingDone || s.CanGenerate {
		t.Errorf("a secret changed by hand = %+v", s)
	}

	// The empty secret an old version left behind can still be set.
	v.must(v.repo.Update(ctx, 2, []byte("now set")))
	v.wantOld(2, "")
	v.must(v.repo.Update(ctx, 2, []byte("again")))
	v.wantOld(2, "now set+")
}

func TestGenerateNeedsPermissionAndKeepsTheWorkingValue(t *testing.T) {
	v, ctx := newValuesTest(t), context.Background()
	use := GenerateOptions{}
	if _, err := v.repo.Generate(ctx, 1, use); !errors.Is(err, ErrGenerateOff) {
		t.Fatalf("generate on a manual secret: %v", err)
	}
	before := v.must(v.repo.Get(ctx, 1))
	s := v.must(v.repo.SetCanGenerate(ctx, 1, true))
	if !s.UpdatedAt.Equal(before.UpdatedAt) || s.ValueVersion != before.ValueVersion {
		t.Error("allowing generating looks like a new value to agents")
	}
	if _, err := v.repo.MarkDone(ctx, 1); !errors.Is(err, ErrNotAwaitingDone) {
		t.Errorf("done without a change: %v", err)
	}

	s = v.must(v.repo.Generate(ctx, 1, use))
	first := v.value(1)
	if len(first) != 32 || !s.AwaitingDone || s.ValueVersion != before.ValueVersion+1 {
		t.Errorf("generated %d characters, %+v", len(first), s)
	}
	v.wantOld(1, "value one")
	// However often it is generated again, the last working value stays.
	for range 5 {
		v.must(v.repo.Generate(ctx, 1, GenerateOptions{Spec: generate.Spec{Kind: generate.Hex, Size: 128}}))
	}
	if got := strings.Fields(strings.Replace(v.old(1), "value one", "ONE", 1)); len(got) != 3 || got[2] != "ONE" {
		t.Errorf("old values = %v", got)
	}
	if s = v.must(v.repo.Generate(ctx, 1, use)); s.GenKind != generate.Hex || len(v.value(1)) != 32 {
		t.Errorf("the last kind wasn't repeated: %+v", s)
	}

	done := v.must(v.repo.MarkDone(ctx, 1))
	if done.AwaitingDone || !done.UpdatedAt.Equal(s.UpdatedAt) || strings.Count(v.old(1), "+") != 3 {
		t.Errorf("after done: %+v, old %q", done, v.old(1))
	}
	if _, err := v.repo.Generate(ctx, 1, GenerateOptions{Spec: generate.Spec{Kind: "ssh"}}); !errors.Is(err, generate.ErrInvalidSpec) {
		t.Errorf("a key pair in one secret: %v", err)
	}
}

func TestChangeByHandSettlesAGeneratedOne(t *testing.T) {
	v, ctx := newValuesTest(t), context.Background()
	v.must(v.repo.SetCanGenerate(ctx, 1, true))
	v.must(v.repo.Generate(ctx, 1, GenerateOptions{}))
	generated := v.value(1)
	if s := v.must(v.repo.Update(ctx, 1, []byte("typed"))); s.AwaitingDone {
		t.Error("still waiting for done")
	}
	v.wantOld(1, generated+"+ value one+")
}

func TestHeldValue(t *testing.T) {
	v, ctx := newValuesTest(t), context.Background()
	for what, f := range map[string]func() (model.Secret, error){
		"use": func() (model.Secret, error) { return v.repo.UseHeld(ctx, 1, false) }, "cancel": func() (model.Secret, error) { return v.repo.CancelHeld(ctx, 1) },
	} {
		if _, err := f(); !errors.Is(err, ErrNoHeldValue) {
			t.Errorf("%s with nothing held: %v", what, err)
		}
	}
	before := v.must(v.repo.SetCanGenerate(ctx, 1, true))
	hold := GenerateOptions{Hold: true}
	s := v.must(v.repo.Generate(ctx, 1, hold))
	if s.HeldAt == nil || s.AwaitingDone || v.value(1) != "value one" || !s.UpdatedAt.Equal(before.UpdatedAt) || s.ValueVersion != before.ValueVersion {
		t.Fatalf("holding changed the current value: %+v", s)
	}
	v.wantOld(1, "")
	held, err := v.repo.RevealHeld(ctx, 1)
	if err != nil || len(held) != 32 {
		t.Fatalf("held = %q, %v", held, err)
	}
	for _, o := range []GenerateOptions{hold, {}} {
		if _, err := v.repo.Generate(ctx, 1, o); !errors.Is(err, ErrHeldExists) {
			t.Errorf("a held value was thrown away unasked: %v", err)
		}
	}
	hold.ReplaceHeld = true
	v.must(v.repo.Generate(ctx, 1, hold))
	again, _ := v.repo.RevealHeld(ctx, 1)
	if string(again) == string(held) {
		t.Error("the held value wasn't replaced")
	}

	v.must(v.repo.SetCanGenerate(ctx, 1, false))
	if _, err := v.repo.UseHeld(ctx, 1, true); !errors.Is(err, ErrGenerateOff) {
		t.Errorf("a token used a held value after generating was stopped: %v", err)
	}
	s = v.must(v.repo.UseHeld(ctx, 1, false))
	if v.value(1) != string(again) || s.HeldAt != nil || !s.AwaitingDone {
		t.Errorf("after use: %+v", s)
	}
	v.wantOld(1, "value one")

	v.must(v.repo.SetCanGenerate(ctx, 1, true))
	v.must(v.repo.Generate(ctx, 1, hold))
	if s := v.must(v.repo.CancelHeld(ctx, 1)); s.HeldAt != nil || v.value(1) != string(again) {
		t.Errorf("after cancel: %+v", s)
	}
}

func TestRestoreAndDeleteOldValues(t *testing.T) {
	v, ctx := newValuesTest(t), context.Background()
	v.must(v.repo.Update(ctx, 1, []byte("two")))
	v.must(v.repo.Update(ctx, 1, []byte("three")))
	list, _ := v.repo.OldValues(ctx, 1)
	oldest := list[1].ID
	// An old value is only reachable through its own secret.
	if _, err := v.repo.RevealOld(ctx, 2, oldest); !errors.Is(err, ErrNoOldValue) {
		t.Errorf("another secret's old value: %v", err)
	}
	if _, err := v.repo.RestoreOld(ctx, 2, oldest); !errors.Is(err, ErrNoOldValue) {
		t.Errorf("restored another secret's old value: %v", err)
	}
	s := v.must(v.repo.RestoreOld(ctx, 1, oldest))
	if v.value(1) != "value one" || s.ValueVersion != 4 {
		t.Errorf("after restore: %q, %+v", v.value(1), s)
	}
	v.wantOld(1, "three+ two+")
	list, _ = v.repo.OldValues(ctx, 1)
	v.must(v.repo.DeleteOld(ctx, 1, list[0].ID))
	v.wantOld(1, "two+")
	if _, err := v.repo.DeleteOld(ctx, 1, list[0].ID); !errors.Is(err, ErrNoOldValue) {
		t.Errorf("deleted twice: %v", err)
	}
}

func TestExpiredOldValuesAreGone(t *testing.T) {
	v, ctx := newValuesTest(t), context.Background()
	v.must(v.repo.Update(ctx, 1, []byte("two")))
	list, _ := v.repo.OldValues(ctx, 1)
	mustExec(t, v.db, `UPDATE secret_values SET delete_after = ?`, formatTimestamp(time.Now().Add(-time.Second)))
	// Out of reach at once, before the server gets to deleting it.
	v.wantOld(1, "")
	if _, err := v.repo.RevealOld(ctx, 1, list[0].ID); !errors.Is(err, ErrNoOldValue) {
		t.Errorf("revealed an expired value: %v", err)
	}
	if _, err := v.repo.RestoreOld(ctx, 1, list[0].ID); !errors.Is(err, ErrNoOldValue) {
		t.Errorf("restored an expired value: %v", err)
	}
	v.must(v.repo.SetCanGenerate(ctx, 1, true))
	v.must(v.repo.Generate(ctx, 1, GenerateOptions{})) // also clears expired ones of this secret
	v.must(v.repo.Generate(ctx, 1, GenerateOptions{Hold: true}))
	if n, err := v.repo.DeleteExpired(ctx); err != nil || n != 0 {
		t.Errorf("DeleteExpired = %d, %v; a value kept until done, or held, isn't expired", n, err)
	}
	v.must(v.repo.MarkDone(ctx, 1))
	mustExec(t, v.db, `UPDATE secret_values SET delete_after = ? WHERE state = 'old'`, formatTimestamp(time.Now().Add(-time.Second)))
	if n, err := v.repo.DeleteExpired(ctx); err != nil || n != 1 {
		t.Errorf("DeleteExpired = %d, %v", n, err)
	}
}

func TestKeyPairChangesTogether(t *testing.T) {
	v, ctx := newValuesTest(t), context.Background()
	matches := func() {
		t.Helper()
		_, public, err := generate.FromPrivate("ssh", []byte(v.value(3)))
		if err != nil || string(public) != v.value(4) {
			t.Errorf("the halves don't belong together: %v", err)
		}
	}
	priv := v.must(v.repo.CreatePair(ctx, "backup_ssh", "ssh", nil))
	pub := v.must(v.repo.Get(ctx, priv.OtherHalf()))
	if priv.ID != 3 || pub.ID != 4 || pub.Name != "backup_ssh_pub" || !pub.IsPublicHalf() || priv.IsPublicHalf() || pub.OtherHalf() != priv.ID {
		t.Fatalf("pair = %+v, %+v", priv, pub)
	}
	matches()
	original, originalPub := v.value(3), v.value(4)

	// A taken name for either half leaves nothing behind.
	v.must(v.repo.Create(ctx, "x_pub", []byte("x")))
	if _, err := v.repo.CreatePair(ctx, "x", "ssh", nil); !errors.Is(err, ErrSecretNameTaken) {
		t.Errorf("taken name: %v", err)
	}
	if list, _ := v.repo.List(ctx); len(list) != 5 {
		t.Errorf("%d secrets, want 5", len(list))
	}

	if _, err := v.repo.Update(ctx, pub.ID, []byte("x")); !errors.Is(err, ErrPublicHalf) {
		t.Errorf("set the public half: %v", err)
	}
	if _, err := v.repo.Update(ctx, priv.ID, []byte("x")); !errors.Is(err, generate.ErrInvalidKey) {
		t.Errorf("set a broken private key: %v", err)
	}
	other, otherPub, _ := generate.Pair("ssh")
	v.must(v.repo.Update(ctx, priv.ID, other))
	if v.value(4) != string(otherPub) {
		t.Error("the public half didn't follow")
	}
	v.wantOld(4, originalPub+"+")

	// Every other action works from either half, on both.
	v.must(v.repo.SetCanGenerate(ctx, pub.ID, true))
	v.must(v.repo.Generate(ctx, priv.ID, GenerateOptions{Hold: true}))
	if s := v.must(v.repo.UseHeld(ctx, pub.ID, true)); !s.AwaitingDone {
		t.Error("not waiting for done")
	}
	matches()
	v.must(v.repo.MarkDone(ctx, pub.ID))
	if s := v.must(v.repo.Get(ctx, priv.ID)); s.AwaitingDone {
		t.Error("done on one half only")
	}
	list, _ := v.repo.OldValues(ctx, pub.ID)
	v.must(v.repo.RestoreOld(ctx, pub.ID, list[1].ID))
	if v.value(3) != original || v.value(4) != originalPub {
		t.Error("restored something else")
	}
	for range 5 {
		v.must(v.repo.Generate(ctx, priv.ID, GenerateOptions{}))
	}
	matches()
	a, _ := v.repo.OldValues(ctx, 3)
	b, _ := v.repo.OldValues(ctx, 4)
	if len(a) != 3 || len(b) != 3 || a[0].ID != b[0].ID || a[2].ID != b[2].ID {
		t.Errorf("old values differ: %v, %v", a, b)
	}
	if err := v.repo.Delete(ctx, pub.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := v.repo.Get(ctx, priv.ID); !errors.Is(err, ErrSecretNotFound) {
		t.Errorf("the other half is still there: %v", err)
	}
	var left int
	if err := v.db.sql.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM secret_values) + (SELECT count(*) FROM key_pairs)`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d rows left behind, %v", left, err)
	}
}

// Someone with database write access (but not the root key) gives one
// secret's old value to another: it must not decrypt there.
func TestOldValuesAreBoundToTheirSecret(t *testing.T) {
	v, ctx := newValuesTest(t), context.Background()
	v.must(v.repo.Update(ctx, 1, []byte("two")))
	list, _ := v.repo.OldValues(ctx, 1)
	mustExec(t, v.db, `UPDATE secret_values SET secret_id = 2`)
	if got, err := v.repo.RevealOld(ctx, 2, list[0].ID); err == nil {
		t.Errorf("revealed %q under another secret", got)
	}
}

func TestRootKeyChangeCoversKeptValues(t *testing.T) {
	v, ctx := newValuesTest(t), context.Background()
	v.must(v.repo.SetCanGenerate(ctx, 1, true))
	v.must(v.repo.Update(ctx, 1, []byte("two")))
	v.must(v.repo.Generate(ctx, 1, GenerateOptions{Hold: true}))
	held, _ := v.repo.RevealHeld(ctx, 1)
	if _, err := v.db.ChangeRootKey(ctx, keyA, keyB); err != nil {
		t.Fatal(err)
	}
	v.repo = NewSecretRepo(v.db, keyB)
	v.wantOld(1, "value one+")
	if got, err := v.repo.RevealHeld(ctx, 1); err != nil || string(got) != string(held) {
		t.Errorf("held = %v", err)
	}
	if _, err := NewSecretRepo(v.db, keyA).RevealHeld(ctx, 1); err == nil {
		t.Error("the old root key still opens the held value")
	}
}

func TestFetchesShowWhoHasTheCurrentValue(t *testing.T) {
	v, ctx := newValuesTest(t), context.Background()
	tokens := NewTokenRepo(v.db)
	_, mt, err := tokens.Create(ctx, "app", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tokens.AddGrant(ctx, mt.ID, 1, "read", ""); err != nil {
		t.Fatal(err)
	}
	fetched := func() bool {
		t.Helper()
		a, err := tokens.AccessTo(ctx, 1)
		if err != nil || len(a) != 1 {
			t.Fatalf("AccessTo = %v, %v", a, err)
		}
		return a[0].FetchedAt != nil
	}
	fetch := func() {
		t.Helper()
		_, version, err := v.repo.RevealVersion(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.repo.RecordFetches(ctx, mt.ID, map[int64]int64{1: version}); err != nil {
			t.Fatal(err)
		}
	}
	if fetched() {
		t.Error("fetched before it was")
	}
	fetch()
	fetch()
	if !fetched() {
		t.Error("not recorded")
	}
	v.must(v.repo.Update(ctx, 1, []byte("two")))
	if fetched() {
		t.Error("has a value it never fetched")
	}
	fetch()
	if !fetched() {
		t.Error("not recorded after a change")
	}
}
