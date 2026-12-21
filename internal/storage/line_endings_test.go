package storage

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
)

func TestSecretLineEndingsAreLF(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "l.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	ctx := context.Background()
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	repo := NewSecretRepo(db, make([]byte, crypto.KeySize))
	check := func(id int64, want string) {
		t.Helper()
		got, err := repo.Reveal(ctx, id)
		if err != nil || string(got) != want {
			t.Fatalf("value = %q (%v), want %q", got, err, want)
		}
	}

	s, err := repo.Create(ctx, "key", []byte("a\r\nb\rc\n"))
	if err != nil {
		t.Fatal(err)
	}
	check(s.ID, "a\nb\nc\n")
	if _, err := repo.Update(ctx, s.ID, []byte("d\r\ne")); err != nil {
		t.Fatal(err)
	}
	check(s.ID, "d\ne")

	// A value saved before writes converted line endings.
	old, err := repo.seal(s.ID, []byte("x\r\ny\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.sql.ExecContext(ctx, `UPDATE secrets SET wrapped_dek = ?, dek_nonce = ?, ciphertext = ?, value_nonce = ? WHERE id = ?`,
		old.wrappedDEK, old.dekNonce, old.ciphertext, old.valueNonce, s.ID); err != nil {
		t.Fatal(err)
	}
	changed, err := repo.NormalizeLineEndings(ctx)
	if err != nil || len(changed) != 1 {
		t.Fatalf("changed = %v (%v), want one", changed, err)
	}
	check(s.ID, "x\ny\n")
	if changed, err = repo.NormalizeLineEndings(ctx); err != nil || len(changed) != 0 {
		t.Fatalf("second run changed %v (%v)", changed, err)
	}
}
