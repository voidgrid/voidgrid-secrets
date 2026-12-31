package crypto_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
)

func TestRecoveryFile(t *testing.T) {
	key := bytes.Repeat([]byte{3}, crypto.KeySize)
	phrase, err := crypto.GenerateRecoveryPhrase()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := crypto.GenerateRecoveryPhrase()
	if len(strings.Fields(phrase)) != 8 || phrase == other {
		t.Fatalf("phrases %q and %q: want 8 random words", phrase, other)
	}
	f, err := crypto.LockRootKey(key, phrase, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(f)
	if f, err = crypto.ParseRecoveryFile(raw); err != nil {
		t.Fatal(err)
	}
	for _, typed := range []string{phrase, "  " + strings.ToUpper(phrase) + " \r\n", strings.ReplaceAll(phrase, " ", "   ")} {
		if got, err := f.Open(typed); err != nil || !bytes.Equal(got, key) {
			t.Errorf("Open(%q) = %v", typed, err)
		}
	}
	for _, wrong := range []string{"", other, phrase + " abacus"} {
		if _, err := f.Open(wrong); !errors.Is(err, crypto.ErrWrongPhrase) {
			t.Errorf("Open with a wrong phrase = %v", err)
		}
	}

	changed := f
	changed.Fingerprint = crypto.RootKeyFingerprint([]byte("another"))
	if _, err := changed.Open(phrase); !errors.Is(err, crypto.ErrWrongPhrase) {
		t.Errorf("a changed fingerprint = %v", err)
	}
	for name, edit := range map[string]func(*crypto.RecoveryFile){
		"not ours":       func(f *crypto.RecoveryFile) { f.Format = "x" },
		"newer":          func(f *crypto.RecoveryFile) { f.Version = 2 },
		"huge memory":    func(f *crypto.RecoveryFile) { f.MemoryKiB = 1 << 31 },
		"no threads":     func(f *crypto.RecoveryFile) { f.Threads = 0 },
		"unbounded time": func(f *crypto.RecoveryFile) { f.Time = 1 << 30 },
	} {
		bad := f
		edit(&bad)
		raw, _ := json.Marshal(bad)
		if _, err := crypto.ParseRecoveryFile(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
