package generate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestValue(t *testing.T) {
	for _, c := range []struct {
		spec Spec
		ok   func(v string) bool
	}{
		{Spec{}, func(v string) bool {
			return len(v) == 32 && strings.Trim(v, lower+upper+digits) == "" && strings.ContainsAny(v, lower) && strings.ContainsAny(v, upper) && strings.ContainsAny(v, digits)
		}},
		{Spec{Kind: Alphanumeric, Size: 16}, func(v string) bool { return len(v) == 16 }},
		{Spec{Kind: Symbols, Size: 20}, func(v string) bool {
			return len(v) == 20 && strings.ContainsAny(v, symbols) && !strings.ContainsAny(v[:1], symbols) && !strings.ContainsAny(v, "'\"`$\\ #&;<>|(){}[]%")
		}},
		{Spec{Kind: Hex}, func(v string) bool { b, err := hex.DecodeString(v); return err == nil && len(b) == 32 }},
		{Spec{Kind: Base64, Size: 128}, func(v string) bool {
			b, err := base64.StdEncoding.DecodeString(v)
			return err == nil && len(b) == 16
		}},
		{Spec{Kind: Words}, func(v string) bool { return strings.Count(v, "-") >= 7 && v == strings.ToLower(v) }},
	} {
		seen := map[string]bool{}
		for range 200 {
			v, err := Value(c.spec)
			if err != nil || !c.ok(string(v)) || seen[string(v)] {
				t.Fatalf("%+v gave %q, %v (or repeated itself)", c.spec, v, err)
			}
			seen[string(v)] = true
		}
	}
	for _, s := range []Spec{{"", 15}, {"", 129}, {Hex, 127}, {Hex, 130}, {Base64, 2048}, {Words, 5}, {Words, -1}, {"rot13", 0}, {SSH, 0}} {
		if v, err := Value(s); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("%+v gave %q, %v", s, v, err)
		}
	}
}

func TestSSHPair(t *testing.T) {
	private, public, err := Pair(SSH)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(private)
	if err != nil || !strings.HasSuffix(string(private), "-----END OPENSSH PRIVATE KEY-----\n") {
		t.Fatalf("private key: %v", err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(public)
	if err != nil || string(pub.Marshal()) != string(signer.PublicKey().Marshal()) || pub.Type() != "ssh-ed25519" {
		t.Fatalf("public key %q doesn't belong to the private one: %v", public, err)
	}

	// Pasted from a browser, with the last newline lost.
	pasted := "\r\n" + strings.ReplaceAll(strings.TrimSpace(string(private)), "\n", "\r\n")
	p2, pub2, err := FromPrivate(SSH, []byte(pasted))
	if err != nil || string(p2) != string(private) || string(pub2) != string(public) {
		t.Errorf("pasted key: %v", err)
	}

	_, key, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, "", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaBlock, err := ssh.MarshalPrivateKey(rsaKey, "")
	if err != nil {
		t.Fatal(err)
	}
	for want, bad := range map[string][]byte{
		"passphrase": pem.EncodeToMemory(block), "Ed25519": pem.EncodeToMemory(rsaBlock), "expected": []byte("SECRETTEXT"), "expected an": public,
	} {
		if _, _, err := FromPrivate(SSH, bad); !errors.Is(err, ErrInvalidKey) || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "SECRETTEXT") {
			t.Errorf("%s: %v", want, err)
		}
	}
}

func TestWireGuardPair(t *testing.T) {
	private, public, err := Pair(WireGuard)
	if err != nil || len(private) != 44 || len(public) != 44 {
		t.Fatalf("%q, %q, %v", private, public, err)
	}
	raw, _ := base64.StdEncoding.DecodeString(string(private))
	if raw[0]&7 != 0 || raw[31]&192 != 64 {
		t.Error("not in the form wg genkey prints")
	}
	// The key pair of RFC 7748, section 6.1.
	const alice, alicePub = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=", "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
	if p, pub, err := FromPrivate(WireGuard, []byte(alice+"\n")); err != nil || string(p) != alice || string(pub) != alicePub {
		t.Errorf("known key: %q, %q, %v", p, pub, err)
	}
	for _, bad := range []string{"", "abc", "aGVsbG8="} {
		if _, _, err := FromPrivate(WireGuard, []byte(bad)); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, _, err := Pair("rsa"); !errors.Is(err, ErrInvalidSpec) {
		t.Errorf("unknown pair: %v", err)
	}
}
