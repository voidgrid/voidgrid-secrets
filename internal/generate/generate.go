// Package generate makes new secret values: passwords, random keys, words
// and key pairs.
package generate

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
)

// Kinds of single value.
const (
	Alphanumeric = "alphanumeric"
	Symbols      = "symbols"
	Hex          = "hex"
	Base64       = "base64"
	Words        = "words"
)

// Kinds of key pair.
const (
	SSH       = "ssh"
	WireGuard = "wireguard"
)

// Spec says what to generate. Size is a number of characters, of bits for
// hex and base64, or of words; 0 means the kind's default. Key pairs have
// no size.
type Spec struct {
	Kind string
	Size int
}

type limits struct {
	def, min, max int
	unit          string
}

var sizes = map[string]limits{
	Alphanumeric: {32, 16, 128, "characters"},
	Symbols:      {32, 16, 128, "characters"},
	Hex:          {256, 128, 1024, "bits"},
	Base64:       {256, 128, 1024, "bits"},
	Words:        {8, 6, 16, "words"},
}

// ErrInvalidSpec is returned for an unknown kind or a size out of range.
// Its message is meant for the user.
var ErrInvalidSpec = errors.New("can't generate that")

// ErrInvalidKey is returned for a private key that can't be used. Its
// message is meant for the user and never contains any of the key.
var ErrInvalidKey = errors.New("not a usable private key")

// IsPair reports whether kind makes two values.
func IsPair(kind string) bool { return kind == SSH || kind == WireGuard }

// Normalize fills in defaults and checks a Spec for a single value.
func (s Spec) Normalize() (Spec, error) {
	if s.Kind == "" {
		s.Kind = Alphanumeric
	}
	l, ok := sizes[s.Kind]
	if !ok {
		return Spec{}, fmt.Errorf("%w: the kind must be alphanumeric, symbols, hex, base64 or words", ErrInvalidSpec)
	}
	if s.Size == 0 {
		s.Size = l.def
	}
	if s.Size < l.min || s.Size > l.max {
		return Spec{}, fmt.Errorf("%w: the size for %s is %d to %d %s", ErrInvalidSpec, s.Kind, l.min, l.max, l.unit)
	}
	if l.unit == "bits" && s.Size%8 != 0 {
		return Spec{}, fmt.Errorf("%w: a size in bits must be a multiple of 8", ErrInvalidSpec)
	}
	return s, nil
}

const (
	lower  = "abcdefghijklmnopqrstuvwxyz"
	upper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits = "0123456789"
	// symbols leaves out what shells, compose files and .env files give a
	// meaning to: quotes, spaces, backslash, $, #, & and the like.
	symbols = "!*+,-.:=?@^_~"
)

// Value returns a new random value.
func Value(s Spec) ([]byte, error) {
	s, err := s.Normalize()
	if err != nil {
		return nil, err
	}
	switch s.Kind {
	case Symbols:
		return characters(s.Size, lower, upper, digits, symbols)
	case Hex, Base64:
		b := make([]byte, s.Size/8)
		if _, err := rand.Read(b); err != nil {
			return nil, fmt.Errorf("generate: %w", err)
		}
		if s.Kind == Hex {
			return []byte(hex.EncodeToString(b)), nil
		}
		return []byte(base64.StdEncoding.EncodeToString(b)), nil
	case Words:
		words, err := crypto.RandomWords(s.Size)
		if err != nil {
			return nil, err
		}
		return []byte(strings.Join(words, "-")), nil
	default:
		return characters(s.Size, lower, upper, digits)
	}
}

// characters picks n characters from all sets, trying again until each set
// is used, as many sites demand, and the first is a letter or digit, so
// the value can't be mistaken for a command line option.
func characters(n int, sets ...string) ([]byte, error) {
	all := strings.Join(sets, "")
	size := big.NewInt(int64(len(all)))
	var out []byte
	for {
		out = out[:0]
		for range n {
			j, err := rand.Int(rand.Reader, size)
			if err != nil {
				return nil, fmt.Errorf("generate: %w", err)
			}
			out = append(out, all[j.Int64()])
		}
		ok := !strings.Contains(symbols, string(out[:1]))
		for _, set := range sets {
			ok = ok && bytes.ContainsAny(out, set)
		}
		if ok {
			return out, nil
		}
	}
}

// Pair returns a new key pair.
func Pair(kind string) (private, public []byte, err error) {
	switch kind {
	case SSH:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("generate: %w", err)
		}
		block, err := ssh.MarshalPrivateKey(key, "")
		if err != nil {
			return nil, nil, fmt.Errorf("generate: %w", err)
		}
		return FromPrivate(SSH, pem.EncodeToMemory(block))
	case WireGuard:
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, nil, fmt.Errorf("generate: %w", err)
		}
		// The form `wg genkey` prints: the bits X25519 ignores are fixed.
		b[0] &= 248
		b[31] = b[31]&127 | 64
		return FromPrivate(WireGuard, []byte(base64.StdEncoding.EncodeToString(b)))
	}
	return nil, nil, fmt.Errorf("%w: a key pair must be ssh or wireguard", ErrInvalidSpec)
}

// FromPrivate checks a private key and returns it, tidied, with the public
// key that belongs to it.
func FromPrivate(kind string, key []byte) (private, public []byte, err error) {
	key = bytes.TrimSpace(key)
	switch kind {
	case SSH:
		// OpenSSH refuses a key file that doesn't end in a newline.
		key = append(bytes.ReplaceAll(key, []byte("\r\n"), []byte("\n")), '\n')
		signer, err := ssh.ParsePrivateKey(key)
		var locked *ssh.PassphraseMissingError
		if errors.As(err, &locked) {
			return nil, nil, fmt.Errorf("%w: it is protected by a passphrase, which a container can't type - remove that first", ErrInvalidKey)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%w: expected an OpenSSH private key", ErrInvalidKey)
		}
		if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
			return nil, nil, fmt.Errorf("%w: only Ed25519 keys are supported as a pair - store another kind as two separate secrets", ErrInvalidKey)
		}
		return key, bytes.TrimSpace(ssh.MarshalAuthorizedKey(signer.PublicKey())), nil
	case WireGuard:
		raw, err := base64.StdEncoding.DecodeString(string(key))
		if err != nil || len(raw) != 32 {
			return nil, nil, fmt.Errorf("%w: expected a WireGuard private key, 44 characters of base64", ErrInvalidKey)
		}
		priv, err := ecdh.X25519().NewPrivateKey(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: expected a WireGuard private key", ErrInvalidKey)
		}
		return key, []byte(base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())), nil
	}
	return nil, nil, fmt.Errorf("%w: a key pair must be ssh or wireguard", ErrInvalidSpec)
}
