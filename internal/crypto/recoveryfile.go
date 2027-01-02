package crypto

import (
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// The EFF large word list (7776 words), by the Electronic Frontier
// Foundation, CC BY 3.0 US: https://www.eff.org/dice
//
//go:embed eff_large_wordlist.txt
var wordList string

// recoveryPhraseWords is how many words a recovery phrase has: 103 bits,
// beyond guessing even without the deliberately slow key derivation.
const recoveryPhraseWords = 8

const recoveryFileFormat = "voidgrid-secrets recovery file"

// ErrWrongPhrase is returned when a recovery phrase doesn't open the file.
var ErrWrongPhrase = errors.New("the phrase doesn't open this recovery file (or the file is damaged)")

// GenerateRecoveryPhrase returns a new random phrase.
func GenerateRecoveryPhrase() (string, error) {
	words, err := RandomWords(recoveryPhraseWords)
	return strings.Join(words, " "), err
}

// RandomWords picks n words from the word list, each worth 12.9 bits.
func RandomWords(n int) ([]string, error) {
	list := strings.Fields(wordList)
	words := make([]string, n)
	for i := range words {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(len(list))))
		if err != nil {
			return nil, fmt.Errorf("crypto: pick random words: %w", err)
		}
		words[i] = list[j.Int64()]
	}
	return words, nil
}

// RecoveryFile holds a root key locked by a recovery phrase. It says how it
// was locked, so later versions can change that and still open it.
type RecoveryFile struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	CreatedAt string `json:"created_at"`
	// Fingerprint is the locked root key's (see RootKeyFingerprint).
	Fingerprint string `json:"root_key_fingerprint"`
	KDF         string `json:"kdf"`
	Time        uint32 `json:"time"`
	MemoryKiB   uint32 `json:"memory_kib"`
	Threads     uint8  `json:"threads"`
	Salt        string `json:"salt"`
	Nonce       string `json:"nonce"`
	LockedKey   string `json:"locked_root_key"`
}

func (f RecoveryFile) additionalData() []byte {
	return []byte(fmt.Sprintf("%s/%d/%s", f.Format, f.Version, f.Fingerprint))
}

// normalizePhrase forgives capitals and extra spaces when typing a phrase.
func normalizePhrase(phrase string) []byte {
	return []byte(strings.Join(strings.Fields(strings.ToLower(phrase)), " "))
}

// LockRootKey returns a recovery file holding rootKey, opened by phrase.
func LockRootKey(rootKey []byte, phrase string, now time.Time) (RecoveryFile, error) {
	if len(rootKey) != KeySize {
		return RecoveryFile{}, fmt.Errorf("crypto: root key must be %d bytes, got %d", KeySize, len(rootKey))
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return RecoveryFile{}, fmt.Errorf("crypto: generate salt: %w", err)
	}
	f := RecoveryFile{
		Format: recoveryFileFormat, Version: 1, CreatedAt: now.UTC().Format(time.RFC3339),
		Fingerprint: RootKeyFingerprint(rootKey),
		KDF:         "argon2id", Time: argonTime, MemoryKiB: argonMemory, Threads: argonThreads,
		Salt: base64.StdEncoding.EncodeToString(salt),
	}
	key := argonKey(normalizePhrase(phrase), salt, f.Time, f.MemoryKiB, f.Threads, KeySize)
	locked, nonce, err := seal(key, rootKey, f.additionalData())
	if err != nil {
		return RecoveryFile{}, fmt.Errorf("crypto: lock root key: %w", err)
	}
	f.Nonce, f.LockedKey = base64.StdEncoding.EncodeToString(nonce), base64.StdEncoding.EncodeToString(locked)
	return f, nil
}

// ParseRecoveryFile reads a recovery file's contents.
func ParseRecoveryFile(raw []byte) (RecoveryFile, error) {
	var f RecoveryFile
	if err := json.Unmarshal(raw, &f); err != nil || f.Format != recoveryFileFormat {
		return RecoveryFile{}, errors.New("crypto: not a voidgrid-secrets recovery file")
	}
	if f.Version != 1 || f.KDF != "argon2id" {
		return RecoveryFile{}, fmt.Errorf("crypto: recovery file version %d (%s) needs a newer voidgrid-secrets", f.Version, f.KDF)
	}
	// The settings come from the file, so bound what they can cost.
	if f.Time < 1 || f.Time > 20 || f.MemoryKiB < 8 || f.MemoryKiB > 1024*1024 || f.Threads < 1 || f.Threads > 16 {
		return RecoveryFile{}, errors.New("crypto: recovery file is damaged: implausible settings")
	}
	return f, nil
}

// Open returns the root key locked in f, or ErrWrongPhrase.
func (f RecoveryFile) Open(phrase string) ([]byte, error) {
	var parts [3][]byte
	for i, s := range []string{f.Salt, f.Nonce, f.LockedKey} {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, ErrWrongPhrase
		}
		parts[i] = b
	}
	key := argonKey(normalizePhrase(phrase), parts[0], f.Time, f.MemoryKiB, f.Threads, KeySize)
	rootKey, err := open(key, parts[2], parts[1], f.additionalData())
	if err != nil || len(rootKey) != KeySize || !MACEqual(RootKeyFingerprint(rootKey), f.Fingerprint) {
		return nil, ErrWrongPhrase
	}
	return rootKey, nil
}
