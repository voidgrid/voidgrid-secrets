package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// RootKeyFingerprint identifies a root key without revealing anything about
// it, so a database can say which key it is encrypted under.
func RootKeyFingerprint(rootKey []byte) string {
	return MAC(rootKey, []byte("voidgrid-secrets/root-key-fingerprint"))
}

// MAC returns the hex-encoded HMAC-SHA256 of message under key.
func MAC(key, message []byte) string {
	h := hmac.New(sha256.New, key)
	h.Write(message)
	return hex.EncodeToString(h.Sum(nil))
}

// MACEqual compares two results of MAC in constant time.
func MACEqual(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }
