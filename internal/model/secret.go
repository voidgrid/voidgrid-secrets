// Package model holds domain types shared across the storage, API, and web
// layers.
package model

import "time"

// Secret is a secret's metadata. Its decrypted value is never part of this
// type - callers must explicitly request a reveal, which is audited.
type Secret struct {
	ID         int64
	Name       string
	KeyVersion int
	CreatedAt  time.Time
	UpdatedAt  time.Time
	// CanGenerate is the owner's word that a new value may be generated
	// here. Off means new values are only ever pasted.
	CanGenerate bool
	// GenKind and GenSize are what was generated last, or "" and 0.
	GenKind string
	GenSize int
	// ValueVersion counts the values this secret has had.
	ValueVersion int64
	ValueSetAt   time.Time
	// AwaitingDone is set while a generated value is in use but the change
	// hasn't been marked done, which keeps the values before it.
	AwaitingDone bool
	// HeldAt is when the value waiting to be put to use was generated.
	HeldAt *time.Time
	// Pair is set for the halves of a key pair.
	Pair *KeyPair
}

// KeyPair links two secrets that always change together.
type KeyPair struct {
	Kind                string // "ssh" or "wireguard"
	PrivateID, PublicID int64
}

// IsPublicHalf reports whether the secret is a key pair's public key.
func (s Secret) IsPublicHalf() bool { return s.Pair != nil && s.Pair.PublicID == s.ID }

// OtherHalf is the id of the key pair's other secret, or 0.
func (s Secret) OtherHalf() int64 {
	switch {
	case s.Pair == nil:
		return 0
	case s.IsPublicHalf():
		return s.Pair.PrivateID
	}
	return s.Pair.PublicID
}

// OldValue is a value a secret had before.
type OldValue struct {
	// ID names the change. Both halves of a key pair have the same.
	ID         int64
	SetAt      time.Time
	ReplacedAt time.Time
	// DeleteAfter is nil until the change that replaced it is marked done.
	DeleteAfter *time.Time
}
