package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
	"github.com/voidgrid/voidgrid-secrets/internal/tlscert"
)

var tlsAuthorityAD = []byte("voidgrid-secrets/tls-authority/1/key")

// ErrNoTLSAuthority is returned before the server has made its certificate
// authority, at its first start with this version.
var ErrNoTLSAuthority = errors.New("storage: this database has no certificate yet - start the server once with this version first")

// TLSAuthorityCert returns the public certificate clients recognise the
// server by. It needs no root key.
func (db *DB) TLSAuthorityCert(ctx context.Context) ([]byte, error) {
	ok, err := tableExists(ctx, db.sql, "tls_authority")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNoTLSAuthority
	}
	var certPEM string
	err = db.sql.QueryRowContext(ctx, `SELECT cert_pem FROM tls_authority WHERE id = 1`).Scan(&certPEM)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoTLSAuthority
	}
	if err != nil {
		return nil, fmt.Errorf("storage: read certificate: %w", err)
	}
	return []byte(certPEM), nil
}

// TLSAuthority returns the server's certificate authority, making it if
// there is none; created reports that.
func (db *DB) TLSAuthority(ctx context.Context, rootKey []byte) (a *tlscert.Authority, created bool, err error) {
	var certPEM string
	var v lockedValue
	err = db.sql.QueryRowContext(ctx, `SELECT cert_pem, key_enc, key_nonce FROM tls_authority WHERE id = 1`).Scan(&certPEM, &v.enc, &v.nonce)
	if errors.Is(err, sql.ErrNoRows) {
		a, err = db.NewTLSAuthority(ctx, rootKey)
		return a, err == nil, err
	}
	if err != nil {
		return nil, false, fmt.Errorf("storage: read certificate: %w", err)
	}
	keyDER, err := v.open(rootKey, tlsAuthorityAD)
	if err == nil {
		a, err = tlscert.ParseAuthority([]byte(certPEM), keyDER)
	}
	if err != nil {
		return nil, false, fmt.Errorf("storage: the server's certificate can't be used (%w) - make a new one with 'voidgrid-secrets certificate -new'", err)
	}
	return a, false, nil
}

// NewTLSAuthority makes a new certificate authority, replacing any there is.
func (db *DB) NewTLSAuthority(ctx context.Context, rootKey []byte) (*tlscert.Authority, error) {
	a, err := tlscert.NewAuthority(time.Now())
	if err != nil {
		return nil, err
	}
	keyDER, err := a.KeyDER()
	if err != nil {
		return nil, fmt.Errorf("storage: encode certificate key: %w", err)
	}
	enc, nonce, err := crypto.EncryptWithAD(rootKey, keyDER, tlsAuthorityAD)
	if err != nil {
		return nil, fmt.Errorf("storage: encrypt certificate key: %w", err)
	}
	if _, err := db.sql.ExecContext(ctx,
		`INSERT OR REPLACE INTO tls_authority (id, cert_pem, key_enc, key_nonce, created_at) VALUES (1, ?, ?, ?, ?)`,
		string(a.CertPEM), b64enc(enc), b64enc(nonce), nowTimestamp()); err != nil {
		return nil, fmt.Errorf("storage: save certificate: %w", err)
	}
	return a, nil
}
