// Package tlscert is the server's own small certificate authority. Clients
// trust the authority, so the certificate it issues can be renewed at any
// time without changing anything for them.
package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"
)

const (
	// ServerName is the name in every certificate the authority issues.
	// Clients check for it whatever address they connect to, so renaming
	// the container or using its IP address doesn't matter.
	ServerName = "voidgrid-secrets.internal"
	// FileName is the name the authority's certificate is published under,
	// beside the program.
	FileName = "voidgrid-ca.crt"

	authorityLife = 10 * 365 * 24 * time.Hour
	serverLife    = 365 * 24 * time.Hour
	renewBefore   = 30 * 24 * time.Hour
	// ExpiryWarning is how long before the authority itself expires the
	// operator is told to replace it.
	ExpiryWarning = 365 * 24 * time.Hour
	// backdate allows for clocks that are a little behind.
	backdate = time.Hour
)

// Authority issues the server's certificates.
type Authority struct {
	// CertPEM is public. Clients need it to recognise the server.
	CertPEM []byte
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
}

// NewAuthority makes an authority that can vouch for ServerName and for
// nothing else, so trusting it gives it no say over any other site.
func NewAuthority(now time.Time) (*Authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("tlscert: generate key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{CommonName: "voidgrid-secrets authority"},
		NotBefore:                   now.Add(-backdate),
		NotAfter:                    now.Add(authorityLife),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{ServerName},
		ExcludedIPRanges: []*net.IPNet{
			{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("tlscert: create authority: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("tlscert: encode key: %w", err)
	}
	return ParseAuthority(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyDER)
}

// ParseAuthority puts a stored authority back together, checking that the
// key belongs to the certificate.
func ParseAuthority(certPEM, keyDER []byte) (*Authority, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("tlscert: no certificate in the stored authority")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("tlscert: read authority: %w", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, fmt.Errorf("tlscert: read key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("tlscert: the stored key does not belong to the stored certificate")
	}
	return &Authority{CertPEM: certPEM, cert: cert, key: key}, nil
}

// KeyDER returns the private key, for storing encrypted.
func (a *Authority) KeyDER() ([]byte, error) { return x509.MarshalPKCS8PrivateKey(a.key) }

// NotAfter is when clients stop accepting the authority.
func (a *Authority) NotAfter() time.Time { return a.cert.NotAfter }

func (a *Authority) issue(now time.Time) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("tlscert: generate key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(serverLife)
	if notAfter.After(a.cert.NotAfter) {
		notAfter = a.cert.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: ServerName},
		DNSNames:     []string{ServerName},
		NotBefore:    now.Add(-backdate),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, key.Public(), a.key)
	if err != nil {
		return nil, fmt.Errorf("tlscert: issue certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("tlscert: read issued certificate: %w", err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

func newSerial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, fmt.Errorf("tlscert: generate serial number: %w", err)
	}
	return n.Add(n, big.NewInt(1)), nil
}

// Renewer holds the server's current certificate. Its key exists only in
// memory: every start issues a new one, and a server that runs for long
// replaces it 30 days before it expires.
type Renewer struct {
	authority *Authority
	now       func() time.Time

	mu      sync.Mutex
	current *tls.Certificate
}

// NewRenewer issues the first certificate.
func NewRenewer(a *Authority) (*Renewer, error) { return newRenewer(a, time.Now) }

func newRenewer(a *Authority, now func() time.Time) (*Renewer, error) {
	r := &Renewer{authority: a, now: now}
	_, err := r.certificate()
	return r, err
}

func (r *Renewer) certificate() (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if r.current != nil && now.Before(r.current.Leaf.NotAfter.Add(-renewBefore)) {
		return r.current, nil
	}
	next, err := r.authority.issue(now)
	if err != nil {
		if r.current != nil {
			return r.current, nil // still valid for a while; the next connection tries again
		}
		return nil, err
	}
	r.current = next
	return next, nil
}

// Config is the server's TLS configuration.
func (r *Renewer) Config() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return r.certificate() },
	}
}
