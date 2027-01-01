package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"
)

func newTestAuthority(t *testing.T, now time.Time) *Authority {
	t.Helper()
	a, err := NewAuthority(now)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func verify(a *Authority, leaf *x509.Certificate, name string, at time.Time) error {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(a.CertPEM)
	_, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: name, CurrentTime: at})
	return err
}

func TestIssuedCertificate(t *testing.T) {
	now := time.Now()
	a := newTestAuthority(t, now)
	cert, err := a.issue(now)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(a, cert.Leaf, ServerName, now); err != nil {
		t.Errorf("own name: %v", err)
	}
	if err := verify(a, cert.Leaf, "secrets.example.com", now); err == nil {
		t.Error("another name passed")
	}
	if err := verify(newTestAuthority(t, now), cert.Leaf, ServerName, now); err == nil {
		t.Error("another authority vouched for it")
	}
	if err := verify(a, cert.Leaf, ServerName, now.Add(366*24*time.Hour)); err == nil {
		t.Error("passed after it expired")
	}
}

// Whoever trusts the authority must not be open to it for other sites.
func TestAuthorityCannotVouchForOtherNames(t *testing.T) {
	now := time.Now()
	a := newTestAuthority(t, now)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, template := range map[string]*x509.Certificate{
		"bank.example.com": {DNSNames: []string{"bank.example.com"}},
		"192.0.2.1":        {IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}},
		"2001:db8::1":      {IPAddresses: []net.IP{net.ParseIP("2001:db8::1")}},
	} {
		template.SerialNumber = big.NewInt(1)
		template.NotBefore, template.NotAfter = now.Add(-time.Hour), now.Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, template, a.cert, key.Public(), a.key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if err := verify(a, leaf, name, now); err == nil {
			t.Errorf("a certificate for %s was accepted", name)
		}
	}
}

func TestParseAuthority(t *testing.T) {
	a, b := newTestAuthority(t, time.Now()), newTestAuthority(t, time.Now())
	aKey, _ := a.KeyDER()
	bKey, _ := b.KeyDER()
	if _, err := ParseAuthority(a.CertPEM, aKey); err != nil {
		t.Error(err)
	}
	if _, err := ParseAuthority(a.CertPEM, bKey); err == nil {
		t.Error("a key of another authority was accepted")
	}
	if _, err := ParseAuthority([]byte("nonsense"), aKey); err == nil {
		t.Error("nonsense was accepted")
	}
}

func TestRenewer(t *testing.T) {
	start := time.Now()
	now := start
	a := newTestAuthority(t, start)
	r, err := newRenewer(a, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	first, _ := r.certificate()
	now = start.Add(300 * 24 * time.Hour)
	if again, _ := r.certificate(); again != first {
		t.Error("renewed too early")
	}
	now = start.Add(336 * 24 * time.Hour)
	second, err := r.certificate()
	if err != nil || second == first {
		t.Fatalf("not renewed 29 days before the end (%v)", err)
	}
	if err := verify(a, second.Leaf, ServerName, now.Add(300*24*time.Hour)); err != nil {
		t.Errorf("the renewed certificate: %v", err)
	}
	now = a.NotAfter().Add(-24 * time.Hour)
	if last, err := r.certificate(); err != nil || last.Leaf.NotAfter.After(a.NotAfter()) {
		t.Errorf("a certificate outlives its authority (%v)", err)
	}
}
