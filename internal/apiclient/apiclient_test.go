package apiclient

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/tlscert"
)

// ownServer is a server with its own authority; hits counts the requests
// that got through, each of which carried the token.
func ownServer(t *testing.T, a *tlscert.Authority) (srv *httptest.Server, hits *atomic.Int32) {
	t.Helper()
	certs, err := tlscert.NewRenewer(a)
	if err != nil {
		t.Fatal(err)
	}
	hits = new(atomic.Int32)
	srv = httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	srv.TLS = certs.Config()
	ln := tls.NewListener(srv.Listener, srv.TLS)
	srv.Listener = ln
	srv.Start()
	srv.URL = strings.Replace(srv.URL, "http://", "https://", 1)
	t.Cleanup(srv.Close)
	return srv, hits
}

func newAuthority(t *testing.T) *tlscert.Authority {
	t.Helper()
	a, err := tlscert.NewAuthority(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func get(c *http.Client, url string) error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func TestOwnCertificate(t *testing.T) {
	a := newAuthority(t)
	srv, hits := ownServer(t, a)
	// The address is an IP; the name in the certificate is the fixed one.
	if err := get(New(Options{CAPEM: a.CertPEM}), srv.URL); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d", hits.Load())
	}

	for name, c := range map[string]*http.Client{
		"another authority":        New(Options{CAPEM: newAuthority(t).CertPEM}),
		"no published certificate": New(Options{}),
	} {
		err := get(c, srv.URL)
		if !isCertError(err) {
			t.Errorf("%s: %v, want a certificate error", name, err)
		}
	}
	if hits.Load() != 1 {
		t.Error("a request, and the token in it, reached a server that failed the check")
	}
}

func TestReverseProxyWithItsOwnCertificate(t *testing.T) {
	var hits atomic.Int32
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer proxy.Close()
	proxyCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw})
	file := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(file, proxyCA, 0o600); err != nil {
		t.Fatal(err)
	}
	c := New(Options{CAFile: file})
	for range 2 {
		if err := get(c, proxy.URL); err != nil {
			t.Fatal(err)
		}
	}
	if tr := c.Transport.(*transport); !tr.normalFirst { //nolint:forcetypeassert // New's own type
		t.Error("tries the certificate that doesn't fit first every time")
	}
	// Its certificate is for 127.0.0.1 and example.com, not for localhost.
	if err := get(c, strings.Replace(proxy.URL, "127.0.0.1", "localhost", 1)); !isCertError(err) {
		t.Errorf("wrong name: %v", err)
	}
	if hits.Load() != 2 {
		t.Errorf("hits = %d, want 2", hits.Load())
	}
}

func TestPublishedCertificateIsPickedUpWhileRunning(t *testing.T) {
	a, b := newAuthority(t), newAuthority(t)
	srvA, _ := ownServer(t, a)
	srvB, _ := ownServer(t, b)
	file := filepath.Join(t.TempDir(), tlscert.FileName)
	c := New(Options{CAFile: file})
	if err := get(c, srvA.URL); err == nil {
		t.Fatal("connected without the certificate it was told to use")
	}
	for _, step := range []struct {
		pem     []byte
		ok, not string
	}{{a.CertPEM, srvA.URL, srvB.URL}, {b.CertPEM, srvB.URL, srvA.URL}} {
		if err := os.WriteFile(file, step.pem, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := get(c, step.ok); err != nil {
			t.Error(err)
		}
		if err := get(c, step.not); !isCertError(err) {
			t.Errorf("the other server: %v", err)
		}
	}
	if err := os.WriteFile(file, []byte("nonsense"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := get(c, srvB.URL); err == nil {
		t.Error("an unreadable certificate file was ignored")
	}
}

func TestCertificateBesideTheProgram(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "voidgrid-secrets")
	if raw, _, err := certBeside(exe); raw != nil || err != nil {
		t.Errorf("without one: %q, %v", raw, err)
	}
	if err := os.WriteFile(filepath.Join(dir, tlscert.FileName), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if raw, _, err := certBeside(exe); string(raw) != "x" || err != nil {
		t.Errorf("with one: %q, %v", raw, err)
	}
}

func TestPlainHTTP(t *testing.T) {
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer plain.Close()
	if err := get(New(Options{}), plain.URL); !errors.Is(err, ErrPlainHTTP) {
		t.Errorf("plain HTTP: %v", err)
	}

	// A redirect from HTTPS must not take the token to plain HTTP either.
	redirect := httptest.NewTLSServer(http.RedirectHandler(plain.URL, http.StatusFound))
	defer redirect.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: redirect.Certificate().Raw})
	if err := get(New(Options{CAPEM: ca}), redirect.URL); !errors.Is(err, ErrPlainHTTP) {
		t.Errorf("redirect to plain HTTP: %v", err)
	}
	if hits.Load() != 0 {
		t.Error("a request was sent over plain HTTP")
	}
	if err := get(New(Options{AllowHTTP: true}), plain.URL); err != nil {
		t.Errorf("with AllowHTTP: %v", err)
	}
}

func TestCheckURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://voidgrid-secrets:8780": true, "https://secrets.example.com": true,
		"http://voidgrid-secrets:8780": false, "HTTP://x": false, "voidgrid-secrets:8780": false, "ftp://x": false, "": false,
	} {
		if err := CheckURL(raw, false); (err == nil) != ok {
			t.Errorf("%q: %v", raw, err)
		}
	}
	if err := CheckURL("http://x", true); err != nil {
		t.Error(err)
	}
}
