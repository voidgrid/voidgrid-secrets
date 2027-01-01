package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/apiclient"
	"github.com/voidgrid/voidgrid-secrets/internal/audit"
	"github.com/voidgrid/voidgrid-secrets/internal/config"
	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
	"github.com/voidgrid/voidgrid-secrets/internal/httpsec"
	"github.com/voidgrid/voidgrid-secrets/internal/runenv"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
	"github.com/voidgrid/voidgrid-secrets/internal/tlscert"
)

// newTLSDatabase is a database as the server leaves it, closed again.
func newTLSDatabase(t *testing.T) (config.Config, []byte, *tlscert.Authority) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DBPath: filepath.Join(dir, "voidgrid.db"), RootKeyPath: filepath.Join(dir, "root-key")}
	key, err := crypto.GenerateRootKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.WriteRootKeyFile(cfg.RootKeyPath, key); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.Unlock(ctx, key); err != nil {
		t.Fatal(err)
	}
	a, created, err := db.TLSAuthority(ctx, key)
	if err != nil || !created {
		t.Fatalf("TLSAuthority = created %v, %v", created, err)
	}
	return cfg, key, a
}

func startServe(t *testing.T, cfg *tls.Config, allowHTTP bool, h http.Handler) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, h, cfg, allowHTTP) }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Error("serve did not stop")
		}
	}
	t.Cleanup(stop)
	return ln.Addr().String(), stop
}

const testEnvBody = `{"secrets":[{"name":"a","env_name":"A","value":"1"}]}`

func envHandler(t *testing.T, plain *bool) http.Handler {
	return audit.Middleware(httpsec.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		info, _ := audit.RequestFrom(r.Context())
		*plain = info.PlainHTTP
		_, _ = io.WriteString(w, testEnvBody)
	})))
}

func TestServeIsHTTPSOnly(t *testing.T) {
	_, _, a := newTLSDatabase(t)
	certs, err := tlscert.NewRenewer(a)
	if err != nil {
		t.Fatal(err)
	}
	var plain bool
	addr, _ := startServe(t, certs.Config(), false, envHandler(t, &plain))
	client := apiclient.New(apiclient.Options{CAPEM: a.CertPEM, AllowHTTP: true})
	res, err := runenv.FetchOnce(context.Background(), client, "https://"+addr, "tok", "")
	if err != nil || len(res.Secrets) != 1 || plain {
		t.Fatalf("over HTTPS: %+v, %v, plain %v", res, err, plain)
	}

	// An agent from before v1 keeps its files on anything but 401 and 403,
	// and `run` stops at once on a 4xx.
	_, err = runenv.FetchOnce(context.Background(), client, "http://"+addr, "tok", "")
	var se *runenv.StatusError
	if !errors.As(err, &se) || se.Code != http.StatusBadRequest {
		t.Fatalf("over plain HTTP: %v, want a 400", err)
	}
	if conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS11}); err == nil { //nolint:gosec // offering an old version on purpose
		_ = conn.Close()
		t.Error("TLS 1.1 was accepted")
	}
}

func TestServeWithHTTPAllowed(t *testing.T) {
	_, _, a := newTLSDatabase(t)
	certs, err := tlscert.NewRenewer(a)
	if err != nil {
		t.Fatal(err)
	}
	var plain bool
	addr, stop := startServe(t, certs.Config(), true, envHandler(t, &plain))

	// A connection that never says anything must not hold up the others.
	silent, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()

	client := apiclient.New(apiclient.Options{CAPEM: a.CertPEM, AllowHTTP: true, Timeout: 5 * time.Second})
	for _, scheme := range []string{"https", "http", "https", "http"} {
		client.CloseIdleConnections()
		res, err := runenv.FetchOnce(context.Background(), client, scheme+"://"+addr, "tok", "")
		if err != nil || len(res.Secrets) != 1 {
			t.Fatalf("%s: %+v, %v", scheme, res, err)
		}
		if plain != (scheme == "http") {
			t.Errorf("%s: recorded as plain HTTP: %v", scheme, plain)
		}
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+addr+"/login", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("sign-in page over plain HTTP = %d, want 403", resp.StatusCode)
	}
	stop()
	if conn, err := net.Dial("tcp", addr); err == nil {
		_ = conn.Close()
		t.Error("still listening after stop")
	}
}

func TestCertificateCommand(t *testing.T) {
	ctx := context.Background()
	cfg, key, a := newTLSDatabase(t)
	got, err := readCertificate(ctx, cfg.DBPath)
	if err != nil || !bytes.Equal(got, a.CertPEM) {
		t.Fatalf("certificate = %q, %v", got, err)
	}

	release, err := storage.Lock(cfg.DBPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := replaceCertificate(ctx, io.Discard, cfg); err == nil || !strings.Contains(err.Error(), "running") {
		t.Errorf("replaced beside a running server: %v", err)
	}
	release()

	var out bytes.Buffer
	if err := replaceCertificate(ctx, &out, cfg); err != nil {
		t.Fatal(err)
	}
	if got, _ := readCertificate(ctx, cfg.DBPath); bytes.Equal(got, a.CertPEM) {
		t.Error("the certificate did not change")
	}
	db, err := storage.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Unlock(ctx, key); err != nil {
		t.Fatal(err)
	}
	if _, created, err := db.TLSAuthority(ctx, key); err != nil || created {
		t.Errorf("after -new: created %v, %v", created, err)
	}
}

func TestOpenCertificatesPublishes(t *testing.T) {
	ctx := context.Background()
	cfg, key, a := newTLSDatabase(t)
	db, err := storage.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	dir := filepath.Join(t.TempDir(), "bin")
	if _, _, err := openCertificates(ctx, db, key, dir, nil); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, tlscert.FileName)
	got, err := os.ReadFile(file) //nolint:gosec // in this test's own directory
	if err != nil || !bytes.Equal(got, a.CertPEM) || bytes.Contains(got, []byte("PRIVATE")) {
		t.Fatalf("published = %q, %v", got, err)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o644 {
		t.Errorf("mode %v, want 0644", st.Mode().Perm())
	}
	if n := expiryNotice(a, time.Now()); n != "" {
		t.Errorf("a new authority already warns: %s", n)
	}
	if n := expiryNotice(a, a.NotAfter().Add(-24*time.Hour)); n == "" {
		t.Error("no warning a day before the end")
	}
}

func TestRunRefusesPlainHTTPBeforeReadingAnything(t *testing.T) {
	t.Setenv("VOIDGRID_URL", "http://voidgrid-secrets:8780")
	t.Setenv("VOIDGRID_ALLOW_HTTP", "")
	for name, err := range map[string]error{
		"run":   runInject([]string{"--token-file", "/nonexistent", "--", "true"}),
		"agent": runAgent([]string{"--out", "/nonexistent"}),
	} {
		if !errors.Is(err, apiclient.ErrPlainHTTP) || !strings.Contains(err.Error(), "https://voidgrid-secrets:8780") {
			t.Errorf("%s = %v", name, err)
		}
	}
	t.Setenv("VOIDGRID_ALLOW_HTTP", "true")
	if err := runInject([]string{"--token-file", "/nonexistent", "--", "true"}); err == nil || errors.Is(err, apiclient.ErrPlainHTTP) {
		t.Errorf("with VOIDGRID_ALLOW_HTTP: %v, want the missing token file", err)
	}
	t.Setenv("VOIDGRID_ALLOW_HTTP", "maybe")
	if err := runInject([]string{"--", "true"}); err == nil || !strings.Contains(err.Error(), "VOIDGRID_ALLOW_HTTP") {
		t.Errorf("an unreadable setting: %v", err)
	}
}
