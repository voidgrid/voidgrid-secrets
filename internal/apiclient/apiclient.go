// Package apiclient is how this program's own client side (`run`, `agent`
// and the healthcheck) connects to the server: over HTTPS, always checking
// who answers before the machine token is sent.
package apiclient

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/tlscert"
)

// ErrPlainHTTP is returned, before anything is sent, for an http:// address
// when Options.AllowHTTP is off.
var ErrPlainHTTP = errors.New("plain HTTP is refused, because the token and the secrets would cross the network unencrypted")

// Options configures New.
type Options struct {
	// CAFile is the server's published certificate. Empty means the one
	// beside this program, if there is one.
	CAFile string
	// CAPEM is used instead of any file when set.
	CAPEM []byte
	// AllowHTTP permits http:// addresses.
	AllowHTTP bool
	// NoProxy ignores the proxy settings in the environment.
	NoProxy bool
	Timeout time.Duration
}

// CheckURL reports whether raw is an address New's client would connect to.
func CheckURL(raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("the server address %q must look like https://voidgrid-secrets:8780", raw)
	}
	if u.Scheme == "http" && !allowHTTP {
		return fmt.Errorf("%w. Change the address to https://%s, or set VOIDGRID_ALLOW_HTTP=true here for as long as you need it", ErrPlainHTTP, u.Host)
	}
	return nil
}

// New returns a client that accepts the server in one of two ways: its
// certificate comes from the published authority and carries
// tlscert.ServerName, or it passes the normal check for the address used
// (a reverse proxy with a public certificate). With an explicit CAFile the
// normal check uses that file instead of the system's authorities.
func New(o Options) *http.Client {
	return &http.Client{Timeout: o.Timeout, Transport: &transport{o: o, plain: o.baseTransport(nil)}}
}

func (o Options) baseTransport(cfg *tls.Config) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone() //nolint:forcetypeassert // documented type
	t.TLSClientConfig = cfg
	if o.NoProxy {
		t.Proxy = nil
	}
	return t
}

type transport struct {
	o     Options
	plain *http.Transport

	mu     sync.Mutex
	loaded bool
	pem    []byte
	own    *http.Transport // nil without a published certificate
	normal *http.Transport
	// normalFirst remembers that the normal check is the one that passes
	// here, to spare the server a failed connection every time.
	normalFirst bool
}

// RoundTrip sees every request, including those that follow a redirect.
func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		if !t.o.AllowHTTP {
			return nil, ErrPlainHTTP
		}
		return t.plain.RoundTrip(req)
	}
	own, normal, normalFirst, file, err := t.transports()
	if err != nil {
		return nil, err
	}
	if own == nil {
		resp, err := normal.RoundTrip(req)
		if isCertError(err) {
			return nil, fmt.Errorf("%w. If this is voidgrid-secrets itself and not a reverse proxy, its %s was not found beside this program; set VOIDGRID_CA_FILE to it", err, tlscert.FileName)
		}
		return resp, err
	}
	first, second := own, normal
	if normalFirst {
		first, second = normal, own
	}
	resp, err := first.RoundTrip(req)
	if !isCertError(err) || (req.Body != nil && req.Body != http.NoBody) {
		return resp, err
	}
	// Nothing was sent: the check comes before the request.
	resp, err2 := second.RoundTrip(req)
	if !isCertError(err2) {
		if err2 == nil {
			t.mu.Lock()
			t.normalFirst = second == normal
			t.mu.Unlock()
		}
		return resp, err2
	}
	ownErr, normalErr := err, err2
	if normalFirst {
		ownErr, normalErr = err2, err
	}
	return nil, fmt.Errorf("the server at %s is not the one %s belongs to (%w), and the normal check for that address failed too: %w", req.URL.Host, file, ownErr, normalErr)
}

func isCertError(err error) bool {
	var certErr *tls.CertificateVerificationError
	return errors.As(err, &certErr)
}

// transports reads the published certificate again for every request, so
// one that appears or changes while this runs is picked up.
func (t *transport) transports() (own, normal *http.Transport, normalFirst bool, file string, err error) {
	raw, file, err := t.publishedCert()
	if err != nil {
		return nil, nil, false, file, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.loaded && bytes.Equal(raw, t.pem) {
		return t.own, t.normal, t.normalFirst, file, nil
	}
	normalCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	own = nil
	if raw != nil {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return nil, nil, false, file, fmt.Errorf("%s holds no certificate", file)
		}
		own = t.o.baseTransport(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: tlscert.ServerName})
		if t.o.CAFile != "" || t.o.CAPEM != nil {
			normalCfg.RootCAs = pool
		}
	}
	for _, old := range []*http.Transport{t.own, t.normal} {
		if old != nil {
			old.CloseIdleConnections()
		}
	}
	t.own, t.normal, t.normalFirst, t.pem, t.loaded = own, t.o.baseTransport(normalCfg), false, raw, true
	return t.own, t.normal, t.normalFirst, file, nil
}

func (t *transport) publishedCert() (raw []byte, file string, err error) {
	if t.o.CAPEM != nil {
		return t.o.CAPEM, "the server's certificate", nil
	}
	if t.o.CAFile != "" {
		raw, err = os.ReadFile(t.o.CAFile)
		if err != nil {
			return nil, t.o.CAFile, fmt.Errorf("read the server's certificate: %w", err)
		}
		return raw, t.o.CAFile, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, "", nil //nolint:nilerr // no published certificate; the normal check applies
	}
	return certBeside(exe)
}

func certBeside(exe string) (raw []byte, file string, err error) {
	file = filepath.Join(filepath.Dir(exe), tlscert.FileName)
	raw, err = os.ReadFile(file) //nolint:gosec // beside this program; whoever can change it can change the program
	if errors.Is(err, fs.ErrNotExist) {
		return nil, file, nil
	}
	if err != nil {
		return nil, file, fmt.Errorf("read the server's certificate: %w", err)
	}
	return raw, file, nil
}
