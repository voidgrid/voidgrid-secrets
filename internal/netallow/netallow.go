// Package netallow limits which networks may use the server at all
// (VOIDGRID_ALLOWED_NETS), on top of HTTPS and signing in.
package netallow

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Parse reads a comma-separated list of networks (192.168.1.0/24) and
// single addresses. Blank means none. A list that names nothing is an
// error, so a typo can't switch the limit off.
func Parse(s string) ([]netip.Prefix, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			addr, addrErr := netip.ParseAddr(part)
			if addrErr != nil || addr.Zone() != "" {
				return nil, fmt.Errorf("%q is not a network like 192.168.1.0/24 or an address", part)
			}
			addr = addr.Unmap()
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("%q: write it as an IPv4 network", part)
		}
		out = append(out, p.Masked())
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%q names no network", s)
	}
	return out, nil
}

// StatusPath is public and says only whether setup is done. The server's
// own health check may always ask for it.
const StatusPath = "/api/v1/setup/status"

// Middleware refuses requests from outside the allowed networks. With none
// given it allows everyone. Behind one of the trusted proxies, the visitor
// is the address that proxy reports in X-Forwarded-For.
//
// The refusal is a 400 because the agent deletes the files it delivered on
// a 401 or 403, and a mistake in the list must not do that.
func Middleware(allowed, trusted []netip.Prefix) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if len(allowed) == 0 {
			return next
		}
		refused := &refusals{last: map[netip.Addr]time.Time{}}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			peer, err := parseAddr(r.RemoteAddr)
			if err == nil && isHealthcheck(r, peer) {
				next.ServeHTTP(w, r)
				return
			}
			visitor := peer
			if err == nil {
				visitor, err = visitorOf(r, peer, trusted)
			}
			if err == nil && contains(allowed, visitor) {
				next.ServeHTTP(w, r)
				return
			}
			if err == nil {
				err = errors.New("it is not in VOIDGRID_ALLOWED_NETS")
			}
			if refused.shouldLog(visitor, time.Now()) {
				log.Printf("refused a request from %s: %v", visitor, err) //nolint:gosec // a parsed address and our own fixed texts, nothing as the visitor sent it
			}
			refuse(w, r)
		})
	}
}

// visitorOf returns who made the request. Only a trusted proxy is believed
// about that. Each proxy appends the address it saw, so the list is read
// from the end, up to the first address that isn't a trusted proxy's:
// anything before it could have been made up by the visitor. On an error
// the address returned is the one to log.
func visitorOf(r *http.Request, peer netip.Addr, trusted []netip.Prefix) (netip.Addr, error) {
	if !isForwarded(r) {
		return peer, nil
	}
	if !contains(trusted, peer) {
		// Treating the proxy itself as the visitor would let everyone
		// behind it in as soon as its network is allowed.
		return peer, errors.New("it passes on requests for others, but is not in VOIDGRID_TRUSTED_PROXIES")
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	visitor := peer
	for i := len(hops) - 1; i >= 0; i-- {
		addr, err := parseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return peer, errors.New("this proxy sent no usable X-Forwarded-For header")
		}
		visitor = addr
		if !contains(trusted, addr) {
			break
		}
	}
	return visitor, nil
}

func isForwarded(r *http.Request) bool {
	for _, name := range []string{"X-Forwarded-For", "X-Real-Ip", "Forwarded"} {
		if len(r.Header.Values(name)) > 0 {
			return true
		}
	}
	return false
}

// isHealthcheck reports whether this host itself asks for the status.
func isHealthcheck(r *http.Request, peer netip.Addr) bool {
	if r.URL.Path != StatusPath || isForwarded(r) {
		return false
	}
	if peer.IsLoopback() {
		return true
	}
	local, ok := r.Context().Value(http.LocalAddrContextKey).(interface{ String() string })
	if !ok {
		return false
	}
	addr, err := parseAddr(local.String())
	return err == nil && addr == peer
}

// parseAddr accepts an address with or without a port.
func parseAddr(s string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		ap, apErr := netip.ParseAddrPort(s)
		if apErr != nil {
			return netip.Addr{}, err
		}
		addr = ap.Addr()
	}
	return addr.Unmap().WithZone(""), nil
}

func contains(nets []netip.Prefix, addr netip.Addr) bool {
	for _, n := range nets {
		if n.Contains(addr) {
			return true
		}
	}
	return false
}

func refuse(w http.ResponseWriter, r *http.Request) {
	const msg = "This server does not accept connections from your network. Its log says which address it saw."
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{"title": "Bad Request", "status": http.StatusBadRequest, "detail": msg})
}

const (
	logEvery     = time.Minute
	maxAddresses = 1000
)

// refusals keeps an address that keeps trying from filling the log.
type refusals struct {
	mu   sync.Mutex
	last map[netip.Addr]time.Time
}

func (l *refusals) shouldLog(addr netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if t, ok := l.last[addr]; ok && now.Sub(t) < logEvery {
		return false
	}
	if len(l.last) >= maxAddresses {
		for a, t := range l.last {
			if now.Sub(t) >= logEvery {
				delete(l.last, a)
			}
		}
		if len(l.last) >= maxAddresses {
			return false
		}
	}
	l.last[addr] = now
	return true
}
