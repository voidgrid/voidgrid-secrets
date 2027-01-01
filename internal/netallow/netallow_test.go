package netallow

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func nets(t *testing.T, s string) []netip.Prefix {
	t.Helper()
	out, err := Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestParse(t *testing.T) {
	got := nets(t, " 192.168.1.77/24, 10.0.0.5 ,fd00::/8,")
	want := []string{"192.168.1.0/24", "10.0.0.5/32", "fd00::/8"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("got %s, want %s", got[i], want[i])
		}
	}
	if got := nets(t, "  "); got != nil {
		t.Errorf("blank = %v", got)
	}
	for _, bad := range []string{",", "lan", "192.168.1.0/33", "10.0.0.0/8 192.168.0.0/16", "::ffff:10.0.0.0/104", "fe80::1%eth0"} {
		if got, err := Parse(bad); err == nil {
			t.Errorf("%q was accepted as %v", bad, got)
		}
	}
}

func TestMiddleware(t *testing.T) {
	const lan, docker = "192.168.1.0/24", "172.20.0.0/16"
	xff := func(v ...string) http.Header { return http.Header{"X-Forwarded-For": v} }
	for _, c := range []struct {
		name, allowed, trusted, peer string
		header                       http.Header
		path                         string
		ok                           bool
	}{
		{name: "no list", peer: "8.8.8.8:1", ok: true},
		{name: "no list, a proxy", peer: "8.8.8.8:1", header: xff("1.1.1.1"), ok: true},
		{name: "allowed", allowed: lan, peer: "192.168.1.5:1", ok: true},
		{name: "allowed, as IPv6 writes it", allowed: lan, peer: "[::ffff:192.168.1.5]:1", ok: true},
		{name: "outside", allowed: lan, peer: "192.168.2.5:1"},
		{name: "IPv6 outside", allowed: lan, peer: "[2001:db8::1]:1"},
		{name: "unreadable peer", allowed: "0.0.0.0/0,::/0", peer: "@"},

		{name: "visitor allowed", allowed: lan, trusted: docker, peer: "172.20.0.2:1", header: xff("192.168.1.5"), ok: true},
		{name: "visitor outside", allowed: lan, trusted: docker, peer: "172.20.0.2:1", header: xff("8.8.8.8")},
		{name: "visitor outside, proxy allowed", allowed: lan + "," + docker, trusted: docker, peer: "172.20.0.2:1", header: xff("8.8.8.8")},
		{name: "made-up first address", allowed: lan, trusted: docker, peer: "172.20.0.2:1", header: xff("192.168.1.5, 8.8.8.8")},
		{name: "made-up address in its own header", allowed: lan, trusted: docker, peer: "172.20.0.2:1", header: xff("192.168.1.5", "8.8.8.8")},
		{name: "two trusted proxies", allowed: lan, trusted: docker, peer: "172.20.0.2:1", header: xff("192.168.1.5, 172.20.0.9"), ok: true},
		{name: "with a port", allowed: lan, trusted: docker, peer: "172.20.0.2:1", header: xff("192.168.1.5:4000"), ok: true},
		{name: "garbage", allowed: lan, trusted: docker, peer: "172.20.0.2:1", header: xff("192.168.1.5, unknown")},
		{name: "empty header", allowed: lan + "," + docker, trusted: docker, peer: "172.20.0.2:1", header: xff("")},
		{name: "another header only", allowed: lan + "," + docker, trusted: docker, peer: "172.20.0.2:1", header: http.Header{"X-Real-Ip": {"192.168.1.5"}}},
		{name: "container beside the proxy", allowed: docker, trusted: docker, peer: "172.20.0.3:1", ok: true},

		{name: "unlisted proxy in an allowed network", allowed: lan + "," + docker, peer: "172.20.0.2:1", header: xff("8.8.8.8")},
		{name: "unlisted proxy, Forwarded", allowed: docker, peer: "172.20.0.2:1", header: http.Header{"Forwarded": {"for=8.8.8.8"}}},
		{name: "visitor faking the header", allowed: lan, trusted: docker, peer: "8.8.8.8:1", header: xff("192.168.1.5")},

		{name: "health check", allowed: lan, peer: "127.0.0.1:1", path: StatusPath, ok: true},
		{name: "health check on its own address", allowed: lan, peer: "10.9.9.9:1", path: StatusPath, ok: true},
		{name: "status from elsewhere", allowed: lan, peer: "8.8.8.8:1", path: StatusPath},
		{name: "status through a local proxy", allowed: lan, peer: "127.0.0.1:1", path: StatusPath, header: xff("8.8.8.8")},
		{name: "loopback, anything else", allowed: lan, peer: "127.0.0.1:1"},
	} {
		reached := false
		h := Middleware(nets(t, c.allowed), nets(t, c.trusted))(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
		if c.path == "" {
			c.path = "/api/v1/env"
		}
		r := httptest.NewRequest(http.MethodGet, c.path, nil)
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(10, 9, 9, 9), Port: 8780}))
		r.RemoteAddr = c.peer
		for k, v := range c.header {
			r.Header[k] = v
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if reached != c.ok {
			t.Errorf("%s: let through = %v, want %v", c.name, reached, c.ok)
		}
		if !c.ok {
			var body struct{ Detail string }
			if err := json.Unmarshal(rec.Body.Bytes(), &body); rec.Code != http.StatusBadRequest || err != nil || body.Detail == "" {
				t.Errorf("%s: %d %q, want a 400 with a detail", c.name, rec.Code, rec.Body)
			}
		}
	}
}

func TestRefusalsAreLoggedOncePerMinute(t *testing.T) {
	l := &refusals{last: map[netip.Addr]time.Time{}}
	now := time.Now()
	a := netip.MustParseAddr("8.8.8.8")
	if !l.shouldLog(a, now) || l.shouldLog(a, now.Add(time.Second)) || !l.shouldLog(a, now.Add(logEvery)) {
		t.Error("want the first, not the second, and the one a minute later")
	}
	for i := range 2 * maxAddresses {
		l.shouldLog(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), now.Add(logEvery))
	}
	if len(l.last) > maxAddresses {
		t.Errorf("%d addresses kept", len(l.last))
	}
	if !l.shouldLog(netip.MustParseAddr("9.9.9.9"), now.Add(3*logEvery)) || len(l.last) != 1 {
		t.Errorf("old addresses were not dropped: %d", len(l.last))
	}
}
