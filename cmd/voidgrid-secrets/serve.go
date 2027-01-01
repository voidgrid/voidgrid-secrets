package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

// serve answers on ln until ctx is done, then finishes open requests. The
// port speaks HTTPS only; allowHTTP makes it accept plain HTTP as well,
// told apart by the first byte of each connection.
func serve(ctx context.Context, ln net.Listener, handler http.Handler, tlsCfg *tls.Config, allowHTTP bool) error {
	secure := newHTTPServer(handler)
	secure.TLSConfig = tlsCfg
	servers := []*http.Server{secure}
	errs := make(chan error, 2)
	if allowHTTP {
		plain := newHTTPServer(handler)
		servers = append(servers, plain)
		tlsLn, plainLn := splitListener(ln)
		go func() { errs <- secure.ServeTLS(tlsLn, "", "") }()
		go func() { errs <- plain.Serve(plainLn) }()
	} else {
		go func() { errs <- secure.ServeTLS(ln, "", "") }()
	}

	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
	}
	log.Printf("shutting down")
	shutdownCtx, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	var failed error
	for _, s := range servers {
		if err := s.Shutdown(shutdownCtx); err != nil {
			failed = errors.Join(failed, fmt.Errorf("shutdown: %w", err))
		}
	}
	return failed
}

func newHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler: handler,
		// Bound how long a client can hold a connection without finishing
		// a request (slowloris). Every request here is small and quick.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// tlsHandshake is the first byte a TLS client sends; no HTTP request can
// start with it.
const tlsHandshake = 0x16

// firstByteTimeout bounds how long a connection may stay silent before it
// is known what it speaks.
const firstByteTimeout = 10 * time.Second

func splitListener(ln net.Listener) (tlsLn, plainLn net.Listener) {
	done := make(chan struct{})
	var once sync.Once
	stop := func() error {
		var err error
		once.Do(func() { close(done); err = ln.Close() })
		return err
	}
	secure := &sortedListener{addr: ln.Addr(), conns: make(chan net.Conn), done: done, stop: stop}
	plain := &sortedListener{addr: ln.Addr(), conns: make(chan net.Conn), done: done, stop: stop}
	go func() {
		for {
			conn, err := ln.Accept()
			if errors.Is(err, net.ErrClosed) {
				_ = stop()
				return
			}
			if err != nil {
				log.Printf("accept: %v", err)
				time.Sleep(100 * time.Millisecond) // out of file descriptors, for example
				continue
			}
			go sortConn(conn, secure, plain)
		}
	}()
	return secure, plain
}

func sortConn(conn net.Conn, secure, plain *sortedListener) {
	first := make([]byte, 1)
	_ = conn.SetReadDeadline(time.Now().Add(firstByteTimeout))
	if _, err := io.ReadFull(conn, first); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	to := plain
	if first[0] == tlsHandshake {
		to = secure
	}
	select {
	case to.conns <- &peekedConn{Conn: conn, first: first}:
	case <-to.done:
		_ = conn.Close()
	}
}

// sortedListener hands out the connections of one kind.
type sortedListener struct {
	addr  net.Addr
	conns chan net.Conn
	done  chan struct{}
	stop  func() error
}

func (l *sortedListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *sortedListener) Close() error   { return l.stop() }
func (l *sortedListener) Addr() net.Addr { return l.addr }

// peekedConn gives back the byte that was read to tell what it speaks.
type peekedConn struct {
	net.Conn
	first []byte
}

func (c *peekedConn) Read(b []byte) (int, error) {
	if len(c.first) > 0 && len(b) > 0 {
		n := copy(b, c.first)
		c.first = c.first[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}
