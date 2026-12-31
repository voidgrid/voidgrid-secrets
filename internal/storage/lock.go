package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// ErrInUse is returned by Lock when another process holds the lock.
var ErrInUse = errors.New("storage: a voidgrid-secrets server is running on this database")

// Lock claims the database at path for a server, or for a command that
// must not run beside one, waiting up to wait for it to be free. The
// operating system releases it if the process dies.
func Lock(path string, wait time.Duration) (release func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("storage: create database directory: %w", err)
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // beside the operator-configured database
	if err != nil {
		return nil, fmt.Errorf("storage: open lock file: %w - the database's directory must be writable by this user", err)
	}
	deadline := time.Now().Add(wait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("storage: lock database: %w", err)
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, ErrInUse
		}
		time.Sleep(100 * time.Millisecond)
	}
}
