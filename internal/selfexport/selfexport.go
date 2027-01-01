// Package selfexport publishes the running executable into a directory so
// other containers can mount it read-only and use `voidgrid-secrets run`
// without a helper container or a custom image.
//
// The server calls it at start-up. The file is replaced atomically (write a
// temporary file beside it, then rename), so a consumer starting at that
// moment sees either the old binary or the new one, never half of one, and a
// process already running the old file keeps its own copy.
package selfexport

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// FileName is the name the executable is published under.
const FileName = "voidgrid-secrets"

// Result describes what Publish did.
type Result struct {
	// Path is the published file.
	Path string
	// Updated is false when the file already held this exact executable.
	Updated bool
}

// Publish copies the executable at src to dir/FileName with mode 0755,
// creating dir (mode 0755) if needed. If the destination already holds
// identical content nothing is written. dir is meant to be mounted into
// other containers, so it must be traversable and the file executable by
// any user.
func Publish(src, dir string) (Result, error) {
	dst := filepath.Join(dir, FileName)
	res := Result{Path: dst}

	if err := openDir(dir); err != nil {
		return res, err
	}

	same, err := sameContent(src, dst)
	if err != nil {
		return res, err
	}
	if same {
		if err := os.Chmod(dst, 0o755); err != nil { //nolint:gosec // see above: an executable other users must be able to run
			return res, fmt.Errorf("set mode of %s: %w", dst, err)
		}
		return res, nil
	}

	in, err := os.Open(src) //nolint:gosec // src is this process's own executable path
	if err != nil {
		return res, fmt.Errorf("open %s: %w", src, err)
	}
	defer func() { _ = in.Close() }()
	if err := replace(dst, in, 0o755); err != nil {
		return res, err
	}
	res.Updated = true
	return res, nil
}

// PublishFile puts a public file called name beside the program, readable
// by any user.
func PublishFile(dir, name string, content []byte) (Result, error) {
	res := Result{Path: filepath.Join(dir, name)}
	if err := openDir(dir); err != nil {
		return res, err
	}
	if old, err := os.ReadFile(res.Path); err == nil && bytes.Equal(old, content) {
		if err := os.Chmod(res.Path, 0o644); err != nil { //nolint:gosec // public, for other users to read
			return res, fmt.Errorf("set mode of %s: %w", res.Path, err)
		}
		return res, nil
	}
	if err := replace(res.Path, bytes.NewReader(content), 0o644); err != nil {
		return res, err
	}
	res.Updated = true
	return res, nil
}

// openDir creates dir, if needed, so that any user can enter it.
func openDir(dir string) error {
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		return nil //nolint:nilerr // writing into it reports anything else
	}
	err := os.MkdirAll(dir, 0o755) //nolint:gosec // consumers running as other users must be able to enter the directory; it holds only public files
	if err == nil {
		err = os.Chmod(dir, 0o755) //nolint:gosec // see above; the server's umask would close it to them
	}
	if err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	return nil
}

// replace writes content beside dst and renames it into place.
func replace(dst string, content io.Reader, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".voidgrid-*")
	if err != nil {
		return fmt.Errorf("write into %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = tmp.Close(); _ = os.Remove(tmpName) }

	if _, err := io.Copy(tmp, content); err != nil {
		cleanup()
		return fmt.Errorf("write %s: %w", dst, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return fmt.Errorf("set mode: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close: %w", err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace %s: %w", dst, err)
	}
	return nil
}

// sameContent reports whether dst exists and holds the same bytes as src.
func sameContent(src, dst string) (bool, error) {
	di, err := os.Stat(dst)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat %s: %w", dst, err)
	}
	si, err := os.Stat(src)
	if err != nil {
		return false, fmt.Errorf("stat %s: %w", src, err)
	}
	if !di.Mode().IsRegular() || di.Size() != si.Size() {
		return false, nil
	}
	a, err := fileHash(src)
	if err != nil {
		return false, err
	}
	b, err := fileHash(dst)
	if err != nil {
		return false, nil //nolint:nilerr // an unreadable destination is simply replaced
	}
	return a == b, nil
}

func fileHash(path string) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	f, err := os.Open(path) //nolint:gosec // paths are this package's own source and destination
	if err != nil {
		return sum, fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, fmt.Errorf("read %s: %w", path, err)
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}
