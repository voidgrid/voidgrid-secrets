package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/voidgrid/voidgrid-secrets/internal/storage"
)

func TestHealthcheckServer(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/setup/status" {
			t.Errorf("asked for %s", r.URL.Path)
		}
		w.WriteHeader(status)
	}))
	addr := strings.TrimPrefix(srv.URL, "http://")
	port := addr[strings.LastIndex(addr, ":"):]

	for _, listen := range []string{addr, port, "0.0.0.0" + port, "[::]" + port} {
		t.Setenv("VOIDGRID_LISTEN_ADDR", listen)
		if err := runHealthcheck(nil); err != nil {
			t.Errorf("listen address %s: %v", listen, err)
		}
	}
	status = http.StatusInternalServerError
	if err := runHealthcheck(nil); err == nil {
		t.Error("a server answering 500 passed")
	}
	srv.Close()
	if err := runHealthcheck(nil); err == nil {
		t.Error("a stopped server passed")
	}
	if err := runHealthcheck([]string{"agent"}); err == nil {
		t.Error("a stray argument was ignored")
	}
}

func TestHealthcheckAgent(t *testing.T) {
	ready := filepath.Join(t.TempDir(), "ready")
	args := []string{"-agent", "-ready-file", ready}
	if err := runHealthcheck(args); err == nil {
		t.Error("passed without a ready file")
	}
	if err := os.WriteFile(ready, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(args); err != nil {
		t.Error(err)
	}
}

func TestExport(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if err := runExport(nil); err == nil {
		t.Error("ran without a directory")
	}
	for range 2 {
		if err := runExport([]string{dir}); err != nil {
			t.Fatal(err)
		}
	}
	st, err := os.Stat(filepath.Join(dir, "voidgrid-secrets"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o755 {
		t.Errorf("mode %v, want 0755", st.Mode().Perm())
	}
}

func TestCheckDB(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "voidgrid.db")

	if err := runCheckDB([]string{"-db", path}); err == nil {
		t.Error("a missing database passed")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("the check created a database")
	}

	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	repo := storage.NewSecretRepo(db, bytes.Repeat([]byte{7}, 32))
	if _, err := repo.Create(ctx, "one", []byte("value")); err != nil {
		t.Fatal(err)
	}

	check := func(when string) {
		t.Helper()
		var out bytes.Buffer
		if err := checkDB(ctx, &out, path); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if got := strings.Fields(out.String()); got[0] != "secrets" || got[1] != "1" || got[len(got)-1] != "ok" {
			t.Errorf("%s: got %q", when, out.String())
		}
	}
	check("while the server has it open")
	db.Close()
	check("after the server closed it")

	t.Chdir(filepath.Dir(path))
	if err := runCheckDB([]string{"-db", filepath.Base(path)}); err != nil {
		t.Errorf("a relative path: %v", err)
	}

	if err := os.WriteFile(path, []byte("this is not a database, just some text"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkDB(ctx, &bytes.Buffer{}, path); err == nil {
		t.Error("a damaged file passed")
	}
}
