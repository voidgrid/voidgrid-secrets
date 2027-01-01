package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/voidgrid/voidgrid-secrets/internal/agent"
	"github.com/voidgrid/voidgrid-secrets/internal/apiclient"
	"github.com/voidgrid/voidgrid-secrets/internal/config"
)

// healthcheckTimeout stays below the 5 seconds the image gives the check.
const healthcheckTimeout = 4 * time.Second

// runHealthcheck implements "voidgrid-secrets healthcheck", run by Docker
// inside the container, so the image needs no shell or wget. It asks the
// server on this host for its status; with -agent it instead checks that
// the agent has written every target.
func runHealthcheck(args []string) error {
	fset := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	isAgent := fset.Bool("agent", false, "check the agent instead of the server")
	readyFile := fset.String("ready-file", agent.DefaultReadyFile, "with -agent: the agent's ready file")
	if err := fset.Parse(args); err != nil {
		return err
	}
	if fset.NArg() > 0 {
		return fmt.Errorf("healthcheck: unexpected argument %q", fset.Arg(0))
	}
	if *isAgent {
		return checkAgent(*readyFile)
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	return checkServer(cfg)
}

func checkAgent(readyFile string) error {
	st, err := os.Stat(readyFile)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("healthcheck: the agent has not written every target yet")
	}
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("healthcheck: %s is not a file", readyFile)
	}
	return nil
}

// checkServer asks for the status route, which needs no sign-in and only
// answers once the database is open and migrated.
func checkServer(cfg config.Config) error {
	host, port, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("healthcheck: listen address %q: %w", cfg.ListenAddr, err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "localhost"
	}
	ctx, cancel := context.WithTimeout(context.Background(), healthcheckTimeout)
	defer cancel()
	certPEM, err := readCertificate(ctx, cfg.DBPath)
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	url := "https://" + net.JoinHostPort(host, port) + "/api/v1/setup/status"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	resp, err := apiclient.New(apiclient.Options{CAPEM: certPEM, NoProxy: true}).Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: the server answered %s", resp.Status)
	}
	return nil
}
