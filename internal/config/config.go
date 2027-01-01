// Package config loads voidgrid-secrets runtime configuration from
// environment variables, matching the docker-compose/automated deployment
// use case described in the project's design notes.
package config

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"

	"github.com/voidgrid/voidgrid-secrets/internal/netallow"
)

// Config holds runtime configuration for the voidgrid-secrets service.
type Config struct {
	// ListenAddr is the address the API and web server binds to. It speaks
	// HTTPS.
	ListenAddr string

	// DBPath is the SQLite database file.
	DBPath string

	// RootKeyPath is the path to the 0600 root encryption key file used to
	// unseal the secret store on startup.
	RootKeyPath string

	// ExportDir is where the server publishes its own executable at start,
	// for other containers to mount and run `voidgrid-secrets run` from.
	// Empty disables it. Default: a "bin" directory beside the database.
	ExportDir string

	// AllowHTTP makes the port accept plain HTTP from machine tokens beside
	// HTTPS, while containers are being moved to HTTPS.
	AllowHTTP bool

	// AllowedNets are the networks that may use the server at all. None
	// means everyone may.
	AllowedNets []netip.Prefix

	// TrustedProxies are the reverse proxies believed about who the visitor
	// is, when checking AllowedNets.
	TrustedProxies []netip.Prefix
}

// Load builds a Config from environment variables, applying defaults for
// anything unset.
func Load() (Config, error) {
	allowHTTP, err := AllowHTTP()
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		ListenAddr:  getEnv("VOIDGRID_LISTEN_ADDR", ":8780"),
		DBPath:      getEnv("VOIDGRID_DB_PATH", "/data/voidgrid.db"),
		RootKeyPath: getEnv("VOIDGRID_ROOT_KEY_PATH", "/run/secrets/voidgrid-root-key"),
		AllowHTTP:   allowHTTP,
	}
	if cfg.AllowedNets, err = networks("VOIDGRID_ALLOWED_NETS"); err != nil {
		return Config{}, err
	}
	if cfg.TrustedProxies, err = networks("VOIDGRID_TRUSTED_PROXIES"); err != nil {
		return Config{}, err
	}
	// An explicitly empty VOIDGRID_EXPORT_DIR switches the export off, so
	// this reads the variable directly instead of treating "" as unset.
	if v, set := os.LookupEnv("VOIDGRID_EXPORT_DIR"); set {
		cfg.ExportDir = v
	} else {
		cfg.ExportDir = filepath.Join(filepath.Dir(cfg.DBPath), "bin")
	}
	return cfg, nil
}

func networks(key string) ([]netip.Prefix, error) {
	nets, err := netallow.Parse(os.Getenv(key))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return nets, nil
}

// AllowHTTP reads VOIDGRID_ALLOW_HTTP, which the server and, separately,
// each `run` or `agent` needs for plain HTTP.
func AllowHTTP() (bool, error) {
	v := os.Getenv("VOIDGRID_ALLOW_HTTP")
	if v == "" {
		return false, nil
	}
	allow, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("VOIDGRID_ALLOW_HTTP is %q: want true or false", v)
	}
	return allow, nil
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
