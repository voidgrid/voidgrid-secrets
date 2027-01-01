package config

import (
	"strings"
	"testing"
)

func TestLoadReadsTheNetworkLists(t *testing.T) {
	t.Setenv("VOIDGRID_ALLOWED_NETS", "192.168.1.0/24,10.0.0.1")
	t.Setenv("VOIDGRID_TRUSTED_PROXIES", "172.20.0.0/16")
	cfg, err := Load()
	if err != nil || len(cfg.AllowedNets) != 2 || len(cfg.TrustedProxies) != 1 {
		t.Fatalf("Load = %+v, %v", cfg, err)
	}
	for _, name := range []string{"VOIDGRID_TRUSTED_PROXIES", "VOIDGRID_ALLOWED_NETS"} {
		t.Setenv(name, "lan")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("a bad %s: %v", name, err)
		}
	}
}
