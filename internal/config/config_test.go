package config

import "testing"

func TestHMACKeyRequiredOutsideDev(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("ENV", "")
	t.Setenv("RECOVERY_HMAC_KEY", "")
	t.Setenv("PUBLIC_BASE_URL", "http://localhost:8080")
	if _, err := Load(); err == nil {
		t.Fatal("missing key accepted")
	}
	t.Setenv("RECOVERY_HMAC_KEY", DevHMACKey)
	if _, err := Load(); err == nil {
		t.Fatal("dev key accepted outside dev")
	}
}

func TestDevDefaultIsAllowedOnlyInDev(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("ENV", "dev")
	t.Setenv("RECOVERY_HMAC_KEY", "")
	t.Setenv("DEMO_MODE", "")
	t.Setenv("PUBLIC_BASE_URL", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DevHMAC || string(cfg.HMACKey) != DevHMACKey {
		t.Fatal("dev default not applied")
	}
	if cfg.PublicBaseURL != "http://localhost:8080" {
		t.Fatalf("base %s", cfg.PublicBaseURL)
	}
	if cfg.IPPerMin != 10 || cfg.IPBurst != 10 {
		t.Fatalf("ip limit %d/%d", cfg.IPPerMin, cfg.IPBurst)
	}
}
