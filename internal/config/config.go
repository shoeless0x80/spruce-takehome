// Package config reads process environment. Secrets are never logged.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// DevHMACKey is used only when ENV=dev and RECOVERY_HMAC_KEY is unset.
// The prefix is intentionally obvious so it shows up in a config dump.
const DevHMACKey = "DEV-ONLY-INSECURE-RECOVERY-HMAC-KEY-DO-NOT-USE-IN-PROD"

// Config is the process configuration. Cooldown is fixed at 15 minutes by the spec.
type Config struct {
	DatabaseURL      string
	Env              string
	HMACKey          []byte
	DevHMAC          bool
	Port             string
	DemoMode         bool
	DemoKey          string
	RecoveryTTL      time.Duration
	ApprovalTTL      time.Duration
	LostChannelDelay time.Duration
	MaxAttempts      int
	Hold             time.Duration
	AgentHourlyLimit int
	PublicBaseURL    string
	IPPerMin         int
	IPBurst          int
	TrustProxy       string
}

func Load() (Config, error) {
	var c Config
	c.DatabaseURL = os.Getenv("DATABASE_URL")
	if c.DatabaseURL == "" {
		return Config{}, errors.New("DATABASE_URL is required")
	}
	c.Env = strings.ToLower(strings.TrimSpace(os.Getenv("ENV")))
	c.Port = getenv("PORT", "8080")
	key := os.Getenv("RECOVERY_HMAC_KEY")
	if key == "" || key == DevHMACKey {
		if c.Env != "dev" {
			return Config{}, errors.New("RECOVERY_HMAC_KEY is required outside ENV=dev and must not be the dev default")
		}
		c.HMACKey = []byte(DevHMACKey)
		c.DevHMAC = true
	} else {
		c.HMACKey = []byte(key)
	}
	if len(c.HMACKey) < 16 {
		return Config{}, errors.New("RECOVERY_HMAC_KEY must be at least 16 bytes")
	}

	c.DemoMode = envBool("DEMO_MODE")
	c.DemoKey = os.Getenv("DEMO_KEY")
	if c.DemoMode && len(c.DemoKey) < 16 {
		return Config{}, errors.New("DEMO_KEY must be at least 16 characters when DEMO_MODE is true")
	}

	var err error
	if c.RecoveryTTL, err = envDuration("RECOVERY_TTL", 30*time.Minute); err != nil {
		return Config{}, err
	}
	if c.ApprovalTTL, err = envDuration("APPROVAL_TTL", 24*time.Hour); err != nil {
		return Config{}, err
	}
	if c.LostChannelDelay, err = envDuration("LOST_CHANNEL_DELAY", 24*time.Hour); err != nil {
		return Config{}, err
	}
	if c.Hold, err = envDuration("HOLD", 72*time.Hour); err != nil {
		return Config{}, err
	}
	if c.MaxAttempts, err = envInt("MAX_ATTEMPTS", 5); err != nil {
		return Config{}, err
	}
	if c.AgentHourlyLimit, err = envInt("AGENT_HOURLY_LIMIT", 10); err != nil {
		return Config{}, err
	}
	// Production default is 10/min, burst 10. Tests build their own limiter
	// and do not change these defaults to make a race easier to hit.
	if c.IPPerMin, err = envInt("IP_RATE_PER_MIN", 10); err != nil {
		return Config{}, err
	}
	if c.IPBurst, err = envInt("IP_RATE_BURST", 10); err != nil {
		return Config{}, err
	}

	base := os.Getenv("PUBLIC_BASE_URL")
	if base == "" {
		if c.Env != "dev" {
			return Config{}, errors.New("PUBLIC_BASE_URL is required outside ENV=dev")
		}
		base = "http://localhost:8080"
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Config{}, errors.New("PUBLIC_BASE_URL must be an absolute http(s) URL")
	}
	c.PublicBaseURL = strings.TrimRight(base, "/")

	c.TrustProxy = strings.ToLower(strings.TrimSpace(os.Getenv("TRUST_PROXY")))
	if c.TrustProxy != "" && c.TrustProxy != "fly" {
		return Config{}, errors.New("TRUST_PROXY must be empty or \"fly\"")
	}
	return c, nil
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func envInt(key string, def int) (int, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", key)
	}
	return n, nil
}

func envDuration(key string, def time.Duration) (time.Duration, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", key)
	}
	return d, nil
}
