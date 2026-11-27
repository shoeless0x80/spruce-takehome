package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/shoeless0x80/spruce-takehome/internal/clock"
	"github.com/shoeless0x80/spruce-takehome/internal/config"
	"github.com/shoeless0x80/spruce-takehome/internal/httpapi"
	"github.com/shoeless0x80/spruce-takehome/internal/migrate"
	"github.com/shoeless0x80/spruce-takehome/internal/notify"
	"github.com/shoeless0x80/spruce-takehome/internal/recovery"
	"github.com/shoeless0x80/spruce-takehome/internal/store"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)
	if err := run(logger); err != nil {
		logger.Error("shutdown", "err", err.Error())
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.DevHMAC {
		logger.Warn("RECOVERY_HMAC_KEY is the DEV-ONLY default. Do not use ENV=dev outside a local demo.")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Connect retries the first ping. Fly's developer-plan Postgres pauses
	// after idle and refuses that first connection while it wakes.
	pool, err := store.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := migrate.Apply(ctx, pool); err != nil {
		return err
	}

	svc, err := recovery.New(store.New(pool), clock.Real{}, recovery.Config{
		HMACKey:          cfg.HMACKey,
		RecoveryTTL:      cfg.RecoveryTTL,
		ApprovalTTL:      cfg.ApprovalTTL,
		LostChannelDelay: cfg.LostChannelDelay,
		MaxAttempts:      cfg.MaxAttempts,
		Hold:             cfg.Hold,
		AgentHourlyLimit: cfg.AgentHourlyLimit,
		PublicBaseURL:    cfg.PublicBaseURL,
	}, notify.Outbox{})
	if err != nil {
		return err
	}

	handler := httpapi.New(svc, httpapi.Config{
		Logger:     logger,
		DemoMode:   cfg.DemoMode,
		DemoKey:    cfg.DemoKey,
		IPPerMin:   cfg.IPPerMin,
		IPBurst:    cfg.IPBurst,
		TrustProxy: cfg.TrustProxy,
	})
	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		// WriteTimeout covers the handler, including argon2id.
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "port", cfg.Port, "demo", cfg.DemoMode)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
	case err := <-errCh:
		return err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}
