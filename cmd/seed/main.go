// Seed rebuilds the fake dataset. Credentials are derived from DEMO_KEY and
// only their hashes are stored. This command prints nothing secret.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/shawnbanta/spruce-takehome/internal/demo"
	"github.com/shawnbanta/spruce-takehome/internal/migrate"
	"github.com/shawnbanta/spruce-takehome/internal/store"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "seed: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		return fmt.Errorf("DATABASE_URL is required")
	}
	key := os.Getenv("DEMO_KEY")
	if len(key) < 16 {
		return fmt.Errorf("DEMO_KEY is required and must be at least 16 characters")
	}
	fmt.Fprintln(os.Stderr, "seed: FAKE DATA ONLY. example.test addresses, 555 phone numbers, no real patients.")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	pool, err := store.Connect(ctx, dbURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := migrate.Apply(ctx, pool); err != nil {
		return err
	}
	if err := demo.Reset(ctx, pool, key, time.Now().UTC()); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "seed: demo tables reset. Credentials are derived from DEMO_KEY and were not printed.")
	return nil
}
