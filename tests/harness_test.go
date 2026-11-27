package tests

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shoeless0x80/spruce-takehome/internal/migrate"
)

func databaseURL() string { return os.Getenv("DATABASE_URL") }

func quoteIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// newDB creates a schema, points a pool at it, and applies migrations.
// Each test gets an empty schema. search_path is set on every connection
// because a pool will not keep a session setting from a previous checkout.
func newDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := databaseURL()
	if url == "" {
		t.Skip("DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	schema := "t_" + hex.EncodeToString(raw)
	if strings.ContainsAny(schema, `"'`) {
		t.Fatal("schema name")
	}

	setup, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := setup.Exec(ctx, "CREATE SCHEMA "+quoteIdent(schema)); err != nil {
		setup.Close(ctx)
		t.Fatal(err)
	}
	setup.Close(ctx)

	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	// Enough connections that concurrency tests overlap on the database
	// instead of queueing inside a one-connection pool.
	cfg.MaxConns = 20
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET search_path TO "+quoteIdent(schema))
		if err != nil {
			return err
		}
		_, err = c.Exec(ctx, "SET TIME ZONE 'UTC'")
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dropCancel()
		drop, err := pgx.Connect(dropCtx, url)
		if err != nil {
			return
		}
		defer drop.Close(dropCtx)
		_, _ = drop.Exec(dropCtx, "DROP SCHEMA "+quoteIdent(schema)+" CASCADE")
	})
	if err := migrate.Apply(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool
}
