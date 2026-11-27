package tests

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shoeless0x80/spruce-takehome/internal/id"
	"github.com/shoeless0x80/spruce-takehome/internal/migrate"
	"github.com/shoeless0x80/spruce-takehome/internal/security"
	"github.com/shoeless0x80/spruce-takehome/internal/store"
)

func TestMigrationsApplyTwiceAndEnforceActiveRecovery(t *testing.T) {
	pool := newDB(t)
	ctx := context.Background()
	if err := migrate.Apply(ctx, pool); err != nil {
		t.Fatal(err)
	}

	var indexName string
	if err := pool.QueryRow(ctx, `
		SELECT indexname FROM pg_indexes
		WHERE schemaname = current_schema() AND indexname = 'one_active_recovery'
	`).Scan(&indexName); err != nil {
		t.Fatal(err)
	}

	orgID, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InsertOrg(ctx, pool, orgID, "Clinic"); err != nil {
		t.Fatal(err)
	}
	accountID, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	phone := "+15555550123"
	pw := "stored-phc-not-a-password"
	if err := store.InsertAccount(ctx, pool, store.Account{
		ID: accountID, OrgID: &orgID, Role: "clinician",
		Email: "c@example.test", Phone: &phone, PasswordHash: &pw, CredentialVersion: 1,
	}); err != nil {
		t.Fatal(err)
	}
	agentID, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InsertAgent(ctx, pool, agentID, "Agent", security.HashToken("agent-key"), "agent", nil); err != nil {
		t.Fatal(err)
	}

	plain, sum, err := security.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InsertSession(ctx, pool, sessionID, sum, accountID, 1); err != nil {
		t.Fatal(err)
	}
	got, err := store.FindSessionAccount(ctx, pool, security.HashToken(plain))
	if err != nil || got.ID != accountID {
		t.Fatalf("session lookup: %+v %v", got, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE accounts SET credential_version = credential_version + 1 WHERE id = $1`, accountID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.FindSessionAccount(ctx, pool, security.HashToken(plain)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stale session err = %v", err)
	}

	now := time.Now().UTC()
	cancel1 := security.HashToken("cancel-1")
	rec1, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InsertRecovery(ctx, pool, store.NewRecovery{
		ID: rec1, AccountID: accountID, InitiatedBy: agentID, RequiredApprover: "none",
		TicketID: "T-1", Reason: "caller verified", Verification: []string{"asked name"},
		EmailTokenHash: security.HashToken("email-token"), SMSCodeMAC: []byte("not-the-code"),
		CancelTokenHash: cancel1, Status: "pending",
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	rec2, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	err = store.InsertRecovery(ctx, pool, store.NewRecovery{
		ID: rec2, AccountID: accountID, InitiatedBy: agentID, RequiredApprover: "none",
		TicketID: "T-2", Reason: "second", Verification: []string{},
		CancelTokenHash: security.HashToken("cancel-2"), Status: "pending",
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	})
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" || pgErr.ConstraintName != "one_active_recovery" {
		t.Fatalf("unique violation = %v", err)
	}
}
