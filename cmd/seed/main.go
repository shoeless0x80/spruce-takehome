// Seed inserts fake Spruce demo rows and prints credentials on stdout.
// It deletes only the fixed demo ids below. It does not touch any other row.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/shawnbanta/spruce-takehome/internal/id"
	"github.com/shawnbanta/spruce-takehome/internal/migrate"
	"github.com/shawnbanta/spruce-takehome/internal/security"
	"github.com/shawnbanta/spruce-takehome/internal/store"
)

// Fixed ids so a reviewer can re-seed without the README going stale.
// Every address is example.test and every phone is a 555 reserved number.
const (
	orgTwo  = "11111111-1111-4111-8111-111111111111"
	orgSolo = "22222222-2222-4222-8222-222222222222"

	adminA  = "11111111-1111-4111-8111-aaaaaaaaaaa1"
	adminB  = "11111111-1111-4111-8111-aaaaaaaaaaa2"
	clin    = "11111111-1111-4111-8111-ccccccccccc1"
	clinNo  = "11111111-1111-4111-8111-ccccccccccc2"
	solo    = "22222222-2222-4222-8222-aaaaaaaaaaa1"
	patient = "33333333-3333-4333-8333-aaaaaaaaaaa1"

	agentID   = "44444444-4444-4444-8444-aaaaaaaaaaa1"
	linkedID  = "44444444-4444-4444-8444-aaaaaaaaaaa2"
	seniorID  = "44444444-4444-4444-8444-bbbbbbbbbbb1"
	senior2ID = "44444444-4444-4444-8444-bbbbbbbbbbb2"

	demoPassword = "initial-password-1"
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

	// One hash, reused. Argon2id is deliberately slow.
	phc, err := security.HashPassword(demoPassword)
	if err != nil {
		return err
	}
	pw := phc

	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	accountIDs := []string{adminA, adminB, clin, clinNo, solo, patient}
	agentIDs := []string{agentID, linkedID, seniorID, senior2ID}

	// Cast through text so the parameter stays a text array. The values are
	// still parameters; nothing here is concatenated into the statement.
	if _, err := tx.Exec(ctx, `DELETE FROM outbox WHERE payload->>'account_id' = ANY($1)`, accountIDs); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM audit_log WHERE account_id::text = ANY($1)`, accountIDs); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM recoveries
		WHERE account_id::text = ANY($1) OR initiated_by::text = ANY($2)
	`, accountIDs, agentIDs); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE account_id::text = ANY($1)`, accountIDs); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM agents WHERE id::text = ANY($1) OR linked_account_id::text = ANY($2)
	`, agentIDs, accountIDs); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM accounts WHERE id::text = ANY($1)`, accountIDs); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM orgs WHERE id::text = ANY($1)`, []string{orgTwo, orgSolo}); err != nil {
		return err
	}

	if err := store.InsertOrg(ctx, tx, orgTwo, "Two Admin Clinic"); err != nil {
		return err
	}
	if err := store.InsertOrg(ctx, tx, orgSolo, "Solo Admin Clinic"); err != nil {
		return err
	}

	orgTwoP := orgTwo
	orgSoloP := orgSolo
	phone := func(s string) *string { return &s }
	accounts := []store.Account{
		{ID: adminA, OrgID: &orgTwoP, Role: "org_admin", Email: "admin.a@example.test", Phone: phone("+15555550101"), PasswordHash: &pw, CredentialVersion: 1},
		{ID: adminB, OrgID: &orgTwoP, Role: "org_admin", Email: "admin.b@example.test", Phone: phone("+15555550102"), PasswordHash: &pw, CredentialVersion: 1},
		{ID: clin, OrgID: &orgTwoP, Role: "clinician", Email: "clinician@example.test", Phone: phone("+15555550103"), PasswordHash: &pw, CredentialVersion: 1},
		{ID: clinNo, OrgID: &orgTwoP, Role: "clinician", Email: "nophone@example.test", Phone: nil, PasswordHash: &pw, CredentialVersion: 1},
		{ID: solo, OrgID: &orgSoloP, Role: "org_admin", Email: "solo.admin@example.test", Phone: phone("+15555550104"), PasswordHash: &pw, CredentialVersion: 1},
		{ID: patient, OrgID: nil, Role: "patient", Email: "patient@example.test", Phone: phone("+15555550100"), PasswordHash: &pw, CredentialVersion: 1},
	}
	for _, a := range accounts {
		if err := store.InsertAccount(ctx, tx, a); err != nil {
			return err
		}
	}

	type agentSpec struct {
		id, name, role string
		linked         *string
	}
	patientP := patient
	agents := []agentSpec{
		{agentID, "Demo Agent", "agent", nil},
		{linkedID, "Demo Agent Linked To Patient", "agent", &patientP},
		{seniorID, "Demo Senior", "senior", nil},
		{senior2ID, "Demo Senior Two", "senior", nil},
	}
	keys := map[string]string{}
	for _, a := range agents {
		plain, sum, err := security.NewToken()
		if err != nil {
			return err
		}
		if err := store.InsertAgent(ctx, tx, a.id, a.name, sum, a.role, a.linked); err != nil {
			return err
		}
		keys[a.id] = plain
	}

	sessions := []struct {
		accountID string
		env       string
	}{
		{patient, "PATIENT_SESSION"},
		{adminA, "COADMIN_A_SESSION"},
		{adminB, "COADMIN_B_SESSION"},
		{solo, "SOLO_ADMIN_SESSION"},
		{clin, "CLINICIAN_SESSION"},
	}
	sessionPlain := map[string]string{}
	for _, s := range sessions {
		sid, err := id.New()
		if err != nil {
			return err
		}
		plain, sum, err := security.NewToken()
		if err != nil {
			return err
		}
		if err := store.InsertSession(ctx, tx, sid, sum, s.accountID, 1); err != nil {
			return err
		}
		sessionPlain[s.env] = plain
	}

	if err := tx.Commit(ctx); err != nil {
		return err
	}

	// stdout is KEY=VALUE so a shell can eval it. Secrets are not written to stderr.
	fmt.Printf("PATIENT_ID=%s\n", patient)
	fmt.Printf("PATIENT_SESSION=%s\n", sessionPlain["PATIENT_SESSION"])
	fmt.Printf("COADMIN_A_ID=%s\n", adminA)
	fmt.Printf("COADMIN_A_SESSION=%s\n", sessionPlain["COADMIN_A_SESSION"])
	fmt.Printf("COADMIN_B_ID=%s\n", adminB)
	fmt.Printf("COADMIN_B_SESSION=%s\n", sessionPlain["COADMIN_B_SESSION"])
	fmt.Printf("SOLO_ADMIN_ID=%s\n", solo)
	fmt.Printf("SOLO_ADMIN_SESSION=%s\n", sessionPlain["SOLO_ADMIN_SESSION"])
	fmt.Printf("CLINICIAN_ID=%s\n", clin)
	fmt.Printf("CLINICIAN_SESSION=%s\n", sessionPlain["CLINICIAN_SESSION"])
	fmt.Printf("CLINICIAN_NO_PHONE_ID=%s\n", clinNo)
	fmt.Printf("AGENT_ID=%s\n", agentID)
	fmt.Printf("AGENT_KEY=%s\n", keys[agentID])
	fmt.Printf("LINKED_AGENT_ID=%s\n", linkedID)
	fmt.Printf("LINKED_AGENT_KEY=%s\n", keys[linkedID])
	fmt.Printf("SENIOR_AGENT_ID=%s\n", seniorID)
	fmt.Printf("SENIOR_AGENT_KEY=%s\n", keys[seniorID])
	fmt.Printf("SENIOR_AGENT_2_ID=%s\n", senior2ID)
	fmt.Printf("SENIOR_AGENT_2_KEY=%s\n", keys[senior2ID])
	fmt.Printf("DEMO_PASSWORD=%s\n", demoPassword)
	return nil
}
