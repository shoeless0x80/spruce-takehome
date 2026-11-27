// Package demo builds the fake dataset from one secret, the demo key.
// Persona credentials are HMAC(demo key, "persona:"+name). The database stores
// only the SHA-256 of that string, the same digest login looks up. The demo
// key itself is never written.
package demo

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/shawnbanta/spruce-takehome/internal/audit"
	"github.com/shawnbanta/spruce-takehome/internal/security"
	"github.com/shawnbanta/spruce-takehome/internal/store"
)

// Password is the shared fake password. Only its argon2id PHC string is stored.
const Password = "initial-password-1"

// Persona is one seeded actor. Credential is recomputed from the demo key and
// is not read from the database.
type Persona struct {
	Name           string `json:"name"`
	Label          string `json:"label"`
	Role           string `json:"role"`
	AccountID      string `json:"account_id"`
	CredentialType string `json:"credential_type"`
	Credential     string `json:"credential,omitempty"`
}

const (
	credAPIKey  = "api_key"
	credSession = "session"
)

// Fixed session ids so a reset replaces the same rows. Lookup is by hash.
const (
	sessionPatient = "33333333-3333-4333-8333-555555555501"
	sessionAdminA  = "11111111-1111-4111-8111-555555555501"
	sessionAdminB  = "11111111-1111-4111-8111-555555555502"
	sessionSolo    = "22222222-2222-4222-8222-555555555501"
	sessionClin    = "11111111-1111-4111-8111-555555555503"
)

// Credential is base64url(HMAC-SHA256(demoKey, "persona:"+name)), no padding.
// The same function serves seed and GET /demo/personas, so the value handed to
// the browser is the value whose hash was stored.
func Credential(demoKey, name string) string {
	mac := hmac.New(sha256.New, []byte(demoKey))
	_, _ = mac.Write([]byte("persona:" + name))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Personas recomputes every credential. It does not read the database, so it
// cannot return a recovery token, an SMS code, or a hash.
func Personas(demoKey string) ([]Persona, error) {
	if len(demoKey) < 16 {
		return nil, errors.New("demo: key too short")
	}
	out := catalog()
	for i := range out {
		out[i].Credential = Credential(demoKey, out[i].Name)
	}
	return out, nil
}

// Reset truncates the demo tables and inserts the fake dataset in one
// transaction, then writes a genesis audit row. Truncating the log removes
// the previous hash, so the new row starts again from 32 zero bytes. That is
// a valid chain, which a later recovery event can extend.
func Reset(ctx context.Context, pool *pgxpool.Pool, demoKey string, now time.Time) error {
	if len(demoKey) < 16 {
		return errors.New("demo: key too short")
	}
	// Hash before the transaction. Argon2id is slow, and the lock should not
	// be held while it runs.
	phc, err := security.HashPassword(Password)
	if err != nil {
		return err
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := store.TruncateDemo(ctx, tx); err != nil {
		return err
	}
	if err := insertDataset(ctx, tx, demoKey, phc); err != nil {
		return err
	}
	if err := audit.Append(ctx, tx, audit.Entry{
		TS:        now,
		ActorType: "system",
		ActorID:   "demo",
		Action:    "demo.reset",
		Detail:    map[string]any{"genesis": true},
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func insertDataset(ctx context.Context, q store.Querier, demoKey, passwordHash string) error {
	if err := store.InsertOrg(ctx, q, store.DemoOrgTwo, "Two Admin Clinic"); err != nil {
		return err
	}
	if err := store.InsertOrg(ctx, q, store.DemoOrgSolo, "Solo Admin Clinic"); err != nil {
		return err
	}
	orgTwo := store.DemoOrgTwo
	orgSolo := store.DemoOrgSolo
	phone := func(s string) *string { return &s }
	accounts := []store.Account{
		{ID: store.DemoAdminA, OrgID: &orgTwo, Role: "org_admin", Email: "admin.a@example.test", Phone: phone("+15555550101"), PasswordHash: &passwordHash, CredentialVersion: 1},
		{ID: store.DemoAdminB, OrgID: &orgTwo, Role: "org_admin", Email: "admin.b@example.test", Phone: phone("+15555550102"), PasswordHash: &passwordHash, CredentialVersion: 1},
		{ID: store.DemoClinician, OrgID: &orgTwo, Role: "clinician", Email: "clinician@example.test", Phone: phone("+15555550103"), PasswordHash: &passwordHash, CredentialVersion: 1},
		{ID: store.DemoClinicianNo, OrgID: &orgTwo, Role: "clinician", Email: "nophone@example.test", Phone: nil, PasswordHash: &passwordHash, CredentialVersion: 1},
		{ID: store.DemoSoloAdmin, OrgID: &orgSolo, Role: "org_admin", Email: "solo.admin@example.test", Phone: phone("+15555550104"), PasswordHash: &passwordHash, CredentialVersion: 1},
		{ID: store.DemoPatientID, OrgID: nil, Role: "patient", Email: "patient@example.test", Phone: phone("+15555550100"), PasswordHash: &passwordHash, CredentialVersion: 1},
	}
	for _, acct := range accounts {
		if err := store.InsertAccount(ctx, q, acct); err != nil {
			return err
		}
	}
	patient := store.DemoPatientID
	agents := []struct {
		id, name, role, persona string
		linked                  *string
	}{
		{store.DemoAgentID, "Support agent", "agent", "agent", nil},
		{store.DemoLinkedAgent, "Linked agent", "agent", "linked_agent", &patient},
		{store.DemoSeniorAgent, "Senior agent", "senior", "senior_agent", nil},
		{store.DemoSeniorAgent2, "Senior agent 2", "senior", "senior_agent_2", nil},
	}
	for _, a := range agents {
		sum := security.HashToken(Credential(demoKey, a.persona))
		if err := store.InsertAgent(ctx, q, a.id, a.name, sum, a.role, a.linked); err != nil {
			return err
		}
	}
	sessions := []struct {
		id, accountID, persona string
	}{
		{sessionPatient, store.DemoPatientID, "patient"},
		{sessionAdminA, store.DemoAdminA, "coadmin_a"},
		{sessionAdminB, store.DemoAdminB, "coadmin_b"},
		{sessionSolo, store.DemoSoloAdmin, "solo_admin"},
		{sessionClin, store.DemoClinician, "clinician"},
	}
	for _, s := range sessions {
		sum := security.HashToken(Credential(demoKey, s.persona))
		if err := store.InsertSession(ctx, q, s.id, sum, s.accountID, 1); err != nil {
			return err
		}
	}
	return nil
}

func catalog() []Persona {
	return []Persona{
		{Name: "agent", Label: "Support agent", Role: "agent", CredentialType: credAPIKey},
		{Name: "senior_agent", Label: "Senior agent", Role: "senior", CredentialType: credAPIKey},
		{Name: "senior_agent_2", Label: "Senior agent 2", Role: "senior", CredentialType: credAPIKey},
		{Name: "linked_agent", Label: "Linked agent", Role: "agent", AccountID: store.DemoPatientID, CredentialType: credAPIKey},
		{Name: "coadmin_a", Label: "Co-admin A", Role: "org_admin", AccountID: store.DemoAdminA, CredentialType: credSession},
		{Name: "coadmin_b", Label: "Co-admin B", Role: "org_admin", AccountID: store.DemoAdminB, CredentialType: credSession},
		{Name: "solo_admin", Label: "Solo admin", Role: "org_admin", AccountID: store.DemoSoloAdmin, CredentialType: credSession},
		{Name: "clinician", Label: "Clinician", Role: "clinician", AccountID: store.DemoClinician, CredentialType: credSession},
		{Name: "patient", Label: "Patient", Role: "patient", AccountID: store.DemoPatientID, CredentialType: credSession},
	}
}
