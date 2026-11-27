package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Account is a row of accounts. PasswordHash is the PHC string, never a plaintext password.
type Account struct {
	ID                 string
	OrgID              *string
	Role               string
	Email              string
	Phone              *string
	PasswordHash       *string
	CredentialVersion  int
	SensitiveHoldUntil *time.Time
}

// Agent is a support agent. The API key hash is not loaded back out; lookup is by hash.
type Agent struct {
	ID              string
	Name            string
	Role            string
	LinkedAccountID *string
}

// Recovery is the read model used for authorization and responses.
// Reason, token hashes, and the SMS MAC are intentionally absent so a handler
// cannot echo them by dumping the struct.
type Recovery struct {
	ID                string
	AccountID         string
	InitiatedBy       string
	RequiredApprover  string
	ApprovedByAgent   *string
	ApprovedByAccount *string
	TicketID          string
	Status            string
	Attempts          int
	ExpiresAt         time.Time
	CreatedAt         time.Time
	Email             string
	Phone             *string
	OrgID             *string
	Role              string
	CredentialVersion int
}

// NewRecovery is an insert. Nil secret hashes mean "not issued yet".
type NewRecovery struct {
	ID               string
	AccountID        string
	InitiatedBy      string
	RequiredApprover string
	TicketID         string
	Reason           string
	Verification     []string
	EmailTokenHash   []byte
	SMSCodeMAC       []byte
	CancelTokenHash  []byte
	Status           string
	ExpiresAt        time.Time
	CreatedAt        time.Time
}

func InsertOrg(ctx context.Context, q Querier, id, name string) error {
	_, err := q.Exec(ctx, `INSERT INTO orgs (id, name) VALUES ($1, $2)`, id, name)
	return err
}

func InsertAccount(ctx context.Context, q Querier, a Account) error {
	version := a.CredentialVersion
	if version == 0 {
		version = 1
	}
	_, err := q.Exec(ctx, `
		INSERT INTO accounts (
			id, org_id, role, email, phone, password_hash, credential_version, sensitive_hold_until
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, a.ID, a.OrgID, a.Role, a.Email, a.Phone, a.PasswordHash, version, a.SensitiveHoldUntil)
	return err
}

func InsertAgent(ctx context.Context, q Querier, id, name string, keyHash []byte, role string, linked *string) error {
	_, err := q.Exec(ctx, `
		INSERT INTO agents (id, name, api_key_hash, role, linked_account_id)
		VALUES ($1, $2, $3, $4, $5)
	`, id, name, keyHash, role, linked)
	return err
}

func InsertSession(ctx context.Context, q Querier, id string, tokenHash []byte, accountID string, credentialVersion int) error {
	_, err := q.Exec(ctx, `
		INSERT INTO sessions (id, token_hash, account_id, credential_version)
		VALUES ($1, $2, $3, $4)
	`, id, tokenHash, accountID, credentialVersion)
	return err
}

func GetAccount(ctx context.Context, q Querier, id string) (Account, error) {
	var a Account
	err := q.QueryRow(ctx, `
		SELECT id, org_id, role, email, phone, password_hash, credential_version, sensitive_hold_until
		FROM accounts WHERE id = $1
	`, id).Scan(&a.ID, &a.OrgID, &a.Role, &a.Email, &a.Phone, &a.PasswordHash, &a.CredentialVersion, &a.SensitiveHoldUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return Account{}, ErrNotFound
	}
	return a, err
}

func FindAgentByKeyHash(ctx context.Context, q Querier, keyHash []byte) (Agent, error) {
	var a Agent
	err := q.QueryRow(ctx, `
		SELECT id, name, role, linked_account_id
		FROM agents WHERE api_key_hash = $1
	`, keyHash).Scan(&a.ID, &a.Name, &a.Role, &a.LinkedAccountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Agent{}, ErrNotFound
	}
	return a, err
}

// FindSessionAccount returns the account only when the session's credential
// version still matches. A mismatch is ErrNotFound, the same as an unknown
// token, so an old session is not distinguishable from a guess.
func FindSessionAccount(ctx context.Context, q Querier, tokenHash []byte) (Account, error) {
	var a Account
	err := q.QueryRow(ctx, `
		SELECT a.id, a.org_id, a.role, a.email, a.phone, a.password_hash,
		       a.credential_version, a.sensitive_hold_until
		FROM sessions s
		JOIN accounts a ON a.id = s.account_id
		WHERE s.token_hash = $1
		  AND s.credential_version = a.credential_version
	`, tokenHash).Scan(&a.ID, &a.OrgID, &a.Role, &a.Email, &a.Phone, &a.PasswordHash, &a.CredentialVersion, &a.SensitiveHoldUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return Account{}, ErrNotFound
	}
	return a, err
}

func CountOtherOrgAdmins(ctx context.Context, q Querier, orgID, excludeAccountID string) (int, error) {
	var n int
	err := q.QueryRow(ctx, `
		SELECT count(*) FROM accounts
		WHERE org_id = $1 AND role = 'org_admin' AND id <> $2
	`, orgID, excludeAccountID).Scan(&n)
	return n, err
}

func ListOtherOrgAdmins(ctx context.Context, q Querier, orgID, excludeAccountID string) ([]Account, error) {
	rows, err := q.Query(ctx, `
		SELECT id, email, phone FROM accounts
		WHERE org_id = $1 AND role = 'org_admin' AND id <> $2
	`, orgID, excludeAccountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Account
	for rows.Next() {
		var a Account
		if err := rows.Scan(&a.ID, &a.Email, &a.Phone); err != nil {
			return nil, err
		}
		a.OrgID = &orgID
		a.Role = "org_admin"
		out = append(out, a)
	}
	return out, rows.Err()
}

// Fixed fake ids shared with the demo seeder. The account list names these
// rows only, so a database that also holds other accounts does not list them.
const (
	DemoOrgTwo  = "11111111-1111-4111-8111-111111111111"
	DemoOrgSolo = "22222222-2222-4222-8222-222222222222"

	DemoAdminA       = "11111111-1111-4111-8111-aaaaaaaaaaa1"
	DemoAdminB       = "11111111-1111-4111-8111-aaaaaaaaaaa2"
	DemoClinician    = "11111111-1111-4111-8111-ccccccccccc1"
	DemoClinicianNo  = "11111111-1111-4111-8111-ccccccccccc2"
	DemoSoloAdmin    = "22222222-2222-4222-8222-aaaaaaaaaaa1"
	DemoPatientID    = "33333333-3333-4333-8333-aaaaaaaaaaa1"
	DemoAgentID      = "44444444-4444-4444-8444-aaaaaaaaaaa1"
	DemoLinkedAgent  = "44444444-4444-4444-8444-aaaaaaaaaaa2"
	DemoSeniorAgent  = "44444444-4444-4444-8444-bbbbbbbbbbb1"
	DemoSeniorAgent2 = "44444444-4444-4444-8444-bbbbbbbbbbb2"
)

var demoAccountIDs = []string{
	DemoAdminA, DemoAdminB, DemoClinician, DemoClinicianNo, DemoSoloAdmin, DemoPatientID,
}

// ListDemoAccounts reads id, role, and contact for the seed rows.
// It does not select password_hash or any token column.
func ListDemoAccounts(ctx context.Context, q Querier) ([]Account, error) {
	rows, err := q.Query(ctx, `
		SELECT id, role, email, phone
		FROM accounts
		WHERE id::text = ANY($1)
		ORDER BY id
	`, demoAccountIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Account, 0)
	for rows.Next() {
		var a Account
		if err := rows.Scan(&a.ID, &a.Role, &a.Email, &a.Phone); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// TruncateDemo wipes the tables the fake dataset owns, in the current schema.
// schema_migrations is not included. RESTART IDENTITY makes the next audit row
// id 1; the chain itself is valid because that row's prev_hash is the genesis
// (32 zero bytes), not because of the id.
func TruncateDemo(ctx context.Context, q Querier) error {
	_, err := q.Exec(ctx, `
		TRUNCATE outbox, audit_log, recoveries, sessions, agents, accounts, orgs
		RESTART IDENTITY
	`)
	return err
}

// UpdatePassword sets the PHC string, bumps credential_version, and starts the hold.
// Every existing session row keeps its old version and stops matching.
func UpdatePassword(ctx context.Context, q Querier, accountID, passwordHash string, holdUntil time.Time) (int, error) {
	var version int
	err := q.QueryRow(ctx, `
		UPDATE accounts
		SET password_hash = $2,
		    credential_version = credential_version + 1,
		    sensitive_hold_until = $3
		WHERE id = $1
		RETURNING credential_version
	`, accountID, passwordHash, holdUntil).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	return version, err
}
