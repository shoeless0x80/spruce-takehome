package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shoeless0x80/spruce-takehome/internal/clock"
	"github.com/shoeless0x80/spruce-takehome/internal/httpapi"
	"github.com/shoeless0x80/spruce-takehome/internal/id"
	"github.com/shoeless0x80/spruce-takehome/internal/notify"
	"github.com/shoeless0x80/spruce-takehome/internal/recovery"
	"github.com/shoeless0x80/spruce-takehome/internal/security"
	"github.com/shoeless0x80/spruce-takehome/internal/store"
)

const (
	testPassword = "initial-password-1"
	goodPassword = "correct-horse-battery"
)

var testPasswordHash string

func TestMain(m *testing.M) {
	if os.Getenv("DATABASE_URL") != "" {
		sum, err := security.HashPassword(testPassword)
		if err != nil {
			panic(err)
		}
		testPasswordHash = sum
	}
	os.Exit(m.Run())
}

type app struct {
	pool   *pgxpool.Pool
	clock  *clock.Fake
	logs   *bytes.Buffer
	srv    *httptest.Server
	client *http.Client
	svc    *recovery.Service
}

func newApp(t *testing.T) *app {
	t.Helper()
	pool := newDB(t)
	if testPasswordHash == "" {
		t.Fatal("test password hash was not initialized")
	}
	clk := clock.NewFake(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	svc, err := recovery.New(store.New(pool), clk, recovery.Config{
		HMACKey:          []byte("test-hmac-key-32-bytes-minimum!!"),
		RecoveryTTL:      30 * time.Minute,
		ApprovalTTL:      24 * time.Hour,
		LostChannelDelay: 24 * time.Hour,
		MaxAttempts:      5,
		Hold:             72 * time.Hour,
		AgentHourlyLimit: 10,
		PublicBaseURL:    "http://test.local",
	}, notify.Outbox{})
	if err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	// Burst is far above the production default so the concurrency tests all
	// reach the conditional UPDATE. Production stays at 10/min, burst 10.
	handler := httpapi.New(svc, httpapi.Config{
		Logger:   slog.New(slog.NewJSONHandler(logs, nil)),
		IPPerMin: 100000,
		IPBurst:  100000,
	})
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &app{
		pool: pool, clock: clk, srv: srv, svc: svc, logs: logs,
		client: &http.Client{
			Timeout: 2 * time.Minute,
			Transport: &http.Transport{
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 100,
				MaxConnsPerHost:     100,
			},
		},
	}
}

func (a *app) do(t *testing.T, method, path, bearer string, body any) (int, []byte) {
	t.Helper()
	status, out, err := a.roundTrip(method, path, bearer, body)
	if err != nil {
		t.Fatal(err)
	}
	return status, out
}

// roundTrip is safe to call from goroutines. It does not touch *testing.T.
func (a *app) roundTrip(method, path, bearer string, body any) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, a.srv.URL+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := a.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	if err != nil {
		return 0, nil, err
	}
	return res.StatusCode, out, nil
}

func (a *app) addPatient(t *testing.T, phone *string) string {
	t.Helper()
	return a.addAccount(t, nil, "patient", phone)
}

func (a *app) addOrg(t *testing.T) string {
	t.Helper()
	orgID, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InsertOrg(context.Background(), a.pool, orgID, "Clinic"); err != nil {
		t.Fatal(err)
	}
	return orgID
}

func (a *app) addAccount(t *testing.T, orgID *string, role string, phoneNum *string) string {
	t.Helper()
	accountID, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InsertAccount(context.Background(), a.pool, store.Account{
		ID: accountID, OrgID: orgID, Role: role, Email: accountID + "@example.test",
		Phone: phoneNum, PasswordHash: &testPasswordHash, CredentialVersion: 1,
	}); err != nil {
		t.Fatal(err)
	}
	return accountID
}

func (a *app) addSession(t *testing.T, accountID string) string {
	t.Helper()
	var version int
	if err := a.pool.QueryRow(context.Background(), `SELECT credential_version FROM accounts WHERE id = $1`, accountID).Scan(&version); err != nil {
		t.Fatal(err)
	}
	sid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	plain, sum, err := security.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InsertSession(context.Background(), a.pool, sid, sum, accountID, version); err != nil {
		t.Fatal(err)
	}
	return plain
}

func (a *app) emailOf(t *testing.T, accountID string) string {
	t.Helper()
	var email string
	if err := a.pool.QueryRow(context.Background(), `SELECT email FROM accounts WHERE id = $1`, accountID).Scan(&email); err != nil {
		t.Fatal(err)
	}
	return email
}

func (a *app) addAgent(t *testing.T, role string, linked *string) (string, string) {
	t.Helper()
	agentID, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	key, sum, err := security.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InsertAgent(context.Background(), a.pool, agentID, "agent", sum, role, linked); err != nil {
		t.Fatal(err)
	}
	return agentID, key
}

type started struct {
	RecoveryID  string    `json:"recovery_id"`
	Status      string    `json:"status"`
	MaskedEmail string    `json:"masked_email"`
	MaskedPhone string    `json:"masked_phone"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func initiateBody(accountID string) map[string]any {
	return map[string]any{
		"account_id":             accountID,
		"ticket_id":              "T-100",
		"reason":                 "caller confirmed name and date of birth",
		"verification_performed": []string{"name", "dob"},
	}
}

func (a *app) startRecovery(t *testing.T, key, accountID string) started {
	t.Helper()
	status, body := a.do(t, http.MethodPost, "/v1/support/recoveries", key, initiateBody(accountID))
	if status != http.StatusOK {
		t.Fatalf("initiate %d %s", status, body)
	}
	var out started
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

type delivery struct {
	Channel     string
	Destination string
	Template    string
	Token       string
	Code        string
	CancelToken string
	Message     string
}

func (a *app) deliveries(t *testing.T, accountID string) []delivery {
	t.Helper()
	rows, err := store.ListOutboxByAccount(context.Background(), a.pool, accountID)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]delivery, 0, len(rows))
	for _, row := range rows {
		var payload struct {
			Token       string `json:"token"`
			Code        string `json:"code"`
			CancelToken string `json:"cancel_token"`
			Message     string `json:"message"`
		}
		if err := json.Unmarshal(row.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		out = append(out, delivery{
			Channel: row.Channel, Destination: row.Destination, Template: row.Template,
			Token: payload.Token, Code: payload.Code, CancelToken: payload.CancelToken,
			Message: payload.Message,
		})
	}
	return out
}

func factors(t *testing.T, msgs []delivery) (emailToken, smsCode, cancel string) {
	t.Helper()
	for _, m := range msgs {
		if m.Channel == "email" && m.Token != "" {
			emailToken = m.Token
		}
		if m.Channel == "sms" && m.Code != "" {
			smsCode = m.Code
		}
		if m.CancelToken != "" && cancel == "" {
			cancel = m.CancelToken
		}
	}
	if emailToken == "" || smsCode == "" || cancel == "" {
		t.Fatalf("missing factors in %#v", msgs)
	}
	return emailToken, smsCode, cancel
}

func (a *app) recoveryRow(t *testing.T, id string) (status string, attempts int) {
	t.Helper()
	err := a.pool.QueryRow(context.Background(), `SELECT status, attempts FROM recoveries WHERE id = $1`, id).Scan(&status, &attempts)
	if err != nil {
		t.Fatal(err)
	}
	return status, attempts
}

func (a *app) accountSecrets(t *testing.T, id string) (version int, hash string) {
	t.Helper()
	err := a.pool.QueryRow(context.Background(), `SELECT credential_version, password_hash FROM accounts WHERE id = $1`, id).Scan(&version, &hash)
	if err != nil {
		t.Fatal(err)
	}
	return version, hash
}

func (a *app) activeRecoveries(t *testing.T, accountID string) int {
	t.Helper()
	var n int
	err := a.pool.QueryRow(context.Background(), `
		SELECT count(*) FROM recoveries
		WHERE account_id = $1 AND status IN ('pending', 'pending_approval')
	`, accountID).Scan(&n)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (a *app) recoveryCount(t *testing.T, accountID string) int {
	t.Helper()
	var n int
	if err := a.pool.QueryRow(context.Background(), `SELECT count(*) FROM recoveries WHERE account_id = $1`, accountID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func phone(s string) *string { return &s }

func mustStatus(t *testing.T, got int, body []byte, want int) {
	t.Helper()
	if got != want {
		t.Fatalf("status %d want %d body %s", got, want, body)
	}
}
