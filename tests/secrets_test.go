package tests

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/shoeless0x80/spruce-takehome/internal/security"
)

func verify(hash, password string) (bool, error) {
	return security.VerifyPassword(hash, password)
}

func TestNoPlaintextSecretsInDBOrLogs(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550191"))
	email := accountID + "@example.test"
	_, key := a.addAgent(t, "agent", nil)
	status, initiateBodyRaw := a.do(t, http.MethodPost, "/v1/support/recoveries", key, initiateBody(accountID))
	mustStatus(t, status, initiateBodyRaw, http.StatusOK)
	token, code, cancel := factors(t, a.deliveries(t, accountID))
	status, completeBodyRaw := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, code, goodPassword))
	mustStatus(t, status, completeBodyRaw, http.StatusOK)

	// The outbox is the simulated delivery channel and the only place a
	// plaintext token or code may exist. The password must not be there either.
	var outbox string
	if err := a.pool.QueryRow(context.Background(), `SELECT coalesce(string_agg(payload::text, E'\n'), '') FROM outbox`).Scan(&outbox); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outbox, token) || !strings.Contains(outbox, code) || !strings.Contains(outbox, cancel) {
		t.Fatal("outbox did not record the delivered secrets")
	}
	if strings.Contains(outbox, goodPassword) {
		t.Fatal("password stored in the outbox")
	}

	var stored string
	err := a.pool.QueryRow(context.Background(), `
		SELECT concat_ws(E'\n',
			(SELECT coalesce(string_agg(password_hash, E'\n'), '') FROM accounts),
			(SELECT coalesce(string_agg(reason || ' ' || ticket_id || ' ' || status, E'\n'), '') FROM recoveries),
			(SELECT coalesce(string_agg(
				encode(email_token_hash, 'escape') || ' ' ||
				encode(sms_code_mac, 'escape') || ' ' ||
				encode(cancel_token_hash, 'escape'), E'\n'), '') FROM recoveries),
			(SELECT coalesce(string_agg(detail::text || ' ' || action || ' ' || actor_id, E'\n'), '') FROM audit_log),
			(SELECT coalesce(string_agg(encode(token_hash, 'escape'), E'\n'), '') FROM sessions),
			(SELECT coalesce(string_agg(encode(api_key_hash, 'escape'), E'\n'), '') FROM agents)
		)
	`).Scan(&stored)
	if err != nil {
		t.Fatal(err)
	}

	public := string(initiateBodyRaw) + "\n" + string(completeBodyRaw) + "\n" + a.logs.String()
	for _, secret := range []string{token, code, cancel, goodPassword, testPassword} {
		if strings.Contains(public, secret) {
			t.Fatalf("secret leaked to an API response or the log")
		}
		if strings.Contains(stored, secret) {
			t.Fatalf("plaintext secret stored outside the outbox")
		}
	}
	// Full contact is allowed on the account row and must not be in the agent response.
	if strings.Contains(string(initiateBodyRaw), email) || strings.Contains(string(initiateBodyRaw), "+15555550191") {
		t.Fatal("agent response contained full contact")
	}
}
