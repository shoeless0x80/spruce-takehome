package tests

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shoeless0x80/spruce-takehome/internal/audit"
	"github.com/shoeless0x80/spruce-takehome/internal/store"
)

func hasSecret(msgs []delivery) bool {
	for _, m := range msgs {
		if m.Token != "" || m.Code != "" {
			return true
		}
	}
	return false
}

func TestOrgAdmin_RequiresCoAdminApproval(t *testing.T) {
	a := newApp(t)
	org := a.addOrg(t)
	adminA := a.addAccount(t, &org, "org_admin", phone("+15555550111"))
	adminB := a.addAccount(t, &org, "org_admin", phone("+15555550112"))
	otherOrg := a.addOrg(t)
	outsider := a.addAccount(t, &otherOrg, "org_admin", phone("+15555550113"))
	_, agentKey := a.addAgent(t, "agent", nil)
	_, seniorKey := a.addAgent(t, "senior", nil)
	sessionA := a.addSession(t, adminA)
	sessionB := a.addSession(t, adminB)
	sessionOut := a.addSession(t, outsider)

	started := a.startRecovery(t, agentKey, adminA)
	if started.Status != "pending_approval" {
		t.Fatalf("status %s", started.Status)
	}
	before := a.deliveries(t, adminA)
	if hasSecret(before) {
		t.Fatalf("secrets issued before approval: %#v", before)
	}
	var oldCancel string
	for _, m := range before {
		if m.CancelToken != "" {
			oldCancel = m.CancelToken
		}
	}
	if oldCancel == "" {
		t.Fatal("missing cancel token")
	}

	status, body := a.do(t, http.MethodPost, "/v1/org/recoveries/"+started.RecoveryID+"/approve", sessionA, nil)
	mustStatus(t, status, body, http.StatusForbidden)
	status, body = a.do(t, http.MethodPost, "/v1/org/recoveries/"+started.RecoveryID+"/approve", sessionOut, nil)
	mustStatus(t, status, body, http.StatusForbidden)
	status, body = a.do(t, http.MethodPost, "/v1/support/recoveries/"+started.RecoveryID+"/approve", seniorKey, nil)
	mustStatus(t, status, body, http.StatusForbidden)

	status, body = a.do(t, http.MethodGet, "/v1/org/recoveries", sessionA, nil)
	mustStatus(t, status, body, http.StatusOK)
	if strings.Contains(string(body), started.RecoveryID) {
		t.Fatalf("subject listed their own recovery: %s", body)
	}
	status, body = a.do(t, http.MethodGet, "/v1/org/recoveries", sessionB, nil)
	mustStatus(t, status, body, http.StatusOK)
	if !strings.Contains(string(body), started.RecoveryID) {
		t.Fatalf("co-admin did not see the recovery: %s", body)
	}
	if strings.Contains(string(body), adminA+"@example.test") || strings.Contains(string(body), "caller confirmed") {
		t.Fatalf("list leaked contact or reason: %s", body)
	}

	status, body = a.do(t, http.MethodPost, "/v1/org/recoveries/"+started.RecoveryID+"/approve", sessionB, nil)
	mustStatus(t, status, body, http.StatusOK)
	var approved struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &approved); err != nil {
		t.Fatal(err)
	}
	if approved.Status != "pending" || strings.Contains(string(body), "token") {
		t.Fatalf("approve body %s", body)
	}
	after := a.deliveries(t, adminA)
	token, code, _ := factors(t, after)
	if token == "" || code == "" {
		t.Fatal("secrets missing after approval")
	}
	status, body = a.do(t, http.MethodPost, "/v1/recoveries/cancel", "", map[string]string{"cancel_token": oldCancel})
	mustStatus(t, status, body, http.StatusOK)
	st, _ := a.recoveryRow(t, started.RecoveryID)
	if st != "pending" {
		t.Fatalf("old cancel token still worked: %s", st)
	}

	// A second recovery, past the approval window, is not listed and cannot be approved.
	second := a.startRecovery(t, agentKey, adminB)
	a.clock.Advance(25 * time.Hour)
	status, body = a.do(t, http.MethodGet, "/v1/org/recoveries", sessionA, nil)
	mustStatus(t, status, body, http.StatusOK)
	if strings.Contains(string(body), second.RecoveryID) {
		t.Fatalf("expired approval still listed: %s", body)
	}
	status, body = a.do(t, http.MethodPost, "/v1/org/recoveries/"+second.RecoveryID+"/approve", sessionA, nil)
	mustStatus(t, status, body, http.StatusConflict)
}

func TestSoleAdmin_RequiresSeniorAgent_InitiatorCannotApprove(t *testing.T) {
	a := newApp(t)
	org := a.addOrg(t)
	solo := a.addAccount(t, &org, "org_admin", phone("+15555550121"))
	_, initiatorKey := a.addAgent(t, "senior", nil)
	_, otherKey := a.addAgent(t, "senior", nil)
	_, plainKey := a.addAgent(t, "agent", nil)

	started := a.startRecovery(t, initiatorKey, solo)
	if started.Status != "pending_approval" {
		t.Fatalf("status %s", started.Status)
	}
	if hasSecret(a.deliveries(t, solo)) {
		t.Fatal("secrets before senior approval")
	}
	status, body := a.do(t, http.MethodPost, "/v1/support/recoveries/"+started.RecoveryID+"/approve", initiatorKey, nil)
	mustStatus(t, status, body, http.StatusForbidden)
	status, body = a.do(t, http.MethodPost, "/v1/support/recoveries/"+started.RecoveryID+"/approve", plainKey, nil)
	mustStatus(t, status, body, http.StatusForbidden)
	status, body = a.do(t, http.MethodPost, "/v1/support/recoveries/"+started.RecoveryID+"/approve", otherKey, nil)
	mustStatus(t, status, body, http.StatusOK)
	factors(t, a.deliveries(t, solo))

	org2 := a.addOrg(t)
	solo2 := a.addAccount(t, &org2, "org_admin", phone("+15555550122"))
	_, linkedKey := a.addAgent(t, "senior", &solo2)
	_, starterKey := a.addAgent(t, "senior", nil)
	_, closerKey := a.addAgent(t, "senior", nil)
	second := a.startRecovery(t, starterKey, solo2)
	status, body = a.do(t, http.MethodPost, "/v1/support/recoveries/"+second.RecoveryID+"/approve", linkedKey, nil)
	mustStatus(t, status, body, http.StatusForbidden)
	status, body = a.do(t, http.MethodPost, "/v1/support/recoveries/"+second.RecoveryID+"/approve", closerKey, nil)
	mustStatus(t, status, body, http.StatusOK)
}

func TestCoAdmin_CannotApproveOtherOrgOrSelf(t *testing.T) {
	a := newApp(t)
	org := a.addOrg(t)
	adminA := a.addAccount(t, &org, "org_admin", phone("+15555550131"))
	adminB := a.addAccount(t, &org, "org_admin", phone("+15555550132"))
	other := a.addOrg(t)
	outsider := a.addAccount(t, &other, "org_admin", phone("+15555550133"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startRecovery(t, key, adminA)
	self := a.addSession(t, adminA)
	otherSession := a.addSession(t, outsider)
	co := a.addSession(t, adminB)

	status, body := a.do(t, http.MethodPost, "/v1/org/recoveries/"+started.RecoveryID+"/approve", self, nil)
	mustStatus(t, status, body, http.StatusForbidden)
	status, body = a.do(t, http.MethodPost, "/v1/org/recoveries/"+started.RecoveryID+"/approve", otherSession, nil)
	mustStatus(t, status, body, http.StatusForbidden)
	st, _ := a.recoveryRow(t, started.RecoveryID)
	if st != "pending_approval" {
		t.Fatalf("status changed: %s", st)
	}
	status, body = a.do(t, http.MethodPost, "/v1/org/recoveries/"+started.RecoveryID+"/approve", co, nil)
	mustStatus(t, status, body, http.StatusOK)
}

func TestUserCancel_BlocksCompletion(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550141"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startRecovery(t, key, accountID)
	token, code, cancel := factors(t, a.deliveries(t, accountID))
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/cancel", "", map[string]string{"cancel_token": cancel})
	mustStatus(t, status, body, http.StatusOK)
	cancelledBody := body
	st, _ := a.recoveryRow(t, started.RecoveryID)
	if st != "cancelled" {
		t.Fatalf("status %s", st)
	}
	status, body = a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, code, goodPassword))
	mustStatus(t, status, body, http.StatusBadRequest)
	st, _ = a.recoveryRow(t, started.RecoveryID)
	if st != "cancelled" {
		t.Fatalf("status %s", st)
	}
	unknown, unknownBody := a.do(t, http.MethodPost, "/v1/recoveries/cancel", "", map[string]string{"cancel_token": "not-a-token"})
	mustStatus(t, unknown, unknownBody, http.StatusOK)
	if string(cancelledBody) != string(unknownBody) {
		t.Fatalf("cancel responses differ %s vs %s", cancelledBody, unknownBody)
	}
	var detail string
	if err := a.pool.QueryRow(context.Background(), `SELECT detail::text FROM audit_log WHERE action = 'recovery.cancelled'`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(detail, "needs_review") {
		t.Fatalf("detail %s", detail)
	}
}

func TestSessionsRevokedAfterRecovery(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550151"))
	session := a.addSession(t, accountID)
	before := a.emailOf(t, accountID)
	status, body := a.do(t, http.MethodPatch, "/v1/accounts/me/contact", session, map[string]string{"email": "changed@example.test"})
	mustStatus(t, status, body, http.StatusOK)
	if a.emailOf(t, accountID) != before {
		t.Fatal("contact stub wrote the email")
	}
	_, key := a.addAgent(t, "agent", nil)
	started := a.startRecovery(t, key, accountID)
	token, code, _ := factors(t, a.deliveries(t, accountID))
	status, body = a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, code, goodPassword))
	mustStatus(t, status, body, http.StatusOK)
	status, body = a.do(t, http.MethodPatch, "/v1/accounts/me/contact", session, map[string]string{"email": "changed@example.test"})
	mustStatus(t, status, body, http.StatusUnauthorized)
	version, _ := a.accountSecrets(t, accountID)
	if version != 2 {
		t.Fatalf("version %d", version)
	}
	_ = started
}

func TestContactChangeBlockedDuringHold(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550161"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startRecovery(t, key, accountID)
	token, code, _ := factors(t, a.deliveries(t, accountID))
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, code, goodPassword))
	mustStatus(t, status, body, http.StatusOK)
	session := a.addSession(t, accountID)
	before := a.emailOf(t, accountID)
	status, body = a.do(t, http.MethodPatch, "/v1/accounts/me/contact", session, map[string]string{"email": "changed@example.test"})
	mustStatus(t, status, body, http.StatusLocked)
	if a.emailOf(t, accountID) != before {
		t.Fatal("email changed during hold")
	}
	a.clock.Advance(73 * time.Hour)
	status, body = a.do(t, http.MethodPatch, "/v1/accounts/me/contact", session, map[string]string{"email": "changed@example.test"})
	mustStatus(t, status, body, http.StatusOK)
	if a.emailOf(t, accountID) != before {
		t.Fatal("email changed after hold")
	}
	_ = started
}

func TestAuditChain_VerifiesAndDetectsTampering(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550171"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startRecovery(t, key, accountID)
	token, code, _ := factors(t, a.deliveries(t, accountID))
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, code, goodPassword))
	mustStatus(t, status, body, http.StatusOK)
	_ = started

	rows, err := store.ListAudit(context.Background(), a.pool)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 2 {
		t.Fatalf("audit rows %d", len(rows))
	}
	if err := audit.VerifyRows(rows); err != nil {
		t.Fatal(err)
	}
	if _, err := a.pool.Exec(context.Background(), `UPDATE audit_log SET detail = '{"tampered":true}'::jsonb WHERE id = $1`, rows[0].ID); err != nil {
		t.Fatal(err)
	}
	rows, err = store.ListAudit(context.Background(), a.pool)
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.VerifyRows(rows); err == nil {
		t.Fatal("tamper not detected")
	}
}
