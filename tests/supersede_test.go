package tests

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestSecondInitiate_SupersedesFirst_OldTokenAndCodeDie(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550411"))
	_, key := a.addAgent(t, "agent", nil)
	first := a.startRecovery(t, key, accountID)
	oldToken, oldCode, oldCancel := factors(t, a.deliveries(t, accountID))
	second := a.startRecovery(t, key, accountID)
	if second.RecoveryID == first.RecoveryID || second.Status != "pending" {
		t.Fatalf("second %+v", second)
	}
	newToken, newCode, _ := factors(t, a.deliveries(t, accountID))
	if newToken == oldToken || newCode == oldCode || newToken == "" || newCode == "" {
		t.Fatal("new factors were not issued")
	}
	_, attempts := a.recoveryRow(t, second.RecoveryID)
	if attempts != 0 {
		t.Fatalf("attempts %d", attempts)
	}
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(oldToken, oldCode, goodPassword))
	mustStatus(t, status, body, http.StatusBadRequest)
	status, body = a.do(t, http.MethodPost, "/v1/recoveries/cancel", "", map[string]string{"cancel_token": oldCancel})
	mustStatus(t, status, body, http.StatusOK)
	st, _ := a.recoveryRow(t, second.RecoveryID)
	if st != "pending" {
		t.Fatalf("new recovery %s", st)
	}
	st, _ = a.recoveryRow(t, first.RecoveryID)
	if st != "superseded" {
		t.Fatalf("old status %s", st)
	}
	status, body = a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(newToken, newCode, goodPassword))
	mustStatus(t, status, body, http.StatusOK)

	oldDetail := a.auditDetail(t, "recovery.superseded", first.RecoveryID)
	if oldDetail["superseded_by"] != second.RecoveryID {
		t.Fatalf("superseded audit %v", oldDetail)
	}
	newDetail := a.auditDetail(t, "recovery.initiated", second.RecoveryID)
	if newDetail["supersedes"] != first.RecoveryID {
		t.Fatalf("initiated audit %v", newDetail)
	}
}

func TestSupersede_CappedAtThreePerAccountPerDay(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550421"))
	_, key := a.addAgent(t, "agent", nil)
	var ids []string
	for i := 0; i < 3; i++ {
		ids = append(ids, a.startRecovery(t, key, accountID).RecoveryID)
	}
	status, body := a.do(t, http.MethodPost, "/v1/support/recoveries", key, initiateBody(accountID))
	mustStatus(t, status, body, http.StatusTooManyRequests)
	var got map[string]string
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got["error"] != "account_recovery_limit" {
		t.Fatalf("body %s", body)
	}
	if n := a.recoveryCount(t, accountID); n != 3 {
		t.Fatalf("rows %d", n)
	}
	if n := a.activeRecoveries(t, accountID); n != 1 {
		t.Fatalf("active %d", n)
	}
	for i, id := range ids {
		st, _ := a.recoveryRow(t, id)
		want := "superseded"
		if i == len(ids)-1 {
			want = "pending"
		}
		if st != want {
			t.Fatalf("row %d status %s", i, st)
		}
	}
}

func TestSupersede_CannotEscapeLockOrCancel(t *testing.T) {
	a := newApp(t)
	_, key := a.addAgent(t, "agent", nil)

	lockedID := a.addPatient(t, phone("+15555550431"))
	started := a.startRecovery(t, key, lockedID)
	token, code, _ := factors(t, a.deliveries(t, lockedID))
	wrong := "12121212"
	if wrong == code {
		wrong = "34343434"
	}
	for i := 0; i < 5; i++ {
		status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, wrong, goodPassword))
		mustStatus(t, status, body, http.StatusBadRequest)
	}
	st, _ := a.recoveryRow(t, started.RecoveryID)
	if st != "locked" {
		t.Fatalf("status %s", st)
	}
	status, body := a.do(t, http.MethodPost, "/v1/support/recoveries", key, initiateBody(lockedID))
	mustCooldown(t, status, body)
	if n := a.recoveryCount(t, lockedID); n != 1 {
		t.Fatalf("locked account rows %d", n)
	}
	st, _ = a.recoveryRow(t, started.RecoveryID)
	if st != "locked" {
		t.Fatalf("status after retry %s", st)
	}

	cancelledID := a.addPatient(t, phone("+15555550432"))
	started = a.startRecovery(t, key, cancelledID)
	_, _, cancel := factors(t, a.deliveries(t, cancelledID))
	status, body = a.do(t, http.MethodPost, "/v1/recoveries/cancel", "", map[string]string{"cancel_token": cancel})
	mustStatus(t, status, body, http.StatusOK)
	status, body = a.do(t, http.MethodPost, "/v1/support/recoveries", key, initiateBody(cancelledID))
	mustCooldown(t, status, body)
	if n := a.recoveryCount(t, cancelledID); n != 1 {
		t.Fatalf("cancelled account rows %d", n)
	}
	st, _ = a.recoveryRow(t, started.RecoveryID)
	if st != "cancelled" {
		t.Fatalf("status %s", st)
	}
}

func TestSupersede_ReappliesApproval(t *testing.T) {
	a := newApp(t)
	org := a.addOrg(t)
	adminA := a.addAccount(t, &org, "org_admin", phone("+15555550441"))
	adminB := a.addAccount(t, &org, "org_admin", phone("+15555550442"))
	clin := a.addAccount(t, &org, "clinician", phone("+15555550443"))
	_, key := a.addAgent(t, "agent", nil)
	session := a.addSession(t, adminB)

	first := a.startRecovery(t, key, adminA)
	if first.Status != "pending_approval" {
		t.Fatalf("status %s", first.Status)
	}
	status, body := a.do(t, http.MethodPost, "/v1/org/recoveries/"+first.RecoveryID+"/approve", session, nil)
	mustStatus(t, status, body, http.StatusOK)
	token, code, _ := factors(t, a.deliveries(t, adminA))
	second := a.startRecovery(t, key, adminA)
	if second.Status != "pending_approval" {
		t.Fatalf("second status %s", second.Status)
	}
	st, _ := a.recoveryRow(t, first.RecoveryID)
	if st != "superseded" {
		t.Fatalf("first %s", st)
	}
	status, body = a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, code, goodPassword))
	mustStatus(t, status, body, http.StatusBadRequest)
	approver, lost, hashNull, notBeforeNull := a.recoveryPolicy(t, second.RecoveryID)
	if approver != "org_admin" || lost != "" || !hashNull || !notBeforeNull {
		t.Fatalf("admin policy approver=%s lost=%q hashNull=%v notBeforeNull=%v", approver, lost, hashNull, notBeforeNull)
	}

	lostFirst := a.startLost(t, key, clin, "phone")
	status, body = a.do(t, http.MethodPost, "/v1/org/recoveries/"+lostFirst.RecoveryID+"/approve", session, nil)
	mustStatus(t, status, body, http.StatusOK)
	lostToken := tokenOnly(t, a.deliveries(t, clin), "email", a.emailOf(t, clin))
	lostSecond := a.startLost(t, key, clin, "phone")
	if lostSecond.Status != "pending_approval" {
		t.Fatalf("lost second %s", lostSecond.Status)
	}
	st, _ = a.recoveryRow(t, lostFirst.RecoveryID)
	if st != "superseded" {
		t.Fatalf("lost first %s", st)
	}
	status, body = a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(lostToken, "", goodPassword))
	mustStatus(t, status, body, http.StatusBadRequest)
	approver, lost, hashNull, notBeforeNull = a.recoveryPolicy(t, lostSecond.RecoveryID)
	if approver != "org_admin" || lost != "phone" || !hashNull || !notBeforeNull {
		t.Fatalf("lost policy approver=%s lost=%q hashNull=%v notBeforeNull=%v", approver, lost, hashNull, notBeforeNull)
	}
}

func TestSupersede_NotifiesBothChannels(t *testing.T) {
	a := newApp(t)
	number := "+15555550451"
	accountID := a.addPatient(t, phone(number))
	_, key := a.addAgent(t, "agent", nil)
	a.startRecovery(t, key, accountID)
	a.startRecovery(t, key, accountID)
	email := a.emailOf(t, accountID)
	var sawEmail, sawSMS bool
	for _, m := range a.deliveries(t, accountID) {
		if m.Template != "recovery_superseded" {
			continue
		}
		if !strings.Contains(m.Message, "A new recovery was started for your account") ||
			!strings.Contains(m.Message, "Earlier links and codes no longer work") ||
			!strings.Contains(m.Message, "Not you? Cancel:") {
			t.Fatalf("notice %#v", m)
		}
		if m.Token != "" || m.Code != "" {
			t.Fatalf("secret on the replacement notice: %#v", m)
		}
		if m.Channel == "email" && m.Destination == email {
			sawEmail = true
		}
		if m.Channel == "sms" && m.Destination == number {
			sawSMS = true
		}
	}
	if !sawEmail || !sawSMS {
		t.Fatalf("email=%v sms=%v", sawEmail, sawSMS)
	}
	token, code, _ := factors(t, a.deliveries(t, accountID))
	if token == "" || code == "" {
		t.Fatal("normal recovery messages were not sent")
	}
}

func (a *app) auditDetail(t *testing.T, action, recoveryID string) map[string]any {
	t.Helper()
	var raw string
	err := a.pool.QueryRow(context.Background(), `
		SELECT detail::text FROM audit_log WHERE action = $1 AND recovery_id = $2
	`, action, recoveryID).Scan(&raw)
	if err != nil {
		t.Fatal(err)
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte(raw), &detail); err != nil {
		t.Fatal(err)
	}
	return detail
}

func (a *app) recoveryPolicy(t *testing.T, id string) (approver, lost string, hashNull, notBeforeNull bool) {
	t.Helper()
	var lostPtr *string
	err := a.pool.QueryRow(context.Background(), `
		SELECT required_approver, lost_channel, email_token_hash IS NULL, not_before IS NULL
		FROM recoveries WHERE id = $1
	`, id).Scan(&approver, &lostPtr, &hashNull, &notBeforeNull)
	if err != nil {
		t.Fatal(err)
	}
	if lostPtr != nil {
		lost = *lostPtr
	}
	return approver, lost, hashNull, notBeforeNull
}

func mustCooldown(t *testing.T, status int, body []byte) {
	t.Helper()
	mustStatus(t, status, body, http.StatusTooManyRequests)
	var got map[string]string
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got["error"] != "account_cooldown" {
		t.Fatalf("body %s", body)
	}
}
