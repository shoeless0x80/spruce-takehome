package tests

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func lostBody(accountID, channel string) map[string]any {
	body := initiateBody(accountID)
	if channel != "" {
		body["lost_channel"] = channel
	}
	return body
}

func (a *app) startLost(t *testing.T, key, accountID, channel string) started {
	t.Helper()
	status, body := a.do(t, http.MethodPost, "/v1/support/recoveries", key, lostBody(accountID, channel))
	if status != http.StatusOK {
		t.Fatalf("initiate %d %s", status, body)
	}
	var out started
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (a *app) phoneOf(t *testing.T, id string) string {
	t.Helper()
	var phone *string
	if err := a.pool.QueryRow(context.Background(), `SELECT phone FROM accounts WHERE id = $1`, id).Scan(&phone); err != nil {
		t.Fatal(err)
	}
	if phone == nil {
		return ""
	}
	return *phone
}

func (a *app) lostOf(t *testing.T, recoveryID string) string {
	t.Helper()
	var lost *string
	if err := a.pool.QueryRow(context.Background(), `SELECT lost_channel FROM recoveries WHERE id = $1`, recoveryID).Scan(&lost); err != nil {
		t.Fatal(err)
	}
	if lost == nil {
		return ""
	}
	return *lost
}

// tokenOnly returns the single token and fails if a code was issued or the
// token was copied onto a second channel.
func tokenOnly(t *testing.T, msgs []delivery, channel, dest string) string {
	t.Helper()
	var token string
	for _, m := range msgs {
		if m.Code != "" {
			t.Fatalf("sms code issued on %s: %#v", m.Channel, m)
		}
		if m.Token == "" {
			continue
		}
		if m.Channel != channel || m.Destination != dest {
			t.Fatalf("token on %s %s, want %s %s", m.Channel, m.Destination, channel, dest)
		}
		token = m.Token
	}
	if token == "" {
		t.Fatalf("no token in %#v", msgs)
	}
	return token
}

func TestLostPhone_ClinicianRequiresOrgAdminApproval(t *testing.T) {
	a := newApp(t)
	org := a.addOrg(t)
	clin := a.addAccount(t, &org, "clinician", phone("+15555550201"))
	admin := a.addAccount(t, &org, "org_admin", phone("+15555550202"))
	otherOrg := a.addOrg(t)
	otherAdmin := a.addAccount(t, &otherOrg, "org_admin", phone("+15555550203"))
	_, key := a.addAgent(t, "agent", nil)
	_, seniorKey := a.addAgent(t, "senior", nil)
	started := a.startLost(t, key, clin, "phone")
	if started.Status != "pending_approval" {
		t.Fatalf("status %s", started.Status)
	}
	for _, m := range a.deliveries(t, clin) {
		if m.Token != "" || m.Code != "" {
			t.Fatalf("secret before approval: %#v", m)
		}
	}
	status, body := a.do(t, http.MethodPost, "/v1/support/recoveries/"+started.RecoveryID+"/approve", seniorKey, nil)
	mustStatus(t, status, body, http.StatusForbidden)
	status, body = a.do(t, http.MethodPost, "/v1/org/recoveries/"+started.RecoveryID+"/approve", a.addSession(t, otherAdmin), nil)
	mustStatus(t, status, body, http.StatusForbidden)
	status, body = a.do(t, http.MethodPost, "/v1/org/recoveries/"+started.RecoveryID+"/approve", a.addSession(t, clin), nil)
	mustStatus(t, status, body, http.StatusForbidden)
	st, attempts := a.recoveryRow(t, started.RecoveryID)
	if st != "pending_approval" || attempts != 0 {
		t.Fatalf("status %s attempts %d", st, attempts)
	}
	status, body = a.do(t, http.MethodPost, "/v1/org/recoveries/"+started.RecoveryID+"/approve", a.addSession(t, admin), nil)
	mustStatus(t, status, body, http.StatusOK)
	token := tokenOnly(t, a.deliveries(t, clin), "email", a.emailOf(t, clin))
	status, body = a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, "", goodPassword))
	mustStatus(t, status, body, http.StatusOK)
	st, attempts = a.recoveryRow(t, started.RecoveryID)
	if st != "completed" || attempts != 0 {
		t.Fatalf("status %s attempts %d", st, attempts)
	}
}

func TestLostPhone_PatientCannotCompleteBeforeDelay(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550211"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startLost(t, key, accountID, "phone")
	if started.Status != "pending" {
		t.Fatalf("status %s", started.Status)
	}
	token := tokenOnly(t, a.deliveries(t, accountID), "email", a.emailOf(t, accountID))
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, "", goodPassword))
	mustStatus(t, status, body, http.StatusBadRequest)
	st, attempts := a.recoveryRow(t, started.RecoveryID)
	if st != "pending" || attempts != 0 {
		t.Fatalf("status %s attempts %d", st, attempts)
	}
	version, _ := a.accountSecrets(t, accountID)
	if version != 1 {
		t.Fatalf("credential version %d", version)
	}
	var raw string
	if err := a.pool.QueryRow(context.Background(), `SELECT detail::text FROM audit_log WHERE action = 'recovery.initiated' AND recovery_id = $1`, started.RecoveryID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte(raw), &detail); err != nil {
		t.Fatal(err)
	}
	if detail["lost_channel"] != "phone" || detail["needs_review"] != true {
		t.Fatalf("audit %s", raw)
	}
}

func TestLostPhone_PatientCompletesAfterDelayWithTokenOnly(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550221"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startLost(t, key, accountID, "phone")
	token := tokenOnly(t, a.deliveries(t, accountID), "email", a.emailOf(t, accountID))
	a.clock.Advance(24 * time.Hour)
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, "00000000", goodPassword))
	mustStatus(t, status, body, http.StatusOK)
	st, attempts := a.recoveryRow(t, started.RecoveryID)
	if st != "completed" || attempts != 0 {
		t.Fatalf("status %s attempts %d", st, attempts)
	}
	version, _ := a.accountSecrets(t, accountID)
	if version != 2 {
		t.Fatalf("credential version %d", version)
	}
}

func TestLostPhone_ExistingSessionSkipsDelay(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550231"))
	session := a.addSession(t, accountID)
	_, key := a.addAgent(t, "agent", nil)
	started := a.startLost(t, key, accountID, "phone")
	token := tokenOnly(t, a.deliveries(t, accountID), "email", a.emailOf(t, accountID))
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/"+started.RecoveryID+"/confirm-session", session, nil)
	mustStatus(t, status, body, http.StatusOK)
	status, body = a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, "", goodPassword))
	mustStatus(t, status, body, http.StatusOK)
}

func TestConfirmSession_OtherAccountsSessionRejected(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550241"))
	other := a.addPatient(t, phone("+15555550242"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startLost(t, key, accountID, "phone")
	token := tokenOnly(t, a.deliveries(t, accountID), "email", a.emailOf(t, accountID))
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/"+started.RecoveryID+"/confirm-session", a.addSession(t, other), nil)
	mustStatus(t, status, body, http.StatusForbidden)
	status, body = a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, "", goodPassword))
	mustStatus(t, status, body, http.StatusBadRequest)
	st, _ := a.recoveryRow(t, started.RecoveryID)
	if st != "pending" {
		t.Fatalf("status %s", st)
	}
}

func TestConfirmSession_RevokedSessionRejected(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550251"))
	session := a.addSession(t, accountID)
	if _, err := a.pool.Exec(context.Background(), `UPDATE accounts SET credential_version = credential_version + 1 WHERE id = $1`, accountID); err != nil {
		t.Fatal(err)
	}
	_, key := a.addAgent(t, "agent", nil)
	started := a.startLost(t, key, accountID, "phone")
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/"+started.RecoveryID+"/confirm-session", session, nil)
	mustStatus(t, status, body, http.StatusUnauthorized)
	st, _ := a.recoveryRow(t, started.RecoveryID)
	if st != "pending" {
		t.Fatalf("status %s", st)
	}
}

func TestLostChannel_CancelNoticeGoesToLostChannel(t *testing.T) {
	a := newApp(t)
	number := "+15555550261"
	accountID := a.addPatient(t, phone(number))
	_, key := a.addAgent(t, "agent", nil)
	a.startLost(t, key, accountID, "phone")
	var saw bool
	for _, m := range a.deliveries(t, accountID) {
		if m.Channel != "sms" {
			continue
		}
		saw = true
		if m.Token != "" || m.Code != "" {
			t.Fatalf("secret on the lost channel: %#v", m)
		}
		if m.Destination != number || !strings.Contains(m.Message, "Not you? Cancel") {
			t.Fatalf("sms %#v", m)
		}
	}
	if !saw {
		t.Fatal("no sms to the lost phone")
	}
}

func TestLostChannel_SoleAdminRequiresSeniorAndDelay(t *testing.T) {
	a := newApp(t)
	org := a.addOrg(t)
	admin := a.addAccount(t, &org, "org_admin", phone("+15555550271"))
	_, key := a.addAgent(t, "agent", nil)
	_, seniorKey := a.addAgent(t, "senior", nil)
	started := a.startLost(t, key, admin, "phone")
	if started.Status != "pending_approval" {
		t.Fatalf("status %s", started.Status)
	}
	var approver string
	if err := a.pool.QueryRow(context.Background(), `SELECT required_approver FROM recoveries WHERE id = $1`, started.RecoveryID).Scan(&approver); err != nil {
		t.Fatal(err)
	}
	if approver != "senior_agent" {
		t.Fatalf("approver %s", approver)
	}
	status, body := a.do(t, http.MethodPost, "/v1/support/recoveries/"+started.RecoveryID+"/approve", key, nil)
	mustStatus(t, status, body, http.StatusForbidden)
	status, body = a.do(t, http.MethodPost, "/v1/support/recoveries/"+started.RecoveryID+"/approve", seniorKey, nil)
	mustStatus(t, status, body, http.StatusOK)
	token := tokenOnly(t, a.deliveries(t, admin), "email", a.emailOf(t, admin))
	status, body = a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, "", goodPassword))
	mustStatus(t, status, body, http.StatusBadRequest)
	a.clock.Advance(24 * time.Hour)
	status, body = a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, "", goodPassword))
	mustStatus(t, status, body, http.StatusOK)
}

func TestLostChannel_SecretsOnlyToRemainingChannel(t *testing.T) {
	a := newApp(t)
	_, key := a.addAgent(t, "agent", nil)

	lostPhone := a.addPatient(t, phone("+15555550281"))
	a.startLost(t, key, lostPhone, "phone")
	tokenOnly(t, a.deliveries(t, lostPhone), "email", a.emailOf(t, lostPhone))

	lostEmail := a.addPatient(t, phone("+15555550282"))
	a.startLost(t, key, lostEmail, "email")
	tokenOnly(t, a.deliveries(t, lostEmail), "sms", "+15555550282")
	for _, m := range a.deliveries(t, lostEmail) {
		if m.Channel == "email" && (m.Token != "" || m.Code != "") {
			t.Fatalf("secret on the lost email: %#v", m)
		}
	}
}

func TestNoPhoneOnFile_UsesLostPhonePath(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, nil)
	_, key := a.addAgent(t, "agent", nil)
	started := a.startLost(t, key, accountID, "")
	if started.Status != "pending" || a.lostOf(t, started.RecoveryID) != "phone" {
		t.Fatalf("status %s lost %s", started.Status, a.lostOf(t, started.RecoveryID))
	}
	for _, m := range a.deliveries(t, accountID) {
		if m.Channel == "sms" {
			t.Fatalf("sms with no phone on file: %#v", m)
		}
	}
	token := tokenOnly(t, a.deliveries(t, accountID), "email", a.emailOf(t, accountID))
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, "", goodPassword))
	mustStatus(t, status, body, http.StatusBadRequest)
}

func TestAfterLostPhoneRecovery_RecoveredChannelFrozenLostChannelRebindable(t *testing.T) {
	a := newApp(t)
	number := "+15555550291"
	accountID := a.addPatient(t, phone(number))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startLost(t, key, accountID, "phone")
	token := tokenOnly(t, a.deliveries(t, accountID), "email", a.emailOf(t, accountID))
	a.clock.Advance(24 * time.Hour)
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, "", goodPassword))
	mustStatus(t, status, body, http.StatusOK)
	_ = started
	session := a.addSession(t, accountID)
	beforeEmail := a.emailOf(t, accountID)
	status, body = a.do(t, http.MethodPatch, "/v1/accounts/me/contact", session, map[string]string{"email": "changed@example.test"})
	mustStatus(t, status, body, http.StatusLocked)
	if a.emailOf(t, accountID) != beforeEmail {
		t.Fatal("recovered email changed")
	}
	status, body = a.do(t, http.MethodPatch, "/v1/accounts/me/contact", session, map[string]string{"phone": "+15555550999"})
	mustStatus(t, status, body, http.StatusOK)
	if a.phoneOf(t, accountID) != number {
		t.Fatal("phone was written")
	}
	status, body = a.do(t, http.MethodPatch, "/v1/accounts/me/contact", session, map[string]string{"email": "changed@example.test", "phone": "+15555550999"})
	mustStatus(t, status, body, http.StatusLocked)
	if a.emailOf(t, accountID) != beforeEmail || a.phoneOf(t, accountID) != number {
		t.Fatal("contact changed")
	}
}

func TestConcurrentCompleteSingleChannel_OnlyOneWins(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550301"))
	_, key := a.addAgent(t, "agent", nil)
	a.startLost(t, key, accountID, "phone")
	token := tokenOnly(t, a.deliveries(t, accountID), "email", a.emailOf(t, accountID))
	a.clock.Advance(24 * time.Hour)

	const n = 50
	var wins, fails, other atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			status, _, err := a.roundTrip(http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, "", goodPassword))
			if err != nil {
				other.Add(1)
				return
			}
			switch status {
			case http.StatusOK:
				wins.Add(1)
			case http.StatusBadRequest:
				fails.Add(1)
			default:
				other.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || fails.Load() != n-1 || other.Load() != 0 {
		t.Fatalf("wins %d fails %d other %d", wins.Load(), fails.Load(), other.Load())
	}
	version, _ := a.accountSecrets(t, accountID)
	if version != 2 {
		t.Fatalf("credential version %d", version)
	}
}
