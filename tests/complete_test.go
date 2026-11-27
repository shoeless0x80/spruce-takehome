package tests

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/shoeless0x80/spruce-takehome/internal/security"
)

func completeBody(token, code, password string) map[string]string {
	return map[string]string{"token": token, "sms_code": code, "new_password": password}
}

func TestEmailTokenAlone_CannotComplete(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550123"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startRecovery(t, key, accountID)
	token, code, _ := factors(t, a.deliveries(t, accountID))
	wrong := "00000000"
	if wrong == code {
		wrong = "11111111"
	}
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, wrong, goodPassword))
	mustStatus(t, status, body, http.StatusBadRequest)
	got, attempts := a.recoveryRow(t, started.RecoveryID)
	if got != "pending" || attempts != 1 {
		t.Fatalf("status %s attempts %d", got, attempts)
	}
}

func TestSMSCodeAlone_CannotComplete(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550123"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startRecovery(t, key, accountID)
	_, code, _ := factors(t, a.deliveries(t, accountID))
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody("not-the-email-token", code, goodPassword))
	mustStatus(t, status, body, http.StatusBadRequest)
	got, attempts := a.recoveryRow(t, started.RecoveryID)
	if got != "pending" || attempts != 0 {
		t.Fatalf("status %s attempts %d", got, attempts)
	}
}

func TestWeakPassword_RejectedAndRecoveryNotConsumed(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550123"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startRecovery(t, key, accountID)
	token, code, _ := factors(t, a.deliveries(t, accountID))

	cases := []struct {
		password string
		reason   string
	}{
		{"short", "too_short"},
		{"password12345", "breached"},
		{testPassword, "same_as_current"},
	}
	for _, tc := range cases {
		status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, code, tc.password))
		mustStatus(t, status, body, http.StatusUnprocessableEntity)
		var got struct {
			Error   string   `json:"error"`
			Reasons []string `json:"reasons"`
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		if got.Error != "password_policy" || len(got.Reasons) != 1 || got.Reasons[0] != tc.reason {
			t.Fatalf("%s: %s", tc.password, body)
		}
		st, attempts := a.recoveryRow(t, started.RecoveryID)
		if st != "pending" || attempts != 0 {
			t.Fatalf("after %s: status %s attempts %d", tc.reason, st, attempts)
		}
	}

	status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, code, goodPassword))
	mustStatus(t, status, body, http.StatusOK)
	st, _ := a.recoveryRow(t, started.RecoveryID)
	if st != "completed" {
		t.Fatalf("status %s", st)
	}
}

func TestUnknownTokenAndWrongCode_IdenticalResponses(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550123"))
	_, key := a.addAgent(t, "agent", nil)
	a.startRecovery(t, key, accountID)
	token, code, _ := factors(t, a.deliveries(t, accountID))
	wrong := "22222222"
	if wrong == code {
		wrong = "33333333"
	}
	s1, b1 := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody("unknown-token", wrong, goodPassword))
	s2, b2 := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, wrong, goodPassword))
	if s1 != s2 || string(b1) != string(b2) {
		t.Fatalf("mismatch %d %s vs %d %s", s1, b1, s2, b2)
	}
	mustStatus(t, s1, b1, http.StatusBadRequest)
}

func TestExpiredToken_Fails(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550123"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startRecovery(t, key, accountID)
	token, code, _ := factors(t, a.deliveries(t, accountID))
	a.clock.Advance(31 * time.Minute)
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, code, goodPassword))
	mustStatus(t, status, body, http.StatusBadRequest)
	st, attempts := a.recoveryRow(t, started.RecoveryID)
	if st != "pending" || attempts != 0 {
		t.Fatalf("before re-initiate: %s attempts %d", st, attempts)
	}
	again, againBody := a.do(t, http.MethodPost, "/v1/support/recoveries", key, initiateBody(accountID))
	mustStatus(t, again, againBody, http.StatusTooManyRequests)
	var cooldown map[string]string
	if err := json.Unmarshal(againBody, &cooldown); err != nil {
		t.Fatal(err)
	}
	if cooldown["error"] != "account_cooldown" {
		t.Fatalf("body %s", againBody)
	}
	st, _ = a.recoveryRow(t, started.RecoveryID)
	if st != "expired" {
		t.Fatalf("status %s", st)
	}
	if n := a.recoveryCount(t, accountID); n != 1 {
		t.Fatalf("rows %d", n)
	}
}

func TestReplayTokenAfterCompletion_Fails(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550123"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startRecovery(t, key, accountID)
	token, code, _ := factors(t, a.deliveries(t, accountID))
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, code, goodPassword))
	mustStatus(t, status, body, http.StatusOK)
	version, hash := a.accountSecrets(t, accountID)
	if version != 2 {
		t.Fatalf("version %d", version)
	}
	ok, err := security.VerifyPassword(hash, goodPassword)
	if err != nil || !ok {
		t.Fatalf("new password verify ok=%v err=%v", ok, err)
	}
	ok, err = security.VerifyPassword(hash, testPassword)
	if err != nil || ok {
		t.Fatalf("old password still matches ok=%v err=%v", ok, err)
	}
	status, body = a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, code, goodPassword+"-again"))
	mustStatus(t, status, body, http.StatusBadRequest)
	version2, hash2 := a.accountSecrets(t, accountID)
	if version2 != version || hash2 != hash {
		t.Fatal("replay changed the credential")
	}
	st, _ := a.recoveryRow(t, started.RecoveryID)
	if st != "completed" {
		t.Fatalf("status %s", st)
	}
}

func TestBruteForceSMSCode_LocksAndCorrectCodeAfterLockFails(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550123"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startRecovery(t, key, accountID)
	token, code, _ := factors(t, a.deliveries(t, accountID))
	wrong := "44444444"
	if wrong == code {
		wrong = "55555555"
	}
	for i := 0; i < 5; i++ {
		status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, wrong, goodPassword))
		mustStatus(t, status, body, http.StatusBadRequest)
	}
	st, attempts := a.recoveryRow(t, started.RecoveryID)
	if st != "locked" || attempts != 5 {
		t.Fatalf("after five: %s attempts %d", st, attempts)
	}
	status, body := a.do(t, http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, code, goodPassword))
	mustStatus(t, status, body, http.StatusBadRequest)
	st, attempts = a.recoveryRow(t, started.RecoveryID)
	if st != "locked" || attempts != 5 {
		t.Fatalf("after correct code: %s attempts %d", st, attempts)
	}
	version, _ := a.accountSecrets(t, accountID)
	if version != 1 {
		t.Fatalf("version %d", version)
	}
}
