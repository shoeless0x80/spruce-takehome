package tests

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func TestAgentResponse_NeverContainsSecretsOrFullContact(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550123"))
	_, key := a.addAgent(t, "agent", nil)
	status, body := a.do(t, http.MethodPost, "/v1/support/recoveries", key, initiateBody(accountID))
	mustStatus(t, status, body, http.StatusOK)

	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"recovery_id": true, "status": true, "masked_email": true, "masked_phone": true, "expires_at": true}
	if len(raw) != len(allowed) {
		t.Fatalf("keys %v", raw)
	}
	for k := range raw {
		if !allowed[k] {
			t.Fatalf("unexpected key %s", k)
		}
	}
	if raw["status"] != "pending" {
		t.Fatalf("status %v", raw["status"])
	}
	if raw["masked_email"] != "1***@1***.test" && !strings.Contains(raw["masked_email"].(string), "***") {
		t.Fatalf("mask %v", raw["masked_email"])
	}
	text := string(body)
	email := accountID + "@example.test"
	if strings.Contains(text, email) || strings.Contains(text, "+15555550123") {
		t.Fatalf("full contact in response: %s", text)
	}
	msgs := a.deliveries(t, accountID)
	if len(msgs) != 2 {
		t.Fatalf("patient should get email and sms only, got %#v", msgs)
	}
	token, code, cancel := factors(t, msgs)
	if strings.Contains(text, token) || strings.Contains(text, code) || strings.Contains(text, cancel) {
		t.Fatalf("secret in response: %s", text)
	}
	var sawEmail, sawSMS bool
	for _, m := range msgs {
		if m.Channel == "email" {
			sawEmail = true
			if m.Destination != email || m.Token == "" || m.Code != "" {
				t.Fatalf("email delivery %#v", m)
			}
		}
		if m.Channel == "sms" {
			sawSMS = true
			if m.Destination != "+15555550123" || m.Code == "" || m.Token != "" {
				t.Fatalf("sms delivery %#v", m)
			}
		}
	}
	if !sawEmail || !sawSMS {
		t.Fatal("missing channel")
	}

	again, againBody := a.do(t, http.MethodPost, "/v1/support/recoveries", key, initiateBody(accountID))
	mustStatus(t, again, againBody, http.StatusOK)
	if strings.Contains(string(againBody), email) || strings.Contains(string(againBody), "+15555550123") {
		t.Fatalf("full contact in second response: %s", againBody)
	}
}

func TestAgentCannotRedirectDelivery(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550123"))
	_, key := a.addAgent(t, "agent", nil)
	for _, extra := range []string{"email", "phone", "password"} {
		body := initiateBody(accountID)
		body[extra] = "attacker@example.test"
		status, resp := a.do(t, http.MethodPost, "/v1/support/recoveries", key, body)
		mustStatus(t, status, resp, http.StatusBadRequest)
	}
	if n := a.recoveryCount(t, accountID); n != 0 {
		t.Fatalf("recoveries created: %d", n)
	}
}

func TestAgentCannotRecoverOwnAccount(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550123"))
	_, key := a.addAgent(t, "agent", &accountID)
	status, body := a.do(t, http.MethodPost, "/v1/support/recoveries", key, initiateBody(accountID))
	mustStatus(t, status, body, http.StatusForbidden)
	if n := a.recoveryCount(t, accountID); n != 0 {
		t.Fatalf("recoveries created: %d", n)
	}
}

func TestAccountWithoutPhone_RequiresEscalation(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, nil)
	_, key := a.addAgent(t, "agent", nil)
	bodyIn := initiateBody(accountID)
	bodyIn["lost_channel"] = "email"
	status, body := a.do(t, http.MethodPost, "/v1/support/recoveries", key, bodyIn)
	mustStatus(t, status, body, http.StatusUnprocessableEntity)
	var got map[string]string
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got["status"] != "needs_escalation" || len(got) != 1 {
		t.Fatalf("body %s", body)
	}
	if n := a.recoveryCount(t, accountID); n != 0 {
		t.Fatalf("recoveries created: %d", n)
	}
}

func TestAgentRateLimit_BlocksMassInitiation(t *testing.T) {
	a := newApp(t)
	_, key := a.addAgent(t, "agent", nil)
	var accounts []string
	for i := 0; i < 11; i++ {
		accounts = append(accounts, a.addPatient(t, phone("+15555550100")))
	}
	for i := 0; i < 10; i++ {
		status, body := a.do(t, http.MethodPost, "/v1/support/recoveries", key, initiateBody(accounts[i]))
		mustStatus(t, status, body, http.StatusOK)
	}
	status, body := a.do(t, http.MethodPost, "/v1/support/recoveries", key, initiateBody(accounts[10]))
	mustStatus(t, status, body, http.StatusTooManyRequests)

	_, burstKey := a.addAgent(t, "agent", nil)
	var burstAccounts []string
	for i := 0; i < 20; i++ {
		burstAccounts = append(burstAccounts, a.addPatient(t, phone("+15555550101")))
	}
	var wg sync.WaitGroup
	codes := make([]int, len(burstAccounts))
	start := make(chan struct{})
	for i := range burstAccounts {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			codes[i], _, _ = a.roundTrip(http.MethodPost, "/v1/support/recoveries", burstKey, initiateBody(burstAccounts[i]))
		}(i)
	}
	close(start)
	wg.Wait()
	ok, limited := 0, 0
	for _, code := range codes {
		switch code {
		case http.StatusOK:
			ok++
		case http.StatusTooManyRequests:
			limited++
		default:
			t.Fatalf("unexpected status %d in %v", code, codes)
		}
	}
	if ok != 10 || limited != 10 {
		t.Fatalf("ok=%d limited=%d", ok, limited)
	}
}
