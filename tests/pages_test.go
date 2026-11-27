package tests

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

const pageCSP = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

func TestRecoverAndCancelPages_SendCSP(t *testing.T) {
	a := newApp(t)
	for _, path := range []string{"/recover", "/cancel"} {
		res, err := a.client.Get(a.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s %d", path, res.StatusCode)
		}
		if res.Header.Get("Content-Security-Policy") != pageCSP {
			t.Fatalf("%s csp %q", path, res.Header.Get("Content-Security-Policy"))
		}
		if res.Header.Get("X-Content-Type-Options") != "nosniff" || res.Header.Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("%s missing security headers", path)
		}
		if strings.Contains(string(body), "innerHTML") || strings.Contains(string(body), "<script>") {
			t.Fatalf("%s has an inline script", path)
		}
	}
	res, err := a.client.Get(a.srv.URL + "/assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("app.js %d", res.StatusCode)
	}
	if strings.Contains(string(js), "innerHTML") || strings.Contains(string(js), "localStorage") {
		t.Fatal("page script stores data or writes HTML")
	}
}

func TestDemoPages_HiddenUnlessDemoMode(t *testing.T) {
	a := newApp(t)
	checks := []struct{ method, path string }{
		{http.MethodGet, "/demo/outbox"},
		{http.MethodGet, "/demo/personas"},
		{http.MethodPost, "/demo/reset"},
	}
	for _, c := range checks {
		req, err := http.NewRequest(c.method, a.srv.URL+c.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := a.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Fatalf("%s %s %d", c.method, c.path, res.StatusCode)
		}
	}
}

func TestNotificationLinks_UsePageFragments(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550123"))
	_, key := a.addAgent(t, "agent", nil)
	a.startRecovery(t, key, accountID)
	var sawEmail, sawSMS bool
	for _, m := range a.deliveries(t, accountID) {
		if m.Channel == "email" && m.Token != "" {
			sawEmail = true
			if !strings.Contains(m.Message, "http://test.local/recover#t=") || !strings.Contains(m.Message, "http://test.local/cancel#ct=") {
				t.Fatalf("email links %q", m.Message)
			}
		}
		if m.Channel == "sms" && m.Code != "" {
			sawSMS = true
			if strings.Contains(m.Message, "/recover#") {
				t.Fatal("sms carried the email link")
			}
			if !strings.Contains(m.Message, "http://test.local/cancel#ct=") {
				t.Fatalf("sms cancel link %q", m.Message)
			}
		}
	}
	if !sawEmail || !sawSMS {
		t.Fatal("missing delivery")
	}
}
