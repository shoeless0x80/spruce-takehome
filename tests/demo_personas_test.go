package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shoeless0x80/spruce-takehome/internal/audit"
	"github.com/shoeless0x80/spruce-takehome/internal/demo"
	"github.com/shoeless0x80/spruce-takehome/internal/httpapi"
	"github.com/shoeless0x80/spruce-takehome/internal/store"
)

func TestDemoPersonas_RequireKeyAndWork(t *testing.T) {
	a := newApp(t)
	const demoKey = "demo-key-for-tests!!"
	srv := httptest.NewServer(httpapi.New(a.svc, httpapi.Config{
		DemoMode: true, DemoKey: demoKey, IPPerMin: 100000, IPBurst: 100000,
	}))
	t.Cleanup(srv.Close)

	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/demo/personas"},
		{http.MethodPost, "/demo/reset"},
	} {
		req, err := http.NewRequest(c.method, srv.URL+c.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := a.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s %s without key: %d", c.method, c.path, res.StatusCode)
		}
	}

	status, body := demoCall(t, a.client, http.MethodPost, srv.URL+"/demo/reset", demoKey, "", nil)
	if status != http.StatusOK {
		t.Fatalf("reset %d %s", status, body)
	}
	rows, err := store.ListAudit(context.Background(), a.pool)
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.VerifyRows(rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Action != "demo.reset" {
		t.Fatalf("genesis chain %#v", rows)
	}

	status, body = demoCall(t, a.client, http.MethodGet, srv.URL+"/demo/personas", demoKey, "", nil)
	if status != http.StatusOK {
		t.Fatalf("personas %d %s", status, body)
	}
	var personas []persona
	if err := json.Unmarshal(body, &personas); err != nil {
		t.Fatal(err)
	}
	byName := map[string]persona{}
	for _, p := range personas {
		byName[p.Name] = p
		if p.Credential == "" || p.Credential == demoKey {
			t.Fatalf("bad credential for %s", p.Name)
		}
	}
	want := []string{"agent", "senior_agent", "senior_agent_2", "linked_agent", "coadmin_a", "coadmin_b", "solo_admin", "clinician", "patient"}
	if len(personas) != len(want) {
		t.Fatalf("personas %d", len(personas))
	}
	if byName["patient"].AccountID != store.DemoPatientID || byName["patient"].CredentialType != "session" {
		t.Fatalf("patient %#v", byName["patient"])
	}
	if byName["agent"].CredentialType != "api_key" || byName["agent"].AccountID != "" {
		t.Fatalf("agent %#v", byName["agent"])
	}

	var stored string
	err = a.pool.QueryRow(context.Background(), `
		SELECT concat_ws(E'\n',
			(SELECT coalesce(string_agg(password_hash, E'\n'), '') FROM accounts),
			(SELECT coalesce(string_agg(encode(api_key_hash, 'escape'), E'\n'), '') FROM agents),
			(SELECT coalesce(string_agg(encode(token_hash, 'escape'), E'\n'), '') FROM sessions)
		)
	`).Scan(&stored)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range append([]string{demoKey, demo.Password}, credentials(personas)...) {
		if strings.Contains(stored, secret) {
			t.Fatal("plaintext credential stored")
		}
	}

	agent := byName["agent"].Credential
	status, body = demoCall(t, a.client, http.MethodPost, srv.URL+"/v1/support/recoveries", "", agent, initiateBody(byName["coadmin_a"].AccountID))
	if status != http.StatusOK {
		t.Fatalf("initiate co-admin %d %s", status, body)
	}
	var started started
	if err := json.Unmarshal(body, &started); err != nil {
		t.Fatal(err)
	}
	status, body = demoCall(t, a.client, http.MethodPost, srv.URL+"/v1/support/recoveries/"+started.RecoveryID+"/approve", "", byName["senior_agent"].Credential, nil)
	if status != http.StatusForbidden {
		t.Fatalf("senior on org-admin recovery %d %s", status, body)
	}
	status, body = demoCall(t, a.client, http.MethodPost, srv.URL+"/v1/org/recoveries/"+started.RecoveryID+"/approve", "", byName["coadmin_b"].Credential, nil)
	if status != http.StatusOK {
		t.Fatalf("co-admin approve %d %s", status, body)
	}
	status, body = demoCall(t, a.client, http.MethodPost, srv.URL+"/v1/support/recoveries", "", byName["linked_agent"].Credential, initiateBody(store.DemoPatientID))
	if status != http.StatusForbidden {
		t.Fatalf("linked agent %d %s", status, body)
	}
	status, body = demoCall(t, a.client, http.MethodPost, srv.URL+"/v1/support/recoveries", "", agent, initiateBody(store.DemoPatientID))
	if status != http.StatusOK {
		t.Fatalf("initiate patient %d %s", status, body)
	}
	token, code, _ := factors(t, a.deliveries(t, store.DemoPatientID))
	status, body = demoCall(t, a.client, http.MethodGet, srv.URL+"/demo/personas", demoKey, "", nil)
	if status != http.StatusOK {
		t.Fatalf("personas again %d %s", status, body)
	}
	if strings.Contains(string(body), token) || strings.Contains(string(body), code) || strings.Contains(string(body), demo.Password) {
		t.Fatal("personas returned a recovery secret or the password")
	}
	rows, err = store.ListAudit(context.Background(), a.pool)
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.VerifyRows(rows); err != nil {
		t.Fatal(err)
	}
}

type persona struct {
	Name           string `json:"name"`
	Label          string `json:"label"`
	Role           string `json:"role"`
	AccountID      string `json:"account_id"`
	CredentialType string `json:"credential_type"`
	Credential     string `json:"credential"`
}

func credentials(rows []persona) []string {
	out := make([]string, len(rows))
	for i, row := range rows {
		out[i] = row.Credential
	}
	return out
}

func demoCall(t *testing.T, client *http.Client, method, url, demoKey, bearer string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if demoKey != "" {
		req.Header.Set("X-Demo-Key", demoKey)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, out
}
