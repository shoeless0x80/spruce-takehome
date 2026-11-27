package audit

import (
	"bytes"
	"testing"
	"time"
)

func TestCanonicalIgnoresMapOrder(t *testing.T) {
	ts := time.Date(2026, 3, 1, 2, 3, 4, 5000, time.UTC)
	acct := "acct"
	a := Entry{
		TS: ts, ActorType: "agent", ActorID: "ag", Action: "recovery.initiated",
		AccountID: &acct,
		Detail:    map[string]any{"ticket_id": "T-1", "needs_review": false},
	}
	b := Entry{
		TS: ts, ActorType: "agent", ActorID: "ag", Action: "recovery.initiated",
		AccountID: &acct,
		Detail:    map[string]any{"needs_review": false, "ticket_id": "T-1"},
	}
	ab, err := Canonical(a)
	if err != nil {
		t.Fatal(err)
	}
	bb, err := Canonical(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ab, bb) {
		t.Fatalf("canonical drifted\n%s\n%s", ab, bb)
	}
}

func TestVerifyDetectsTamper(t *testing.T) {
	ts := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	prev := make([]byte, 32)
	e1 := Entry{TS: ts, ActorType: "agent", ActorID: "a", Action: "recovery.initiated", Detail: map[string]any{"ticket_id": "T"}}
	h1, err := Hash(prev, e1)
	if err != nil {
		t.Fatal(err)
	}
	e2 := Entry{TS: ts.Add(time.Second), ActorType: "anonymous", ActorID: "r", Action: "recovery.completed", Detail: map[string]any{}}
	h2, err := Hash(h1, e2)
	if err != nil {
		t.Fatal(err)
	}
	rows := []Stored{{Entry: e1, PrevHash: prev, Hash: h1}, {Entry: e2, PrevHash: h1, Hash: h2}}
	if err := Verify(rows); err != nil {
		t.Fatal(err)
	}
	rows[0].Detail["ticket_id"] = "tampered"
	if err := Verify(rows); err == nil {
		t.Fatal("tamper not detected")
	}
}
