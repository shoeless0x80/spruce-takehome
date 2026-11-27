package clock

import (
	"testing"
	"time"
)

func TestFakeDoesNotSleep(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	f := NewFake(start)
	if !f.Now().Equal(start) {
		t.Fatalf("now = %s", f.Now())
	}
	f.Advance(30 * time.Minute)
	if !f.Now().Equal(start.Add(30 * time.Minute)) {
		t.Fatalf("advanced = %s", f.Now())
	}
	f.Set(start)
	if !f.Now().Equal(start) {
		t.Fatalf("set = %s", f.Now())
	}
}
