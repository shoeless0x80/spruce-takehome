package tests

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
)

func TestConcurrentCompleteSameToken_OnlyOneWins(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550181"))
	_, key := a.addAgent(t, "agent", nil)
	a.startRecovery(t, key, accountID)
	token, code, _ := factors(t, a.deliveries(t, accountID))

	const n = 50
	codes := make([]int, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			codes[i], _, _ = a.roundTrip(http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, code, goodPassword))
		}(i)
	}
	close(start)
	wg.Wait()

	ok := 0
	for _, code := range codes {
		switch code {
		case http.StatusOK:
			ok++
		case http.StatusBadRequest:
		default:
			t.Fatalf("status %d in %v", code, codes)
		}
	}
	if ok != 1 {
		t.Fatalf("successes %d", ok)
	}
	version, hash := a.accountSecrets(t, accountID)
	if version != 2 {
		t.Fatalf("credential_version %d", version)
	}
	match, err := verify(hash, goodPassword)
	if err != nil || !match {
		t.Fatalf("password verify match=%v err=%v", match, err)
	}
}

func TestConcurrentInitiate_ExactlyOneActive_CapHolds(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550182"))
	_, key := a.addAgent(t, "agent", nil)
	const n = 50
	var okN, limited, other atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			status, _, err := a.roundTrip(http.MethodPost, "/v1/support/recoveries", key, initiateBody(accountID))
			if err != nil {
				other.Add(1)
				return
			}
			switch status {
			case http.StatusOK:
				okN.Add(1)
			case http.StatusTooManyRequests:
				limited.Add(1)
			default:
				other.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if okN.Load() != 3 || limited.Load() != n-3 || other.Load() != 0 {
		t.Fatalf("ok=%d limited=%d other=%d", okN.Load(), limited.Load(), other.Load())
	}
	if got := a.recoveryCount(t, accountID); got != 3 {
		t.Fatalf("rows %d", got)
	}
	if got := a.activeRecoveries(t, accountID); got != 1 {
		t.Fatalf("active %d", got)
	}
}

func TestConcurrentWrongCodes_CannotExceedAttemptLimit(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550183"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startRecovery(t, key, accountID)
	token, code, _ := factors(t, a.deliveries(t, accountID))
	wrong := "66666666"
	if wrong == code {
		wrong = "77777777"
	}
	const n = 50
	var wg sync.WaitGroup
	start := make(chan struct{})
	bad := 0
	var mu sync.Mutex
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			status, _, _ := a.roundTrip(http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, wrong, goodPassword))
			if status != http.StatusBadRequest {
				mu.Lock()
				bad = status
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if bad != 0 {
		t.Fatalf("unexpected status %d", bad)
	}
	st, attempts := a.recoveryRow(t, started.RecoveryID)
	if st != "locked" || attempts != 5 {
		t.Fatalf("status %s attempts %d", st, attempts)
	}
}

func TestConcurrentGuesses_AtMostMaxCodeComparisons(t *testing.T) {
	a := newApp(t)
	accountID := a.addPatient(t, phone("+15555550184"))
	_, key := a.addAgent(t, "agent", nil)
	started := a.startRecovery(t, key, accountID)
	token, code, _ := factors(t, a.deliveries(t, accountID))
	wrong := "88888888"
	if wrong == code {
		wrong = "99999999"
	}
	var compared atomic.Int32
	a.svc.SetHMACCompareHook(func() { compared.Add(1) })

	const n = 50
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, _ = a.roundTrip(http.MethodPost, "/v1/recoveries/complete", "", completeBody(token, wrong, goodPassword))
		}()
	}
	close(start)
	wg.Wait()

	if got := compared.Load(); got > 5 {
		t.Fatalf("HMAC comparisons %d", got)
	}
	st, attempts := a.recoveryRow(t, started.RecoveryID)
	if st != "locked" || attempts != 5 {
		t.Fatalf("status %s attempts %d", st, attempts)
	}
}
