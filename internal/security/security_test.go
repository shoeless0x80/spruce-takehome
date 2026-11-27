package security

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestNewTokenIsHashedNotStoredPlain(t *testing.T) {
	plain, sum, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 32 {
		t.Fatalf("raw len %d", len(raw))
	}
	if len(sum) != 32 {
		t.Fatalf("sum len %d", len(sum))
	}
	again := HashToken(plain)
	if !EqualHash(sum, again) {
		t.Fatal("hash does not match HashToken of the presented string")
	}
	if strings.Contains(string(sum), plain) {
		t.Fatal("digest contains the token")
	}
}

func TestSMSCodeShapeAndMAC(t *testing.T) {
	seen := map[string]struct{}{}
	for i := 0; i < 20; i++ {
		code, err := NewSMSCode()
		if err != nil {
			t.Fatal(err)
		}
		if len(code) != 8 {
			t.Fatalf("code %q", code)
		}
		for _, c := range code {
			if c < '0' || c > '9' {
				t.Fatalf("code %q", code)
			}
		}
		seen[code] = struct{}{}
	}
	if len(seen) < 2 {
		t.Fatal("codes did not vary")
	}

	key := []byte("test-hmac-key-32-bytes-minimum!!")
	id := "11111111-1111-4111-8111-111111111111"
	mac := SMSMAC(key, id, "01234567")
	if !EqualMAC(mac, SMSMAC(key, id, "01234567")) {
		t.Fatal("mac not stable")
	}
	if EqualMAC(mac, SMSMAC(key, id, "01234568")) {
		t.Fatal("different code matched")
	}
	if EqualMAC(mac, SMSMAC(key, "22222222-2222-4222-8222-222222222222", "01234567")) {
		t.Fatal("different recovery matched")
	}
	if EqualMAC(mac, SMSMAC([]byte("other-key-32-bytes-minimum!!!!"), id, "01234567")) {
		t.Fatal("different key matched")
	}
}

func TestStatelessPolicy(t *testing.T) {
	if got := StatelessViolations("short"); !sameStrings(got, []string{ReasonTooShort}) {
		t.Fatalf("short: %v", got)
	}
	if got := StatelessViolations("password"); !sameStrings(got, []string{ReasonTooShort, ReasonBreached}) {
		t.Fatalf("short breached: %v", got)
	}
	if got := StatelessViolations("password12345"); !sameStrings(got, []string{ReasonBreached}) {
		t.Fatalf("breached: %v", got)
	}
	if got := StatelessViolations("PASSWORD12345"); !sameStrings(got, []string{ReasonBreached}) {
		t.Fatalf("case: %v", got)
	}
	long := strings.Repeat("a", 129)
	if got := StatelessViolations(long); !sameStrings(got, []string{ReasonTooLong}) {
		t.Fatalf("long: %v", got)
	}
	// No composition rules: symbols only, length 12, not on the list.
	if got := StatelessViolations("!!!!!!!!!!!!"); got != nil {
		t.Fatalf("symbols: %v", got)
	}
	if got := StatelessViolations("correct-horse-battery"); got != nil {
		t.Fatalf("ok: %v", got)
	}
}

func TestArgon2RoundTrip(t *testing.T) {
	const pw = "correct-horse-battery"
	phc, err := HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(phc, pw) {
		t.Fatal("phc contains the password")
	}
	if !strings.HasPrefix(phc, "$argon2id$") {
		t.Fatal(phc)
	}
	ok, err := VerifyPassword(phc, pw)
	if err != nil || !ok {
		t.Fatalf("verify ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword(phc, pw+"x")
	if err != nil || ok {
		t.Fatalf("mismatch ok=%v err=%v", ok, err)
	}
	if _, err := VerifyPassword("$argon2id$v=19$m=1,t=1,p=1$aa$bb", pw); err == nil {
		t.Fatal("foreign params accepted")
	}
}

func TestMask(t *testing.T) {
	if got := MaskEmail("john@gmail.com"); got != "j***@g***.com" {
		t.Fatalf("email %q", got)
	}
	if got := MaskEmail("not-an-email"); got != "***" {
		t.Fatalf("bad email %q", got)
	}
	if got := MaskPhone("+1 (555) 555-1234"); got != "***-***-1234" {
		t.Fatalf("phone %q", got)
	}
	if got := MaskPhone("12"); got != "***" {
		t.Fatalf("short phone %q", got)
	}
}

func sameStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}
