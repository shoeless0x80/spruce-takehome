package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// OWASP Password Storage Cheat Sheet: Argon2id, m=19 MiB, t=2, p=1.
// A 16-byte salt and a 32-byte tag match the same guidance. These are the
// only parameters we will hash or verify. Refusing anything else means a
// tampered password_hash row cannot ask us to allocate a huge amount of RAM.
const (
	argonMemory  uint32 = 19 * 1024
	argonTime    uint32 = 2
	argonThreads uint8  = 1
	argonKeyLen  uint32 = 32
	argonSaltLen        = 16

	MinPasswordLen = 12
	MaxPasswordLen = 128
)

const (
	ReasonTooShort      = "too_short"
	ReasonTooLong       = "too_long"
	ReasonBreached      = "breached"
	ReasonSameAsCurrent = "same_as_current"
)

// StatelessViolations are the checks that do not touch a stored credential.
// They are safe to run before a token lookup: the answer says nothing about
// whether the recovery exists. There are no composition rules.
func StatelessViolations(password string) []string {
	var reasons []string
	n := utf8.RuneCountInString(password)
	if n < MinPasswordLen {
		reasons = append(reasons, ReasonTooShort)
	}
	if n > MaxPasswordLen {
		reasons = append(reasons, ReasonTooLong)
	}
	if Breached(password) {
		reasons = append(reasons, ReasonBreached)
	}
	return reasons
}

// HashPassword returns a PHC string. The salt comes from crypto/rand.
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return formatPHC(salt, sum), nil
}

func formatPHC(salt, sum []byte) string {
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(sum),
	)
}

// VerifyPassword reports whether password matches a PHC string we produced.
// The tag comparison is constant time. A malformed or foreign-parameter
// string is an error, not a mismatch, so a caller does not treat tampering
// as "wrong password".
func VerifyPassword(phc, password string) (bool, error) {
	salt, want, err := parsePHC(phc)
	if err != nil {
		return false, err
	}
	got := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	if len(got) != len(want) {
		return false, errors.New("argon2 tag length mismatch")
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

func parsePHC(phc string) (salt, sum []byte, err error) {
	// $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return nil, nil, errors.New("malformed password hash")
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return nil, nil, errors.New("malformed password hash params")
	}
	if m != argonMemory || t != argonTime || p != argonThreads {
		return nil, nil, errors.New("unexpected password hash params")
	}
	salt, err = base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) != argonSaltLen {
		return nil, nil, errors.New("malformed password salt")
	}
	sum, err = base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(sum) != int(argonKeyLen) {
		return nil, nil, errors.New("malformed password tag")
	}
	return salt, sum, nil
}
