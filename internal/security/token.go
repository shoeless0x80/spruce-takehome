package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"math/big"
)

// NewToken returns a 32-byte secret as base64url (no padding) and the
// SHA-256 of that exact string. Callers store only the digest.
//
// SHA-256 is enough here because the secret is 256 bits: the digest is not
// being asked to hide a short, guessable value. The SMS code is different
// and uses HMAC (see SMSMAC).
func NewToken() (plain string, sum []byte, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", nil, err
	}
	plain = base64.RawURLEncoding.EncodeToString(raw)
	return plain, HashToken(plain), nil
}

// HashToken is SHA-256 of the token string the client presents, not of the
// decoded bytes. Lookup and storage have to hash the same representation.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	out := make([]byte, sha256.Size)
	copy(out, sum[:])
	return out
}

// NewSMSCode returns eight decimal digits with no modulo bias.
// rand.Int rejects out-of-range values; taking a byte mod 10 would not.
func NewSMSCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(100_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%08d", n.Int64()), nil
}

// SMSMAC is HMAC-SHA256(key, recoveryID || "." || code).
//
// The recovery id is a 36-character canonical UUID and the code is 8 digits,
// so the concatenation is unambiguous today. The dot is still there so a
// future change to either length cannot make two different pairs hash the
// same. The server key is what makes a database leak insufficient to recover
// the code: 1e8 SHA-256 preimages would be cheap, 1e8 HMACs without the key
// are not.
func SMSMAC(key []byte, recoveryID, code string) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte(recoveryID))
	_, _ = m.Write([]byte{'.'})
	_, _ = m.Write([]byte(code))
	return m.Sum(nil)
}

// EqualMAC compares two MACs in constant time. hmac.Equal reports false
// when the lengths differ, which is what we want for a missing MAC.
func EqualMAC(a, b []byte) bool {
	return hmac.Equal(a, b)
}

// EqualHash compares two equal-width digests in constant time.
// Callers that need to hide a length difference hash both sides first.
func EqualHash(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}
