package security

import (
	"crypto/sha256"
	"crypto/subtle"
)

// HashEqualString compares two strings by their SHA-256 digests.
// Hashing first means a difference in length does not return early.
// Used for the demo key, which is a bearer-equivalent secret.
func HashEqualString(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}
