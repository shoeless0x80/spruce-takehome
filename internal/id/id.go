// Package id generates UUID version-4 strings from crypto/rand.
package id

import "crypto/rand"

// New returns a canonical lowercase UUID. Version and variant bits are set
// so the value is accepted by Postgres uuid.
func New() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 36)
	pos := 0
	for i, c := range b {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out[pos] = '-'
			pos++
		}
		out[pos] = hexdigits[c>>4]
		out[pos+1] = hexdigits[c&0x0f]
		pos += 2
	}
	return string(out), nil
}
