package security

import (
	_ "embed"
	"strings"
)

// A small embedded list, not the full HIBP corpus. It exists so the policy
// rejects passwords that are common even when they clear the length floor.
// Comparison is case-insensitive. The list is not a secret.
//
//go:embed breached.txt
var breachedRaw string

var breachedSet = func() map[string]struct{} {
	m := make(map[string]struct{})
	for _, line := range strings.Split(breachedRaw, "\n") {
		line = strings.TrimSpace(strings.ToLower(line))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m[line] = struct{}{}
	}
	return m
}()

// Breached reports whether password is on the embedded list.
func Breached(password string) bool {
	_, ok := breachedSet[strings.ToLower(password)]
	return ok
}
