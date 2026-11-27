package security

import (
	"strings"
	"unicode/utf8"
)

// MaskEmail keeps the first character of the local part, the first character
// of the domain, and the public suffix dot-segment: j***@g***.com.
// Anything we cannot parse becomes "***". A short or odd address must not
// fall back to the raw value.
func MaskEmail(email string) string {
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return "***"
	}
	local := email[:at]
	domain := email[at+1:]
	lr, _ := utf8.DecodeRuneInString(local)
	if lr == utf8.RuneError {
		return "***"
	}
	dot := strings.LastIndex(domain, ".")
	if dot <= 0 {
		dr, _ := utf8.DecodeRuneInString(domain)
		if dr == utf8.RuneError {
			return "***"
		}
		return string(lr) + "***@" + string(dr) + "***"
	}
	dr, _ := utf8.DecodeRuneInString(domain[:dot])
	if dr == utf8.RuneError {
		return "***"
	}
	return string(lr) + "***@" + string(dr) + "***" + domain[dot:]
}

// MaskPhone keeps the last four digits: ***-***-1234.
// Fewer than four digits becomes "***", never the raw phone.
func MaskPhone(phone string) string {
	digits := make([]rune, 0, len(phone))
	for _, r := range phone {
		if r >= '0' && r <= '9' {
			digits = append(digits, r)
		}
	}
	if len(digits) < 4 {
		return "***"
	}
	return "***-***-" + string(digits[len(digits)-4:])
}
