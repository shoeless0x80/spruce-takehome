package recovery

// Error is a mapped HTTP failure. The Code is the public body, not a Go leak.
type Error struct {
	Status  int
	Code    string
	Reasons []string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Code
}

func PolicyError(reasons []string) *Error {
	out := make([]string, len(reasons))
	copy(out, reasons)
	return &Error{Status: 422, Code: "password_policy", Reasons: out}
}

var (
	ErrBadRequest           = &Error{Status: 400, Code: "bad_request"}
	ErrInvalidOrExpired     = &Error{Status: 400, Code: "invalid_or_expired"}
	ErrUnauthorized         = &Error{Status: 401, Code: "unauthorized"}
	ErrForbidden            = &Error{Status: 403, Code: "forbidden"}
	ErrNotFound             = &Error{Status: 404, Code: "not_found"}
	ErrConflict             = &Error{Status: 409, Code: "active_recovery_exists"}
	ErrNotApprovable        = &Error{Status: 409, Code: "not_approvable"}
	ErrNeedsEscalation      = &Error{Status: 422, Code: "needs_escalation"}
	ErrSensitiveHold        = &Error{Status: 423, Code: "sensitive_hold"}
	ErrRateLimited          = &Error{Status: 429, Code: "rate_limited"}
	ErrAccountCooldown      = &Error{Status: 429, Code: "account_cooldown"}
	ErrAccountRecoveryLimit = &Error{Status: 429, Code: "account_recovery_limit"}
)

// AsError reports a mapped failure. Unknown errors stay internal.
func AsError(err error) (*Error, bool) {
	if err == nil {
		return nil, false
	}
	e, ok := err.(*Error)
	if !ok || e == nil {
		return nil, false
	}
	return e, true
}
