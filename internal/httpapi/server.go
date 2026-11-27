// Package httpapi is the HTTP edge. It decodes, authenticates, and maps errors.
// Business rules live in recovery.
package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/shawnbanta/spruce-takehome/internal/demo"
	"github.com/shawnbanta/spruce-takehome/internal/recovery"
	"github.com/shawnbanta/spruce-takehome/internal/security"
)

const maxBody = 16 << 10

// Config controls the edge. Rate numbers are the production defaults unless a
// test constructs a server with a higher burst so concurrent requests reach
// the database. Do not raise the production default to satisfy a test.
type Config struct {
	Logger     *slog.Logger
	DemoMode   bool
	DemoKey    string
	IPPerMin   int
	IPBurst    int
	TrustProxy string
}

// New builds the mux. /demo/outbox is omitted unless DemoMode is set, so a
// production process does not have the route at all.
func New(svc *recovery.Service, cfg Config) http.Handler {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.IPPerMin <= 0 {
		cfg.IPPerMin = 10
	}
	if cfg.IPBurst <= 0 {
		cfg.IPBurst = 10
	}
	s := &server{
		svc:     svc,
		log:     cfg.Logger,
		demo:    cfg.DemoMode,
		demoKey: cfg.DemoKey,
		limit:   newLimiter(cfg.IPPerMin, cfg.IPBurst),
		trust:   cfg.TrustProxy,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("POST /v1/support/recoveries", s.initiate)
	mux.HandleFunc("POST /v1/support/recoveries/{id}/approve", s.approveSenior)
	mux.HandleFunc("GET /v1/org/recoveries", s.listOrg)
	mux.HandleFunc("POST /v1/org/recoveries/{id}/approve", s.approveOrg)
	mux.HandleFunc("POST /v1/recoveries/complete", s.complete)
	mux.HandleFunc("POST /v1/recoveries/cancel", s.cancel)
	mux.HandleFunc("PATCH /v1/accounts/me/contact", s.contact)
	// The holder pages are the links in the email. They are always registered.
	// The token stays in the URL fragment and is not part of this request.
	mux.HandleFunc("GET /recover", s.html("recover.html"))
	mux.HandleFunc("GET /cancel", s.html("cancel.html"))
	mux.HandleFunc("GET /assets/app.js", s.asset("app.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /assets/app.css", s.asset("app.css", "text/css; charset=utf-8"))
	if cfg.DemoMode {
		mux.HandleFunc("GET /demo/outbox", s.demoOutbox)
		mux.HandleFunc("GET /demo/accounts", s.demoAccounts)
		mux.HandleFunc("GET /demo/personas", s.demoPersonas)
		mux.HandleFunc("POST /demo/reset", s.demoReset)
		mux.HandleFunc("GET /demo", s.html("demo.html"))
	}
	return s.logRequests(mux)
}

type server struct {
	svc     *recovery.Service
	log     *slog.Logger
	demo    bool
	demoKey string
	limit   *limiter
	trust   string
}

func (s *server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Method, path, and status only. Never the body, the Authorization
		// header, or the query string. Tokens arrive in bodies. The recovery
		// and cancel links keep their secret in the URL fragment, which is
		// not sent, and the query is still omitted so a later change cannot
		// put one in the log.
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		s.log.Info("request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", sw.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (s *server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(r, 2*time.Second)
	defer cancel()
	if err := s.svc.Ping(ctx); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *server) initiate(w http.ResponseWriter, r *http.Request) {
	agent, err := s.svc.AuthenticateAgent(r.Context(), bearer(r))
	if err != nil {
		writeError(w, err)
		return
	}
	var body struct {
		AccountID    string   `json:"account_id"`
		TicketID     string   `json:"ticket_id"`
		Reason       string   `json:"reason"`
		Verification []string `json:"verification_performed"`
	}
	if !decode(w, r, &body) {
		return
	}
	out, err := s.svc.Initiate(r.Context(), recovery.InitiateInput{
		Agent: agent, AccountID: body.AccountID, TicketID: body.TicketID,
		Reason: body.Reason, Verification: body.Verification,
	})
	if err != nil {
		s.fail(w, "initiate", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"recovery_id":  out.RecoveryID,
		"status":       out.Status,
		"masked_email": out.MaskedEmail,
		"masked_phone": out.MaskedPhone,
		"expires_at":   out.ExpiresAt,
	})
}

func (s *server) complete(w http.ResponseWriter, r *http.Request) {
	// Limit before decode so a flood of bodies does not reach argon2 or the
	// attempt counter. The bucket is per process; see limiter.go.
	if !s.limit.allow(clientIP(r, s.trust), time.Now()) {
		writeError(w, recovery.ErrRateLimited)
		return
	}
	var body struct {
		Token       string `json:"token"`
		SMSCode     string `json:"sms_code"`
		NewPassword string `json:"new_password"`
	}
	if !decode(w, r, &body) {
		return
	}
	if err := s.svc.Complete(r.Context(), body.Token, body.SMSCode, body.NewPassword); err != nil {
		s.fail(w, "complete", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "completed"})
}

func (s *server) approveSenior(w http.ResponseWriter, r *http.Request) {
	agent, err := s.svc.AuthenticateAgent(r.Context(), bearer(r))
	if err != nil {
		writeError(w, err)
		return
	}
	out, err := s.svc.ApproveSenior(r.Context(), agent, r.PathValue("id"))
	if err != nil {
		s.fail(w, "approve_senior", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"recovery_id": out.RecoveryID,
		"status":      out.Status,
		"expires_at":  out.ExpiresAt,
	})
}

func (s *server) listOrg(w http.ResponseWriter, r *http.Request) {
	acct, err := s.svc.AuthenticateSession(r.Context(), bearer(r))
	if err != nil {
		writeError(w, err)
		return
	}
	rows, err := s.svc.ListOrgRecoveries(r.Context(), acct)
	if err != nil {
		s.fail(w, "list_org", err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{
			"recovery_id":  row.RecoveryID,
			"status":       row.Status,
			"masked_email": row.MaskedEmail,
			"masked_phone": row.MaskedPhone,
			"expires_at":   row.ExpiresAt,
			"created_at":   row.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"recoveries": out})
}

func (s *server) approveOrg(w http.ResponseWriter, r *http.Request) {
	acct, err := s.svc.AuthenticateSession(r.Context(), bearer(r))
	if err != nil {
		writeError(w, err)
		return
	}
	out, err := s.svc.ApproveOrgAdmin(r.Context(), acct, r.PathValue("id"))
	if err != nil {
		s.fail(w, "approve_org", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"recovery_id": out.RecoveryID,
		"status":      out.Status,
		"expires_at":  out.ExpiresAt,
	})
}

func (s *server) cancel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CancelToken string `json:"cancel_token"`
	}
	if !decode(w, r, &body) {
		return
	}
	if err := s.svc.Cancel(r.Context(), body.CancelToken); err != nil {
		s.fail(w, "cancel", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *server) contact(w http.ResponseWriter, r *http.Request) {
	acct, err := s.svc.AuthenticateSession(r.Context(), bearer(r))
	if err != nil {
		writeError(w, err)
		return
	}
	// Decode so unknown fields are rejected. The values are discarded.
	// This route does not update email or phone; it only proves the hold.
	var body struct {
		Email *string `json:"email"`
		Phone *string `json:"phone"`
	}
	if !decode(w, r, &body) {
		return
	}
	if err := s.svc.CheckContactChange(acct); err != nil {
		s.fail(w, "contact", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *server) demoOutbox(w http.ResponseWriter, r *http.Request) {
	if !s.demoKeyOK(r) {
		writeError(w, recovery.ErrUnauthorized)
		return
	}
	rows, err := s.svc.ListOutbox(r.Context(), r.URL.Query().Get("account_id"))
	if err != nil {
		s.fail(w, "demo_outbox", err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{
			"id":          row.ID,
			"ts":          row.TS,
			"channel":     row.Channel,
			"destination": row.Destination,
			"template":    row.Template,
			"payload":     json.RawMessage(row.Payload),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": out})
}

func (s *server) demoAccounts(w http.ResponseWriter, r *http.Request) {
	if !s.demoKeyOK(r) {
		writeError(w, recovery.ErrUnauthorized)
		return
	}
	rows, err := s.svc.ListDemoAccounts(r.Context())
	if err != nil {
		s.fail(w, "demo_accounts", err)
		return
	}
	out := make([]map[string]string, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]string{
			"id":           row.ID,
			"role":         row.Role,
			"masked_email": row.MaskedEmail,
			"masked_phone": row.MaskedPhone,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"accounts": out})
}

// demoKeyOK hashes both sides so a short guess does not return on length.
func (s *server) demoKeyOK(r *http.Request) bool {
	return security.HashEqualString(s.demoKey, r.Header.Get("X-Demo-Key"))
}

func (s *server) demoPersonas(w http.ResponseWriter, r *http.Request) {
	if !s.demoKeyOK(r) {
		writeError(w, recovery.ErrUnauthorized)
		return
	}
	// Recompute from the server key, not from the header. The header only
	// opens the gate. This list is the catalog plus those MACs. It has no
	// recovery token, SMS code, or hash to leak.
	rows, err := demo.Personas(s.demoKey)
	if err != nil {
		s.fail(w, "demo_personas", err)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *server) demoReset(w http.ResponseWriter, r *http.Request) {
	if !s.demoKeyOK(r) {
		writeError(w, recovery.ErrUnauthorized)
		return
	}
	if err := s.svc.ResetDemo(r.Context(), s.demoKey); err != nil {
		s.fail(w, "demo_reset", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *server) fail(w http.ResponseWriter, op string, err error) {
	if _, ok := recovery.AsError(err); !ok {
		// Do not log err.Error(). A driver error can include parameter values.
		s.log.Error("request failed", "op", op)
	}
	writeError(w, err)
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		// Decoder errors can quote the body. Return a fixed 400 and do not log them.
		writeError(w, recovery.ErrBadRequest)
		return false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, recovery.ErrBadRequest)
		return false
	}
	return true
}

func writeError(w http.ResponseWriter, err error) {
	e, ok := recovery.AsError(err)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		return
	}
	if e.Code == "needs_escalation" {
		writeJSON(w, e.Status, map[string]string{"status": "needs_escalation"})
		return
	}
	if e.Code == "password_policy" {
		writeJSON(w, e.Status, map[string]any{"error": e.Code, "reasons": e.Reasons})
		return
	}
	writeJSON(w, e.Status, map[string]string{"error": e.Code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func bearer(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	token = strings.TrimSpace(token)
	if token == "" || strings.Contains(token, " ") {
		return ""
	}
	return token
}

// clientIP uses the TCP peer. Fly-Client-IP is honored only when TRUST_PROXY=fly,
// because Fly's edge sets that header and the client cannot. X-Forwarded-For is
// not read: the client can set it to whatever they want.
func clientIP(r *http.Request, trust string) string {
	if trust == "fly" {
		if ip := strings.TrimSpace(r.Header.Get("Fly-Client-IP")); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
