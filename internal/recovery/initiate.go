package recovery

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/shoeless0x80/spruce-takehome/internal/audit"
	"github.com/shoeless0x80/spruce-takehome/internal/id"
	"github.com/shoeless0x80/spruce-takehome/internal/notify"
	"github.com/shoeless0x80/spruce-takehome/internal/security"
	"github.com/shoeless0x80/spruce-takehome/internal/store"
)

// InitiateInput is what support is allowed to send. There is no destination
// and no password. The agent attests to verification_performed; the system
// cannot check that a human actually did it, so the field is recorded and
// never treated as authorization.
type InitiateInput struct {
	Agent        store.Agent
	AccountID    string
	TicketID     string
	Reason       string
	Verification []string
}

// Initiated is safe to show to an agent. It has no token, code, or full contact.
type Initiated struct {
	RecoveryID  string
	Status      string
	MaskedEmail string
	MaskedPhone string
	ExpiresAt   time.Time
}

// Initiate creates one recovery. The active-row rule is the unique index.
// A unique violation is 409, not a check-then-insert.
func (s *Service) Initiate(ctx context.Context, in InitiateInput) (Initiated, error) {
	in.TicketID = strings.TrimSpace(in.TicketID)
	in.Reason = strings.TrimSpace(in.Reason)
	if err := validateInitiate(in); err != nil {
		return Initiated{}, err
	}
	// A support agent who is also the account holder must not start their own recovery.
	if in.Agent.LinkedAccountID != nil && *in.Agent.LinkedAccountID == in.AccountID {
		return Initiated{}, ErrForbidden
	}

	acct, err := store.GetAccount(ctx, s.store.Pool(), in.AccountID)
	if errors.Is(err, store.ErrNotFound) {
		return Initiated{}, ErrNotFound
	}
	if err != nil {
		return Initiated{}, err
	}
	// No phone means the two-channel flow is impossible. Do not fall back to
	// email alone. That would be a weaker recovery than the one we promised.
	if !hasPhone(acct.Phone) {
		return Initiated{}, ErrNeedsEscalation
	}

	tx, err := s.store.Begin(ctx)
	if err != nil {
		return Initiated{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// One agent's initiations are counted under a per-agent lock so a burst
	// cannot sneak past the hourly cap. The lock namespace is not the audit
	// namespace, so this cannot block the chain for other accounts.
	if err := store.LockAgent(ctx, tx, in.Agent.ID); err != nil {
		return Initiated{}, err
	}
	now := s.now()

	// Expire first, then decide. A stale pending row would sit on the unique
	// index forever if we only looked at expires_at at complete time. The
	// expiry is committed even when the rest of this call returns 429 or 409.
	stale, err := store.ExpireStale(ctx, tx, acct.ID, now)
	if err != nil {
		return Initiated{}, err
	}
	for _, row := range stale {
		if err := s.audit(ctx, tx, audit.Entry{
			TS: now, ActorType: actorSystem, ActorID: "system", Action: actionExpired,
			AccountID: strPtr(row.AccountID), RecoveryID: strPtr(row.ID),
			Detail: map[string]any{"to": "expired"},
		}); err != nil {
			return Initiated{}, err
		}
	}

	n, err := store.CountAgentInitiations(ctx, tx, in.Agent.ID, now.Add(-time.Hour))
	if err != nil {
		return Initiated{}, err
	}
	if n >= s.cfg.AgentHourlyLimit {
		if err := tx.Commit(ctx); err != nil {
			return Initiated{}, err
		}
		return Initiated{}, ErrRateLimited
	}
	cooling, err := store.AccountInCooldown(ctx, tx, acct.ID, now.Add(-Cooldown))
	if err != nil {
		return Initiated{}, err
	}
	if cooling {
		if err := tx.Commit(ctx); err != nil {
			return Initiated{}, err
		}
		return Initiated{}, ErrAccountCooldown
	}

	approver, err := requiredApprover(ctx, tx, acct)
	if err != nil {
		return Initiated{}, err
	}

	recoveryID, err := id.New()
	if err != nil {
		return Initiated{}, err
	}
	cancelPlain, cancelHash, err := security.NewToken()
	if err != nil {
		return Initiated{}, err
	}

	status := "pending_approval"
	expires := now.Add(s.cfg.ApprovalTTL)
	var emailPlain string
	var emailHash, smsMAC []byte
	var smsCode string
	if approver == "none" {
		// Secrets are issued only once the recovery is actually pending.
		// An approval-gated recovery gets them at approve time, not now.
		status = "pending"
		expires = now.Add(s.cfg.RecoveryTTL)
		emailPlain, emailHash, err = security.NewToken()
		if err != nil {
			return Initiated{}, err
		}
		smsCode, err = security.NewSMSCode()
		if err != nil {
			return Initiated{}, err
		}
		smsMAC = security.SMSMAC(s.cfg.HMACKey, recoveryID, smsCode)
	}

	if _, err := tx.Exec(ctx, "SAVEPOINT insert_recovery"); err != nil {
		return Initiated{}, err
	}
	err = store.InsertRecovery(ctx, tx, store.NewRecovery{
		ID: recoveryID, AccountID: acct.ID, InitiatedBy: in.Agent.ID,
		RequiredApprover: approver, TicketID: in.TicketID, Reason: in.Reason,
		Verification: in.Verification, EmailTokenHash: emailHash, SMSCodeMAC: smsMAC,
		CancelTokenHash: cancelHash, Status: status, ExpiresAt: expires, CreatedAt: now,
	})
	if isActiveConflict(err) {
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT insert_recovery"); err != nil {
			return Initiated{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Initiated{}, err
		}
		return Initiated{}, ErrConflict
	}
	if err != nil {
		return Initiated{}, err
	}

	// Reason is the agent's free-text attestation. It can contain PHI.
	// It belongs in the audit row and nowhere in a response or a log line.
	if err := s.audit(ctx, tx, audit.Entry{
		TS: now, ActorType: actorAgent, ActorID: in.Agent.ID, Action: actionInitiated,
		AccountID: strPtr(acct.ID), RecoveryID: strPtr(recoveryID),
		Detail: map[string]any{
			"ticket_id":         in.TicketID,
			"required_approver": approver,
			"status":            status,
			"reason":            in.Reason,
			"verification":      strings.Join(in.Verification, "\n"),
		},
	}); err != nil {
		return Initiated{}, err
	}
	if err := s.notifyInitiated(ctx, tx, acct, in.TicketID, status, approver, emailPlain, smsCode, cancelPlain); err != nil {
		return Initiated{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Initiated{}, err
	}
	return Initiated{
		RecoveryID:  recoveryID,
		Status:      status,
		MaskedEmail: security.MaskEmail(acct.Email),
		MaskedPhone: security.MaskPhone(*acct.Phone),
		ExpiresAt:   expires,
	}, nil
}

func validateInitiate(in InitiateInput) error {
	if !validUUID(in.AccountID) || !validUUID(in.Agent.ID) {
		return ErrBadRequest
	}
	if !bounded(in.TicketID, 64) || !bounded(in.Reason, 500) {
		return ErrBadRequest
	}
	if len(in.Verification) > 10 {
		return ErrBadRequest
	}
	for _, item := range in.Verification {
		if !bounded(item, 200) {
			return ErrBadRequest
		}
	}
	return nil
}

func requiredApprover(ctx context.Context, q store.Querier, acct store.Account) (string, error) {
	if acct.Role != "org_admin" {
		return "none", nil
	}
	if acct.OrgID == nil {
		return "", errors.New("org_admin account has no org")
	}
	n, err := store.CountOtherOrgAdmins(ctx, q, *acct.OrgID, acct.ID)
	if err != nil {
		return "", err
	}
	if n > 0 {
		return "org_admin", nil
	}
	return "senior_agent", nil
}

func (s *Service) notifyInitiated(ctx context.Context, q store.Querier, acct store.Account, ticket, status, approver, emailToken, smsCode, cancelPlain string) error {
	cancelURL := s.publicURL("/cancel", "ct", cancelPlain)
	if status == "pending" {
		// The continue link carries the email token. It goes to email only.
		// The SMS already carries the code; putting the link there would hand both factors to one channel.
		recoverURL := s.publicURL("/recover", "t", emailToken)
		emailBody := fmt.Sprintf("Spruce Support started a recovery for your account (ticket %s). Continue: %s Not you? Cancel: %s", ticket, recoverURL, cancelURL)
		smsBody := fmt.Sprintf("Spruce Support started a recovery for your account (ticket %s). Not you? Cancel: %s", ticket, cancelURL)
		if err := s.send(ctx, q, notify.Message{
			Channel: "email", Destination: acct.Email, Template: "recovery_started",
			AccountID: acct.ID, TicketID: ticket, Body: emailBody,
			Token: emailToken, RecoverURL: recoverURL, CancelURL: cancelURL, CancelToken: cancelPlain,
		}); err != nil {
			return err
		}
		if err := s.send(ctx, q, notify.Message{
			Channel: "sms", Destination: *acct.Phone, Template: "recovery_started",
			AccountID: acct.ID, TicketID: ticket, Body: smsBody,
			Code: smsCode, CancelURL: cancelURL, CancelToken: cancelPlain,
		}); err != nil {
			return err
		}
		return s.notifyOrgAdmins(ctx, q, acct, ticket, "recovery_started_admin",
			fmt.Sprintf("Spruce Support started a recovery for an account in your organization (ticket %s).", ticket))
	}

	body := fmt.Sprintf("Spruce Support requested a recovery for your account (ticket %s). It will not proceed until it is approved. Not you? Cancel: %s", ticket, cancelURL)
	if err := s.send(ctx, q, notify.Message{
		Channel: "email", Destination: acct.Email, Template: "recovery_pending_approval",
		AccountID: acct.ID, TicketID: ticket, Body: body,
		CancelURL: cancelURL, CancelToken: cancelPlain,
	}); err != nil {
		return err
	}
	if err := s.send(ctx, q, notify.Message{
		Channel: "sms", Destination: *acct.Phone, Template: "recovery_pending_approval",
		AccountID: acct.ID, TicketID: ticket, Body: body,
		CancelURL: cancelURL, CancelToken: cancelPlain,
	}); err != nil {
		return err
	}
	if approver != "org_admin" {
		return nil
	}
	// Other org admins are asked to approve. They do not get the cancel token:
	// that capability belongs to the account holder.
	return s.notifyOrgAdmins(ctx, q, acct, ticket, "recovery_needs_approval",
		fmt.Sprintf("A recovery in your organization is waiting for admin approval (ticket %s).", ticket))
}

func (s *Service) notifyOrgAdmins(ctx context.Context, q store.Querier, acct store.Account, ticket, template, body string) error {
	if acct.Role == "patient" || acct.OrgID == nil {
		return nil
	}
	admins, err := store.ListOtherOrgAdmins(ctx, q, *acct.OrgID, acct.ID)
	if err != nil {
		return err
	}
	for _, admin := range admins {
		if err := s.send(ctx, q, notify.Message{
			Channel: "email", Destination: admin.Email, Template: template,
			AccountID: acct.ID, TicketID: ticket, Body: body,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) send(ctx context.Context, q store.Querier, msg notify.Message) error {
	return s.notify.Send(ctx, q, s.now(), msg)
}

// publicURL is built from the configured public origin. The request Host is
// not used: a caller who can set Host could otherwise plant their own domain
// in the link. The secret is in the fragment, so the browser does not send it
// on the next request and it does not land in an access log as a query.
func (s *Service) publicURL(path, key, token string) string {
	return s.cfg.PublicBaseURL + path + "#" + key + "=" + url.QueryEscape(token)
}

func (s *Service) audit(ctx context.Context, q store.Querier, e audit.Entry) error {
	return audit.Append(ctx, q, e)
}

// AuthenticateAgent hashes the presented key and looks it up.
// The database comparison is an index probe, not a byte-wise scan of every
// agent. On a miss we still do a constant-time compare against a dummy digest
// so the function doesn't return before that work. The lookup itself still
// dominates the timing.
func (s *Service) AuthenticateAgent(ctx context.Context, presented string) (store.Agent, error) {
	if presented == "" {
		security.EqualHash(security.HashToken("missing"), security.HashToken("no-such-agent"))
		return store.Agent{}, ErrUnauthorized
	}
	sum := security.HashToken(presented)
	ag, err := store.FindAgentByKeyHash(ctx, s.store.Pool(), sum)
	if errors.Is(err, store.ErrNotFound) {
		security.EqualHash(sum, security.HashToken("no-such-agent"))
		return store.Agent{}, ErrUnauthorized
	}
	if err != nil {
		return store.Agent{}, err
	}
	return ag, nil
}

// AuthenticateSession accepts a session only when its credential_version still
// matches the account. After a recovery the account version moves and every
// older session fails closed, with the same error as an unknown token.
func (s *Service) AuthenticateSession(ctx context.Context, presented string) (store.Account, error) {
	if presented == "" {
		security.EqualHash(security.HashToken("missing"), security.HashToken("no-such-session"))
		return store.Account{}, ErrUnauthorized
	}
	sum := security.HashToken(presented)
	acct, err := store.FindSessionAccount(ctx, s.store.Pool(), sum)
	if errors.Is(err, store.ErrNotFound) {
		security.EqualHash(sum, security.HashToken("no-such-session"))
		return store.Account{}, ErrUnauthorized
	}
	if err != nil {
		return store.Account{}, err
	}
	return acct, nil
}
