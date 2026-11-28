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
	LostChannel  string
}

// Initiated is safe to show to an agent. It has no token, code, or full contact.
type Initiated struct {
	RecoveryID  string
	Status      string
	MaskedEmail string
	MaskedPhone string
	ExpiresAt   time.Time
}

// Initiate creates one recovery. An active row for the account is moved to
// superseded in this same transaction, then the new row is inserted. The
// one-active index stays; a unique violation is still 409.
func (s *Service) Initiate(ctx context.Context, in InitiateInput) (Initiated, error) {
	in.TicketID = strings.TrimSpace(in.TicketID)
	in.Reason = strings.TrimSpace(in.Reason)
	in.LostChannel = strings.TrimSpace(in.LostChannel)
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
	// No phone on file is the lost-phone case: the token can only go to email.
	// An explicit lost email with no phone has nowhere left to send it.
	lost := in.LostChannel
	if !hasPhone(acct.Phone) {
		if lost == "email" {
			return Initiated{}, ErrNeedsEscalation
		}
		lost = "phone"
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
	// The account lock covers the cap, the cooldown read, and the supersede.
	// Held after the agent lock and before the audit lock, so two initiates
	// cannot deadlock with each other or with the chain.
	if err := store.LockAccount(ctx, tx, acct.ID); err != nil {
		return Initiated{}, err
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
	made, err := store.CountAccountRecoveries(ctx, tx, acct.ID, now.Add(-AccountRecoveryWindow))
	if err != nil {
		return Initiated{}, err
	}
	if made >= AccountRecoveryLimit {
		if err := tx.Commit(ctx); err != nil {
			return Initiated{}, err
		}
		return Initiated{}, ErrAccountRecoveryLimit
	}
	activeID, err := store.FindActiveRecovery(ctx, tx, acct.ID)
	if err != nil {
		return Initiated{}, err
	}

	approver, err := requiredApprover(ctx, tx, acct, lost != "")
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
	var notBefore *time.Time
	var emailPlain string
	var emailHash, smsMAC []byte
	var smsCode string
	if approver == "none" {
		// Secrets are issued only once the recovery is actually pending.
		// An approval-gated recovery gets them at approve time, not now.
		status = "pending"
		if lost != "" {
			// The wait is the extra factor when nobody else has to approve.
			// The 30-minute window opens when the wait ends.
			start := now.Add(s.cfg.LostChannelDelay)
			notBefore = &start
			expires = start.Add(s.cfg.RecoveryTTL)
			emailPlain, emailHash, err = security.NewToken()
			if err != nil {
				return Initiated{}, err
			}
		} else {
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
	}

	if _, err := tx.Exec(ctx, "SAVEPOINT insert_recovery"); err != nil {
		return Initiated{}, err
	}
	if activeID != "" {
		ok, err := store.SupersedeRecovery(ctx, tx, activeID, now)
		if err != nil {
			return Initiated{}, err
		}
		if !ok {
			// The row left pending after we read it. Do not insert, and keep
			// the lazy expiry that already happened in this transaction.
			if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT insert_recovery"); err != nil {
				return Initiated{}, err
			}
			if err := tx.Commit(ctx); err != nil {
				return Initiated{}, err
			}
			return Initiated{}, ErrConflict
		}
	}
	err = store.InsertRecovery(ctx, tx, store.NewRecovery{
		ID: recoveryID, AccountID: acct.ID, InitiatedBy: in.Agent.ID,
		RequiredApprover: approver, TicketID: in.TicketID, Reason: in.Reason,
		Verification: in.Verification, EmailTokenHash: emailHash, SMSCodeMAC: smsMAC,
		CancelTokenHash: cancelHash, Status: status, ExpiresAt: expires, CreatedAt: now,
		LostChannel: lostPtr(lost), NotBefore: notBefore,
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
	detail := map[string]any{
		"ticket_id":         in.TicketID,
		"required_approver": approver,
		"status":            status,
		"reason":            in.Reason,
		"verification":      strings.Join(in.Verification, "\n"),
	}
	noteLost(detail, lost)
	if activeID != "" {
		detail["supersedes"] = activeID
		if err := s.audit(ctx, tx, audit.Entry{
			TS: now, ActorType: actorAgent, ActorID: in.Agent.ID, Action: actionSuperseded,
			AccountID: strPtr(acct.ID), RecoveryID: strPtr(activeID),
			Detail: map[string]any{"superseded_by": recoveryID, "status": "superseded"},
		}); err != nil {
			return Initiated{}, err
		}
	}
	if err := s.audit(ctx, tx, audit.Entry{
		TS: now, ActorType: actorAgent, ActorID: in.Agent.ID, Action: actionInitiated,
		AccountID: strPtr(acct.ID), RecoveryID: strPtr(recoveryID),
		Detail: detail,
	}); err != nil {
		return Initiated{}, err
	}
	if activeID != "" {
		if err := s.notifySuperseded(ctx, tx, acct, in.TicketID, cancelPlain); err != nil {
			return Initiated{}, err
		}
	}
	if err := s.notifyInitiated(ctx, tx, acct, in.TicketID, status, approver, lost, emailPlain, smsCode, cancelPlain); err != nil {
		return Initiated{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Initiated{}, err
	}
	return Initiated{
		RecoveryID:  recoveryID,
		Status:      status,
		MaskedEmail: security.MaskEmail(acct.Email),
		MaskedPhone: maskedPhone(acct.Phone),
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
	if in.LostChannel != "" && in.LostChannel != "phone" && in.LostChannel != "email" {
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

func requiredApprover(ctx context.Context, q store.Querier, acct store.Account, lost bool) (string, error) {
	// A lost phone or email for a clinician or staff member needs another
	// admin of that org. A patient waits instead. An org admin follows the
	// same approver as a two-channel recovery of that account.
	needsApproval := acct.Role == "org_admin" || (lost && (acct.Role == "clinician" || acct.Role == "staff"))
	if !needsApproval {
		return "none", nil
	}
	if acct.OrgID == nil {
		return "", errors.New("account has no org")
	}
	n, err := store.CountOtherOrgAdmins(ctx, q, *acct.OrgID, acct.ID)
	if err != nil {
		return "", err
	}
	if acct.Role == "org_admin" && n == 0 {
		return "senior_agent", nil
	}
	return "org_admin", nil
}

func maskedPhone(phone *string) string {
	if !hasPhone(phone) {
		return "***"
	}
	return security.MaskPhone(*phone)
}

// notifySuperseded tells every channel on file that the previous links are dead.
// The cancel link is the new recovery's, because the old one no longer matches a live row.
func (s *Service) notifySuperseded(ctx context.Context, q store.Querier, acct store.Account, ticket, cancelPlain string) error {
	cancelURL := s.publicURL("/cancel", "ct", cancelPlain)
	body := fmt.Sprintf("A new recovery was started for your account (ticket %s). Earlier links and codes no longer work. Not you? Cancel: %s", ticket, cancelURL)
	if err := s.send(ctx, q, notify.Message{
		Channel: "email", Destination: acct.Email, Template: "recovery_superseded",
		AccountID: acct.ID, TicketID: ticket, Body: body,
		CancelURL: cancelURL, CancelToken: cancelPlain,
	}); err != nil {
		return err
	}
	if !hasPhone(acct.Phone) {
		return nil
	}
	return s.send(ctx, q, notify.Message{
		Channel: "sms", Destination: *acct.Phone, Template: "recovery_superseded",
		AccountID: acct.ID, TicketID: ticket, Body: body,
		CancelURL: cancelURL, CancelToken: cancelPlain,
	})
}

func (s *Service) notifyInitiated(ctx context.Context, q store.Querier, acct store.Account, ticket, status, approver, lost, emailToken, smsCode, cancelPlain string) error {
	cancelURL := s.publicURL("/cancel", "ct", cancelPlain)
	if lost != "" {
		return s.notifyLostChannel(ctx, q, acct, ticket, status, approver, lost, emailToken, cancelPlain, cancelURL)
	}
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

// notifyLostChannel sends the one token to the channel still on file and the
// cancel notice to every channel on file, including the lost one. There is
// no SMS code: a code plus the token would be two factors on one recovery
// that only has one channel left.
func (s *Service) notifyLostChannel(ctx context.Context, q store.Querier, acct store.Account, ticket, status, approver, lost, emailToken, cancelPlain, cancelURL string) error {
	recoverURL := ""
	if emailToken != "" {
		recoverURL = s.publicURL("/recover", "t", emailToken)
	}
	template := "recovery_pending_approval"
	emailBody := fmt.Sprintf("Spruce Support requested a recovery for your account (ticket %s). It will not proceed until it is approved. Not you? Cancel: %s", ticket, cancelURL)
	smsBody := emailBody
	var tokenOut, recoverOut string
	if status == "pending" {
		template = "recovery_started"
		notice := fmt.Sprintf("Spruce Support started a recovery for your account (ticket %s). Not you? Cancel: %s", ticket, cancelURL)
		emailBody = notice
		smsBody = notice
		if emailToken != "" {
			withLink := fmt.Sprintf("Spruce Support started a recovery for your account (ticket %s). Continue: %s Not you? Cancel: %s", ticket, recoverURL, cancelURL)
			if lost == "phone" {
				emailBody = withLink
				tokenOut = emailToken
				recoverOut = recoverURL
			} else {
				smsBody = withLink
			}
		}
	}
	emailMsg := notify.Message{
		Channel: "email", Destination: acct.Email, Template: template,
		AccountID: acct.ID, TicketID: ticket, Body: emailBody,
		CancelURL: cancelURL, CancelToken: cancelPlain,
	}
	if lost == "phone" {
		emailMsg.Token = tokenOut
		emailMsg.RecoverURL = recoverOut
	}
	if err := s.send(ctx, q, emailMsg); err != nil {
		return err
	}
	if hasPhone(acct.Phone) {
		smsMsg := notify.Message{
			Channel: "sms", Destination: *acct.Phone, Template: template,
			AccountID: acct.ID, TicketID: ticket, Body: smsBody,
			CancelURL: cancelURL, CancelToken: cancelPlain,
		}
		if lost == "email" && status == "pending" && emailToken != "" {
			smsMsg.Token = emailToken
			smsMsg.RecoverURL = recoverURL
		}
		if err := s.send(ctx, q, smsMsg); err != nil {
			return err
		}
	}
	if status == "pending" {
		return s.notifyOrgAdmins(ctx, q, acct, ticket, "recovery_started_admin",
			fmt.Sprintf("Spruce Support started a recovery for an account in your organization (ticket %s).", ticket))
	}
	if approver != "org_admin" {
		return nil
	}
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
