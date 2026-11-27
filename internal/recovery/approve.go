package recovery

import (
	"context"
	"errors"
	"time"

	"github.com/shoeless0x80/spruce-takehome/internal/audit"
	"github.com/shoeless0x80/spruce-takehome/internal/security"
	"github.com/shoeless0x80/spruce-takehome/internal/store"
)

// Approved is the approve response. It carries no secret and no contact.
type Approved struct {
	RecoveryID string
	Status     string
	ExpiresAt  time.Time
}

// OrgRecovery is one row an org admin is allowed to see.
type OrgRecovery struct {
	RecoveryID  string
	Status      string
	MaskedEmail string
	MaskedPhone string
	ExpiresAt   time.Time
	CreatedAt   time.Time
}

// ApproveSenior moves pending_approval -> pending for a senior agent who did
// not start the recovery and is not the subject.
func (s *Service) ApproveSenior(ctx context.Context, agent store.Agent, recoveryID string) (Approved, error) {
	if agent.Role != "senior" {
		return Approved{}, ErrForbidden
	}
	rec, err := s.loadApprovable(ctx, recoveryID, "senior_agent")
	if err != nil {
		return Approved{}, err
	}
	if rec.InitiatedBy == agent.ID {
		return Approved{}, ErrForbidden
	}
	if agent.LinkedAccountID != nil && *agent.LinkedAccountID == rec.AccountID {
		return Approved{}, ErrForbidden
	}
	return s.approve(ctx, rec, func(ctx context.Context, tx store.Querier, now time.Time, notBefore *time.Time, expires time.Time, emailHash, smsMAC, cancelHash []byte) (string, string, bool, error) {
		return store.ApproveBySenior(ctx, tx, rec.ID, agent.ID, agent.LinkedAccountID, emailHash, smsMAC, cancelHash, now, notBefore, expires)
	}, audit.Entry{
		ActorType: actorAgent, ActorID: agent.ID, Action: actionApproved,
		Detail: map[string]any{"approver": "senior_agent", "agent_id": agent.ID},
	})
}

// ApproveOrgAdmin is the same transition for a different org admin of the subject's org.
func (s *Service) ApproveOrgAdmin(ctx context.Context, caller store.Account, recoveryID string) (Approved, error) {
	if caller.Role != "org_admin" || caller.OrgID == nil {
		return Approved{}, ErrForbidden
	}
	rec, err := s.loadApprovable(ctx, recoveryID, "org_admin")
	if err != nil {
		return Approved{}, err
	}
	if rec.AccountID == caller.ID {
		return Approved{}, ErrForbidden
	}
	if rec.OrgID == nil || *rec.OrgID != *caller.OrgID {
		return Approved{}, ErrForbidden
	}
	return s.approve(ctx, rec, func(ctx context.Context, tx store.Querier, now time.Time, notBefore *time.Time, expires time.Time, emailHash, smsMAC, cancelHash []byte) (string, string, bool, error) {
		return store.ApproveByOrgAdmin(ctx, tx, rec.ID, caller.ID, *caller.OrgID, emailHash, smsMAC, cancelHash, now, notBefore, expires)
	}, audit.Entry{
		ActorType: actorAccount, ActorID: caller.ID, Action: actionApproved,
		Detail: map[string]any{"approver": "org_admin", "account_id": caller.ID},
	})
}

type approveFn func(ctx context.Context, tx store.Querier, now time.Time, notBefore *time.Time, expires time.Time, emailHash, smsMAC, cancelHash []byte) (accountID, ticketID string, ok bool, err error)

func (s *Service) loadApprovable(ctx context.Context, recoveryID, wantApprover string) (store.Recovery, error) {
	if !validUUID(recoveryID) {
		return store.Recovery{}, ErrBadRequest
	}
	rec, err := store.GetRecovery(ctx, s.store.Pool(), recoveryID)
	if errors.Is(err, store.ErrNotFound) {
		return store.Recovery{}, ErrNotFound
	}
	if err != nil {
		return store.Recovery{}, err
	}
	if rec.RequiredApprover != wantApprover {
		return store.Recovery{}, ErrForbidden
	}
	// The read picks the error. The UPDATE below repeats the predicate so a
	// lost race cannot approve a row that expired or left pending_approval.
	if rec.Status != "pending_approval" || !rec.ExpiresAt.After(s.now()) {
		return store.Recovery{}, ErrNotApprovable
	}
	return rec, nil
}

func (s *Service) approve(ctx context.Context, rec store.Recovery, fn approveFn, entry audit.Entry) (Approved, error) {
	now := s.now()
	expires := now.Add(s.cfg.RecoveryTTL)
	var notBefore *time.Time
	// A new cancel token is issued because only the hash was stored. The link
	// in the earlier "awaiting approval" notice stops working. The notices
	// that carry the email token and SMS code carry the link that matches.
	emailPlain, emailHash, err := security.NewToken()
	if err != nil {
		return Approved{}, err
	}
	cancelPlain, cancelHash, err := security.NewToken()
	if err != nil {
		return Approved{}, err
	}
	var smsCode string
	var smsMAC []byte
	if rec.LostChannel != nil {
		// A sole admin still waits after the senior approves. Any other
		// approver is the extra factor, so the window opens at approval.
		start := now
		if rec.RequiredApprover == "senior_agent" {
			start = now.Add(s.cfg.LostChannelDelay)
		}
		notBefore = &start
		expires = start.Add(s.cfg.RecoveryTTL)
	} else {
		smsCode, err = security.NewSMSCode()
		if err != nil {
			return Approved{}, err
		}
		smsMAC = security.SMSMAC(s.cfg.HMACKey, rec.ID, smsCode)
	}

	tx, err := s.store.Begin(ctx)
	if err != nil {
		return Approved{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	accountID, ticketID, ok, err := fn(ctx, tx, now, notBefore, expires, emailHash, smsMAC, cancelHash)
	if err != nil {
		return Approved{}, err
	}
	if !ok {
		return Approved{}, ErrNotApprovable
	}
	acct, err := store.GetAccount(ctx, tx, accountID)
	if err != nil {
		return Approved{}, err
	}
	entry.TS = now
	entry.AccountID = strPtr(accountID)
	entry.RecoveryID = strPtr(rec.ID)
	noteLost(entry.Detail, lostValue(rec.LostChannel))
	if err := s.audit(ctx, tx, entry); err != nil {
		return Approved{}, err
	}
	// Same delivery as an immediately-pending recovery. A lost-channel row
	// gets the one token on the remaining channel and no SMS code.
	if err := s.notifyInitiated(ctx, tx, acct, ticketID, "pending", "none", lostValue(rec.LostChannel), emailPlain, smsCode, cancelPlain); err != nil {
		return Approved{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Approved{}, err
	}
	return Approved{RecoveryID: rec.ID, Status: "pending", ExpiresAt: expires}, nil
}

// ListOrgRecoveries returns unexpired pending_approval rows in the caller's org,
// excluding the caller's own account. Contact values are masked.
func (s *Service) ListOrgRecoveries(ctx context.Context, caller store.Account) ([]OrgRecovery, error) {
	if caller.Role != "org_admin" || caller.OrgID == nil {
		return nil, ErrForbidden
	}
	rows, err := store.ListPendingForOrg(ctx, s.store.Pool(), *caller.OrgID, caller.ID, s.now())
	if err != nil {
		return nil, err
	}
	out := make([]OrgRecovery, 0, len(rows))
	for _, row := range rows {
		phone := ""
		if row.Phone != nil {
			phone = security.MaskPhone(*row.Phone)
		}
		out = append(out, OrgRecovery{
			RecoveryID:  row.ID,
			Status:      row.Status,
			MaskedEmail: security.MaskEmail(row.Email),
			MaskedPhone: phone,
			ExpiresAt:   row.ExpiresAt,
			CreatedAt:   row.CreatedAt,
		})
	}
	return out, nil
}

// Cancel is unconditional from the caller's point of view: known and unknown
// tokens both succeed. An audit row is written only when a row actually changed,
// with needs_review set, because "not me" is the signal that the initiation
// should be looked at.
func (s *Service) Cancel(ctx context.Context, token string) error {
	tx, err := s.store.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	now := s.now()
	id, accountID, ok, err := store.CancelByTokenHash(ctx, tx, security.HashToken(token), now)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	if err := s.audit(ctx, tx, audit.Entry{
		TS: now, ActorType: actorAnonymous, ActorID: id, Action: actionCancelled,
		AccountID: strPtr(accountID), RecoveryID: strPtr(id),
		Detail: map[string]any{"needs_review": true},
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// CheckContactChange reports whether a contact field is frozen by the hold.
// It does not change the account. The channel that carried the recovery
// factor stays frozen; the lost channel can be put back. A two-channel
// recovery froze both, and so does a hold we cannot attribute.
func (s *Service) CheckContactChange(ctx context.Context, acct store.Account, email, phone *string) error {
	if acct.SensitiveHoldUntil == nil || !acct.SensitiveHoldUntil.After(s.now()) {
		return nil
	}
	if email == nil && phone == nil {
		return nil
	}
	lost, found, err := store.LatestCompletedLostChannel(ctx, s.store.Pool(), acct.ID)
	if err != nil {
		return err
	}
	freezeEmail, freezePhone := true, true
	if found && lost != nil {
		switch *lost {
		case "phone":
			freezePhone = false
		case "email":
			freezeEmail = false
		}
	}
	if (email != nil && freezeEmail) || (phone != nil && freezePhone) {
		return ErrSensitiveHold
	}
	return nil
}
