package recovery

import (
	"context"
	"crypto/subtle"
	"errors"

	"github.com/shoeless0x80/spruce-takehome/internal/audit"
	"github.com/shoeless0x80/spruce-takehome/internal/security"
	"github.com/shoeless0x80/spruce-takehome/internal/store"
)

// ConfirmSession accepts a live session of the same account as the extra
// factor on a lost-channel recovery. It does not replace a token that was
// already issued. A session of any other account, or a session whose
// credential version no longer matches, is rejected by the caller before this.
func (s *Service) ConfirmSession(ctx context.Context, acct store.Account, recoveryID string) (Approved, error) {
	if !validUUID(recoveryID) {
		return Approved{}, ErrBadRequest
	}
	rec, err := store.GetRecovery(ctx, s.store.Pool(), recoveryID)
	if errors.Is(err, store.ErrNotFound) {
		return Approved{}, ErrNotFound
	}
	if err != nil {
		return Approved{}, err
	}
	if rec.AccountID != acct.ID {
		return Approved{}, ErrForbidden
	}
	if rec.LostChannel == nil || (rec.Status != "pending" && rec.Status != "pending_approval") || !rec.ExpiresAt.After(s.now()) {
		return Approved{}, ErrNotApprovable
	}

	now := s.now()
	// Confirmation ends the wait, so the 30-minute window opens now rather
	// than at the original not_before. not_before is set to now, not NULL:
	// the complete predicate is "now >= not_before", and NULL would not pass.
	expires := now.Add(s.cfg.RecoveryTTL)
	var emailPlain, cancelPlain string
	var emailHash, cancelHash []byte
	if rec.Status == "pending_approval" {
		emailPlain, emailHash, err = security.NewToken()
		if err != nil {
			return Approved{}, err
		}
		cancelPlain, cancelHash, err = security.NewToken()
		if err != nil {
			return Approved{}, err
		}
	}

	tx, err := s.store.Begin(ctx)
	if err != nil {
		return Approved{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	stored, ok, err := store.ConfirmLostChannel(ctx, tx, rec.ID, acct.ID, now, expires, emailHash, cancelHash)
	if err != nil {
		return Approved{}, err
	}
	if !ok {
		return Approved{}, ErrNotApprovable
	}
	issued := len(emailHash) > 0 && len(stored) == len(emailHash) && subtle.ConstantTimeCompare(stored, emailHash) == 1

	detail := map[string]any{"status": "pending"}
	noteLost(detail, *rec.LostChannel)
	if err := s.audit(ctx, tx, audit.Entry{
		TS: now, ActorType: actorAccount, ActorID: acct.ID, Action: actionConfirmed,
		AccountID: strPtr(acct.ID), RecoveryID: strPtr(rec.ID),
		Detail: detail,
	}); err != nil {
		return Approved{}, err
	}
	if issued {
		// First issue only. The plaintext of an existing token is gone, and
		// generating another one would replace the factor already sent.
		if err := s.notifyInitiated(ctx, tx, acct, rec.TicketID, "pending", "none", *rec.LostChannel, emailPlain, "", cancelPlain); err != nil {
			return Approved{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Approved{}, err
	}
	return Approved{RecoveryID: rec.ID, Status: "pending", ExpiresAt: expires}, nil
}
