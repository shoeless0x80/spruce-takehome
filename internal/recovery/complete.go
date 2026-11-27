package recovery

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/shoeless0x80/spruce-takehome/internal/audit"
	"github.com/shoeless0x80/spruce-takehome/internal/notify"
	"github.com/shoeless0x80/spruce-takehome/internal/security"
	"github.com/shoeless0x80/spruce-takehome/internal/store"
)

// Complete sets a new password if both factors verify.
// A lost-channel recovery completes on the one remaining token, and only
// once not_before has passed. That path does not reserve an SMS attempt.
//
// The order is deliberate:
//
//	a. Stateless password checks (length, breached list). These do not touch
//	   the recovery, so a 422 here says nothing about the token or the code.
//	b. Look up by SHA-256(token). Unknown tokens get a dummy compare and the
//	   same 400 as every other failure.
//	c. Reserve an attempt, and commit it, before comparing. Otherwise N
//	   parallel guesses all read the MAC and compare before any of them is
//	   counted, and a correct guess can land before the lock does.
//	d. Compare with hmac.Equal. A wrong code that took the last slot locks.
//	e. A right code checks the current password. A policy failure refunds the
//	   slot and returns 422 only when the row is still completable.
//	f. Consume with one conditional UPDATE, then the password and the hold.
func (s *Service) Complete(ctx context.Context, token, smsCode, password string) error {
	if reasons := security.StatelessViolations(password); len(reasons) > 0 {
		return PolicyError(reasons)
	}

	recoveryID, lost, err := store.FindRecoveryByEmailToken(ctx, s.store.Pool(), security.HashToken(token))
	if errors.Is(err, store.ErrNotFound) {
		s.dummyCompare(smsCode)
		return ErrInvalidOrExpired
	}
	if err != nil {
		return err
	}
	if lost != nil {
		// The SMS code is not a factor here. Guessing it must not burn an
		// attempt or lock the one channel the account still has.
		return s.completeSingle(ctx, recoveryID, *lost, password)
	}

	now := s.now()
	attempts, mac, ok, err := s.reserve(ctx, recoveryID, now)
	if err != nil {
		return err
	}
	if !ok {
		// Not pending, expired, or the attempt budget is already gone.
		// Do not compare. A correct code after the lock must not unlock.
		return ErrInvalidOrExpired
	}

	s.noteCompare()
	want := security.SMSMAC(s.cfg.HMACKey, recoveryID, smsCode)
	if !security.EqualMAC(want, mac) {
		if attempts >= s.cfg.MaxAttempts {
			if err := s.lock(ctx, recoveryID, now); err != nil {
				return err
			}
		}
		return ErrInvalidOrExpired
	}

	rec, err := store.GetRecovery(ctx, s.store.Pool(), recoveryID)
	if err != nil {
		_, _ = s.refund(ctx, recoveryID, now)
		return err
	}
	acct, err := store.GetAccount(ctx, s.store.Pool(), rec.AccountID)
	if err != nil {
		_, _ = s.refund(ctx, recoveryID, now)
		return err
	}
	if acct.PasswordHash != nil && *acct.PasswordHash != "" {
		same, err := security.VerifyPassword(*acct.PasswordHash, password)
		if err != nil {
			_, _ = s.refund(ctx, recoveryID, now)
			return err
		}
		if same {
			refunded, err := s.refund(ctx, recoveryID, now)
			if err != nil {
				return err
			}
			// Refund fails when the row is no longer pending and unexpired.
			// 422 would confirm the code for a recovery that can no longer complete.
			if !refunded {
				return ErrInvalidOrExpired
			}
			return PolicyError([]string{security.ReasonSameAsCurrent})
		}
	}

	// Hash before the transaction so argon2 is not done while the audit lock is held.
	phc, err := security.HashPassword(password)
	if err != nil {
		_, _ = s.refund(ctx, recoveryID, now)
		return err
	}

	tx, err := s.store.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	consumeAt := s.now()
	accountID, ok, err := store.CompleteRecovery(ctx, tx, recoveryID, consumeAt)
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidOrExpired
	}
	if _, err := store.UpdatePassword(ctx, tx, accountID, phc, consumeAt.Add(s.cfg.Hold)); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, audit.Entry{
		TS: consumeAt, ActorType: actorAnonymous, ActorID: recoveryID, Action: actionCompleted,
		AccountID: strPtr(accountID), RecoveryID: strPtr(recoveryID),
		Detail: map[string]any{"status": "completed"},
	}); err != nil {
		return err
	}
	if err := s.notifyCompleted(ctx, tx, acct, rec.TicketID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// reserve commits the increment before the caller compares the code.
// The slot has to be visible to other requests first. Comparing inside this
// transaction would let those requests block on the row lock and then compare
// only after we release it, which hides the race instead of closing it.
func (s *Service) reserve(ctx context.Context, recoveryID string, now time.Time) (int, []byte, bool, error) {
	tx, err := s.store.Begin(ctx)
	if err != nil {
		return 0, nil, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	attempts, mac, ok, err := store.ReserveAttempt(ctx, tx, recoveryID, s.cfg.MaxAttempts, now)
	if err != nil || !ok {
		return 0, nil, false, err
	}
	mac = append([]byte(nil), mac...)
	if err := tx.Commit(ctx); err != nil {
		return 0, nil, false, err
	}
	return attempts, mac, true, nil
}

func (s *Service) refund(ctx context.Context, recoveryID string, now time.Time) (bool, error) {
	tx, err := s.store.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	ok, err := store.RefundAttempt(ctx, tx, recoveryID, now)
	if err != nil || !ok {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Service) lock(ctx context.Context, recoveryID string, now time.Time) error {
	tx, err := s.store.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	accountID, ok, err := store.LockRecovery(ctx, tx, recoveryID, now)
	if err != nil || !ok {
		// ok == false means a concurrent complete already won. The caller
		// still returns the generic 400.
		return err
	}
	acct, err := store.GetAccount(ctx, tx, accountID)
	if err != nil {
		return err
	}
	if err := s.audit(ctx, tx, audit.Entry{
		TS: now, ActorType: actorSystem, ActorID: "system", Action: actionLocked,
		AccountID: strPtr(accountID), RecoveryID: strPtr(recoveryID),
		Detail: map[string]any{"status": "locked"},
	}); err != nil {
		return err
	}
	body := "A recovery for your Spruce account was locked after too many attempts. Contact support if you still need help."
	if err := s.send(ctx, tx, notify.Message{
		Channel: "email", Destination: acct.Email, Template: "recovery_locked",
		AccountID: accountID, Body: body,
	}); err != nil {
		return err
	}
	if hasPhone(acct.Phone) {
		if err := s.send(ctx, tx, notify.Message{
			Channel: "sms", Destination: *acct.Phone, Template: "recovery_locked",
			AccountID: accountID, Body: body,
		}); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Service) notifyCompleted(ctx context.Context, q store.Querier, acct store.Account, ticket string) error {
	body := fmt.Sprintf("Your Spruce password was changed (ticket %s). If this was not you, contact support.", ticket)
	if err := s.send(ctx, q, notify.Message{
		Channel: "email", Destination: acct.Email, Template: "recovery_completed",
		AccountID: acct.ID, TicketID: ticket, Body: body,
	}); err != nil {
		return err
	}
	if hasPhone(acct.Phone) {
		if err := s.send(ctx, q, notify.Message{
			Channel: "sms", Destination: *acct.Phone, Template: "recovery_completed",
			AccountID: acct.ID, TicketID: ticket, Body: body,
		}); err != nil {
			return err
		}
	}
	return s.notifyOrgAdmins(ctx, q, acct, ticket, "recovery_completed_admin",
		fmt.Sprintf("A password in your organization was changed by account recovery (ticket %s).", ticket))
}

func (s *Service) completeSingle(ctx context.Context, recoveryID, lost, password string) error {
	now := s.now()
	// The read chooses 400 versus 422. The UPDATE below repeats the predicate.
	open, err := store.SingleChannelOpen(ctx, s.store.Pool(), recoveryID, now)
	if err != nil {
		return err
	}
	if !open {
		return ErrInvalidOrExpired
	}
	rec, err := store.GetRecovery(ctx, s.store.Pool(), recoveryID)
	if err != nil {
		return err
	}
	acct, err := store.GetAccount(ctx, s.store.Pool(), rec.AccountID)
	if err != nil {
		return err
	}
	if acct.PasswordHash != nil && *acct.PasswordHash != "" {
		same, err := security.VerifyPassword(*acct.PasswordHash, password)
		if err != nil {
			return err
		}
		if same {
			still, err := store.SingleChannelOpen(ctx, s.store.Pool(), recoveryID, s.now())
			if err != nil {
				return err
			}
			if !still {
				return ErrInvalidOrExpired
			}
			return PolicyError([]string{security.ReasonSameAsCurrent})
		}
	}
	phc, err := security.HashPassword(password)
	if err != nil {
		return err
	}

	tx, err := s.store.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	consumeAt := s.now()
	accountID, ok, err := store.CompleteSingleChannel(ctx, tx, recoveryID, consumeAt)
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidOrExpired
	}
	if _, err := store.UpdatePassword(ctx, tx, accountID, phc, consumeAt.Add(s.cfg.Hold)); err != nil {
		return err
	}
	detail := map[string]any{"status": "completed"}
	noteLost(detail, lost)
	if err := s.audit(ctx, tx, audit.Entry{
		TS: consumeAt, ActorType: actorAnonymous, ActorID: recoveryID, Action: actionCompleted,
		AccountID: strPtr(accountID), RecoveryID: strPtr(recoveryID),
		Detail: detail,
	}); err != nil {
		return err
	}
	if err := s.notifyCompleted(ctx, tx, acct, rec.TicketID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Service) dummyCompare(code string) {
	// Fixed inputs, ignored result. An unknown token still does one compare.
	// This is not a constant-time database lookup; the 256-bit token is the
	// control that matters. The test hook is not called: no slot was won.
	const dummyID = "00000000-0000-0000-0000-000000000000"
	mac := security.SMSMAC(s.cfg.HMACKey, dummyID, code)
	other := security.SMSMAC(s.cfg.HMACKey, dummyID, "00000000")
	security.EqualMAC(mac, other)
}
