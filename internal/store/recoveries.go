package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// LockAgent serializes this agent's initiate critical section for the rest of the transaction.
func LockAgent(ctx context.Context, q Querier, agentID string) error {
	_, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, LockNSAgentRate, AdvisoryKey(agentID))
	return err
}

func CountAgentInitiations(ctx context.Context, q Querier, agentID string, since time.Time) (int, error) {
	var n int
	err := q.QueryRow(ctx, `
		SELECT count(*) FROM recoveries
		WHERE initiated_by = $1 AND created_at > $2
	`, agentID, since).Scan(&n)
	return n, err
}

// Stale is an active recovery whose expires_at has passed.
type Stale struct {
	ID        string
	AccountID string
}

// ExpireStale marks overdue active rows expired and sets closed_at to expires_at.
// Using expires_at, not the clock at notice time, keeps the cooldown window
// anchored to when the recovery actually ended.
func ExpireStale(ctx context.Context, q Querier, accountID string, now time.Time) ([]Stale, error) {
	rows, err := q.Query(ctx, `
		UPDATE recoveries
		SET status = 'expired', closed_at = expires_at
		WHERE account_id = $1
		  AND status IN ('pending_approval', 'pending')
		  AND expires_at <= $2
		RETURNING id, account_id
	`, accountID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Stale
	for rows.Next() {
		var s Stale
		if err := rows.Scan(&s.ID, &s.AccountID); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// LockAccount serializes the per-account recovery cap. The namespace is not
// the agent, audit, or migration namespace, so two accounts do not share a
// budget and this lock cannot stall the audit chain.
func LockAccount(ctx context.Context, q Querier, accountID string) error {
	_, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, LockNSAccountCap, AdvisoryKey(accountID))
	return err
}

// CountAccountRecoveries counts every status. Superseded rows still count,
// which is what stops a caller from replacing a recovery forever.
func CountAccountRecoveries(ctx context.Context, q Querier, accountID string, since time.Time) (int, error) {
	var n int
	err := q.QueryRow(ctx, `
		SELECT count(*) FROM recoveries
		WHERE account_id = $1 AND created_at > $2
	`, accountID, since).Scan(&n)
	return n, err
}

// FindActiveRecovery returns the live row, or "" when there is none.
func FindActiveRecovery(ctx context.Context, q Querier, accountID string) (string, error) {
	var id string
	err := q.QueryRow(ctx, `
		SELECT id FROM recoveries
		WHERE account_id = $1 AND status IN ('pending', 'pending_approval')
	`, accountID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// SupersedeRecovery moves a live row to the terminal superseded status.
// Zero rows means the row left pending between the read and this update.
func SupersedeRecovery(ctx context.Context, q Querier, id string, now time.Time) (bool, error) {
	var got string
	err := q.QueryRow(ctx, `
		UPDATE recoveries
		SET status = 'superseded', closed_at = $2
		WHERE id = $1 AND status IN ('pending', 'pending_approval')
		RETURNING id
	`, id, now).Scan(&got)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func AccountInCooldown(ctx context.Context, q Querier, accountID string, since time.Time) (bool, error) {
	var yes bool
	err := q.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM recoveries
			WHERE account_id = $1
			  AND status IN ('cancelled', 'expired', 'locked')
			  AND closed_at > $2
		)
	`, accountID, since).Scan(&yes)
	return yes, err
}

func InsertRecovery(ctx context.Context, q Querier, r NewRecovery) error {
	verification := r.Verification
	if verification == nil {
		verification = []string{}
	}
	_, err := q.Exec(ctx, `
		INSERT INTO recoveries (
			id, account_id, initiated_by, required_approver,
			ticket_id, reason, verification_performed,
			email_token_hash, sms_code_mac, cancel_token_hash,
			status, attempts, expires_at, created_at,
			lost_channel, not_before
		) VALUES (
			$1, $2, $3, $4,
			$5, $6, $7,
			$8, $9, $10,
			$11, 0, $12, $13,
			$14, $15
		)
	`, r.ID, r.AccountID, r.InitiatedBy, r.RequiredApprover,
		r.TicketID, r.Reason, verification,
		r.EmailTokenHash, r.SMSCodeMAC, r.CancelTokenHash,
		r.Status, r.ExpiresAt, r.CreatedAt,
		r.LostChannel, r.NotBefore)
	return err
}

func GetRecovery(ctx context.Context, q Querier, id string) (Recovery, error) {
	var r Recovery
	err := q.QueryRow(ctx, `
		SELECT r.id, r.account_id, r.initiated_by, r.required_approver,
		       r.approved_by_agent, r.approved_by_account,
		       r.ticket_id, r.status, r.attempts, r.expires_at, r.created_at,
		       r.lost_channel, r.not_before,
		       a.email, a.phone, a.org_id, a.role, a.credential_version
		FROM recoveries r
		JOIN accounts a ON a.id = r.account_id
		WHERE r.id = $1
	`, id).Scan(
		&r.ID, &r.AccountID, &r.InitiatedBy, &r.RequiredApprover,
		&r.ApprovedByAgent, &r.ApprovedByAccount,
		&r.TicketID, &r.Status, &r.Attempts, &r.ExpiresAt, &r.CreatedAt,
		&r.LostChannel, &r.NotBefore,
		&r.Email, &r.Phone, &r.OrgID, &r.Role, &r.CredentialVersion,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return Recovery{}, ErrNotFound
	}
	return r, err
}

// FindRecoveryByEmailToken returns the id and, when this recovery is
// single-channel, which channel was lost. The SMS MAC is returned later,
// by the reserve UPDATE, so a lookup alone cannot feed a comparison.
func FindRecoveryByEmailToken(ctx context.Context, q Querier, tokenHash []byte) (string, *string, error) {
	var id string
	var lost *string
	err := q.QueryRow(ctx, `
		SELECT id, lost_channel FROM recoveries WHERE email_token_hash = $1
	`, tokenHash).Scan(&id, &lost)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, ErrNotFound
	}
	if err != nil {
		return "", nil, err
	}
	return id, lost, nil
}

// ReserveAttempt burns one guess slot before the caller is allowed to compare the code.
// Zero rows means the recovery is not a live pending row under the attempt cap.
func ReserveAttempt(ctx context.Context, q Querier, id string, max int, now time.Time) (attempts int, mac []byte, ok bool, err error) {
	err = q.QueryRow(ctx, `
		UPDATE recoveries
		SET attempts = attempts + 1
		WHERE id = $1
		  AND status = 'pending'
		  AND lost_channel IS NULL
		  AND sms_code_mac IS NOT NULL
		  AND attempts < $2
		  AND expires_at > $3
		RETURNING attempts, sms_code_mac
	`, id, max, now).Scan(&attempts, &mac)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, false, nil
	}
	if err != nil {
		return 0, nil, false, err
	}
	return attempts, mac, true, nil
}

// LockRecovery moves pending -> locked. A concurrent complete that already won returns ok=false.
func LockRecovery(ctx context.Context, q Querier, id string, now time.Time) (accountID string, ok bool, err error) {
	err = q.QueryRow(ctx, `
		UPDATE recoveries
		SET status = 'locked', closed_at = $2
		WHERE id = $1 AND status = 'pending' AND lost_channel IS NULL
		RETURNING account_id
	`, id, now).Scan(&accountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return accountID, true, nil
}

// RefundAttempt gives back a slot after a correct code failed password policy.
// The row must still be pending and unexpired. Otherwise the recovery is no
// longer completable and the caller must not treat the code as confirmed.
func RefundAttempt(ctx context.Context, q Querier, id string, now time.Time) (bool, error) {
	tag, err := q.Exec(ctx, `
		UPDATE recoveries
		SET attempts = attempts - 1
		WHERE id = $1
		  AND status = 'pending'
		  AND attempts > 0
		  AND expires_at > $2
	`, id, now)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// CompleteRecovery is the two-channel pending -> completed transition.
// lost_channel IS NULL keeps a single-channel row, which has no SMS factor,
// from completing here without its not_before check.
func CompleteRecovery(ctx context.Context, q Querier, id string, now time.Time) (accountID string, ok bool, err error) {
	err = q.QueryRow(ctx, `
		UPDATE recoveries
		SET status = 'completed', completed_at = $2, closed_at = $2
		WHERE id = $1
		  AND status = 'pending'
		  AND lost_channel IS NULL
		  AND expires_at > $2
		RETURNING account_id
	`, id, now).Scan(&accountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return accountID, true, nil
}

// ApproveBySenior is pending_approval -> pending for a senior who is not the initiator
// and whose linked account is not the subject. expires_at > now is in the WHERE.
func ApproveBySenior(ctx context.Context, q Querier, id, agentID string, linkedAccountID *string, emailHash, smsMAC, cancelHash []byte, now time.Time, notBefore *time.Time, expires time.Time) (accountID, ticketID string, ok bool, err error) {
	err = q.QueryRow(ctx, `
		UPDATE recoveries
		SET status = 'pending',
		    approved_by_agent = $2,
		    approved_at = $3,
		    not_before = $4,
		    expires_at = $5,
		    email_token_hash = $6,
		    sms_code_mac = $7,
		    cancel_token_hash = $8
		WHERE id = $1
		  AND status = 'pending_approval'
		  AND required_approver = 'senior_agent'
		  AND initiated_by <> $2
		  AND expires_at > $3
		  AND ($9::uuid IS NULL OR account_id <> $9::uuid)
		RETURNING account_id, ticket_id
	`, id, agentID, now, notBefore, expires, emailHash, smsMAC, cancelHash, linkedAccountID).Scan(&accountID, &ticketID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return accountID, ticketID, true, nil
}

// ApproveByOrgAdmin is the same transition for an org admin of the subject's org,
// who is not the subject. expires_at > now is in the WHERE.
func ApproveByOrgAdmin(ctx context.Context, q Querier, id, approverID, orgID string, emailHash, smsMAC, cancelHash []byte, now time.Time, notBefore *time.Time, expires time.Time) (accountID, ticketID string, ok bool, err error) {
	err = q.QueryRow(ctx, `
		UPDATE recoveries
		SET status = 'pending',
		    approved_by_account = $2,
		    approved_at = $3,
		    not_before = $4,
		    expires_at = $5,
		    email_token_hash = $6,
		    sms_code_mac = $7,
		    cancel_token_hash = $8
		WHERE id = $1
		  AND status = 'pending_approval'
		  AND required_approver = 'org_admin'
		  AND expires_at > $3
		  AND account_id <> $2
		  AND EXISTS (
		      SELECT 1 FROM accounts a
		      WHERE a.id = recoveries.account_id AND a.org_id = $9
		  )
		RETURNING account_id, ticket_id
	`, id, approverID, now, notBefore, expires, emailHash, smsMAC, cancelHash, orgID).Scan(&accountID, &ticketID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return accountID, ticketID, true, nil
}

// ListPendingForOrg returns unexpired pending_approval rows for the org, excluding the caller.
func ListPendingForOrg(ctx context.Context, q Querier, orgID, excludeAccountID string, now time.Time) ([]Recovery, error) {
	rows, err := q.Query(ctx, `
		SELECT r.id, r.account_id, r.initiated_by, r.required_approver,
		       r.approved_by_agent, r.approved_by_account,
		       r.ticket_id, r.status, r.attempts, r.expires_at, r.created_at,
		       a.email, a.phone, a.org_id, a.role, a.credential_version
		FROM recoveries r
		JOIN accounts a ON a.id = r.account_id
		WHERE r.status = 'pending_approval'
		  AND r.required_approver = 'org_admin'
		  AND r.expires_at > $3
		  AND a.org_id = $1
		  AND r.account_id <> $2
		ORDER BY r.created_at, r.id
	`, orgID, excludeAccountID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Recovery
	for rows.Next() {
		var r Recovery
		if err := rows.Scan(
			&r.ID, &r.AccountID, &r.InitiatedBy, &r.RequiredApprover,
			&r.ApprovedByAgent, &r.ApprovedByAccount,
			&r.TicketID, &r.Status, &r.Attempts, &r.ExpiresAt, &r.CreatedAt,
			&r.Email, &r.Phone, &r.OrgID, &r.Role, &r.CredentialVersion,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CancelByTokenHash moves pending or pending_approval to cancelled.
// Zero rows is a normal outcome: the token is unknown or the row is already terminal.
func CancelByTokenHash(ctx context.Context, q Querier, tokenHash []byte, now time.Time) (id, accountID string, ok bool, err error) {
	err = q.QueryRow(ctx, `
		UPDATE recoveries
		SET status = 'cancelled', closed_at = $2
		WHERE cancel_token_hash = $1
		  AND status IN ('pending', 'pending_approval')
		RETURNING id, account_id
	`, tokenHash, now).Scan(&id, &accountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return id, accountID, true, nil
}

// SingleChannelOpen is the pre-read for a 422. The complete UPDATE repeats it.
func SingleChannelOpen(ctx context.Context, q Querier, id string, now time.Time) (bool, error) {
	var open bool
	err := q.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM recoveries
			WHERE id = $1
			  AND lost_channel IS NOT NULL
			  AND status = 'pending'
			  AND not_before <= $2
			  AND expires_at > $2
		)
	`, id, now).Scan(&open)
	return open, err
}

// CompleteSingleChannel consumes a lost-channel recovery with the one token.
// The wait, the approval, or the session confirmation has to have already
// moved not_before to a time at or before now. expires_at is that moment
// plus the recovery TTL, so the window is the same length as a two-channel one.
func CompleteSingleChannel(ctx context.Context, q Querier, id string, now time.Time) (accountID string, ok bool, err error) {
	err = q.QueryRow(ctx, `
		UPDATE recoveries
		SET status = 'completed', completed_at = $2, closed_at = $2
		WHERE id = $1
		  AND lost_channel IS NOT NULL
		  AND status = 'pending'
		  AND not_before <= $2
		  AND expires_at > $2
		RETURNING account_id
	`, id, now).Scan(&accountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return accountID, true, nil
}

// ConfirmLostChannel clears the wait and, when the row was still awaiting
// approval, moves it to pending. A new token is stored only when the row
// does not already have one, so a confirmation cannot replace the factor
// that was already sent.
func ConfirmLostChannel(ctx context.Context, q Querier, id, accountID string, now, expires time.Time, tokenHash, cancelHash []byte) (storedToken []byte, ok bool, err error) {
	err = q.QueryRow(ctx, `
		UPDATE recoveries
		SET status = 'pending',
		    not_before = $3,
		    expires_at = $4,
		    email_token_hash = COALESCE(email_token_hash, $5),
		    cancel_token_hash = CASE
		        WHEN $5::bytea IS NOT NULL AND email_token_hash IS NULL THEN $6
		        ELSE cancel_token_hash
		    END
		WHERE id = $1
		  AND account_id = $2
		  AND lost_channel IS NOT NULL
		  AND status IN ('pending', 'pending_approval')
		  AND expires_at > $3
		RETURNING email_token_hash
	`, id, accountID, now, expires, tokenHash, cancelHash).Scan(&storedToken)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return storedToken, true, nil
}

// LatestCompletedLostChannel is the channel the most recent completed recovery
// lost. NULL with found=true is a two-channel recovery. found=false means
// there is no completed recovery to read.
func LatestCompletedLostChannel(ctx context.Context, q Querier, accountID string) (lost *string, found bool, err error) {
	err = q.QueryRow(ctx, `
		SELECT lost_channel FROM recoveries
		WHERE account_id = $1 AND status = 'completed'
		ORDER BY completed_at DESC, id DESC
		LIMIT 1
	`, accountID).Scan(&lost)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return lost, true, nil
}
