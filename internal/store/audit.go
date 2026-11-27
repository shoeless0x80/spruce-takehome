package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// AuditRow is the persisted chain link. Detail is canonical JSON bytes.
type AuditRow struct {
	ID         int64
	TS         time.Time
	ActorType  string
	ActorID    string
	Action     string
	AccountID  *string
	RecoveryID *string
	Detail     []byte
	PrevHash   []byte
	Hash       []byte
}

// LockAudit must be held from the read of the previous hash through the insert.
// It is transaction-scoped, so concurrent appends queue instead of forking.
func LockAudit(ctx context.Context, q Querier) error {
	_, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, LockNSAudit, LockKeySingle)
	return err
}

// LatestAuditHash returns nil, nil when the chain is empty. Call it only while LockAudit is held.
func LatestAuditHash(ctx context.Context, q Querier) ([]byte, error) {
	var h []byte
	err := q.QueryRow(ctx, `SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&h)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return h, err
}

func InsertAudit(ctx context.Context, q Querier, row AuditRow) error {
	_, err := q.Exec(ctx, `
		INSERT INTO audit_log (
			ts, actor_type, actor_id, action, account_id, recovery_id, detail, prev_hash, hash
		) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9)
	`, row.TS, row.ActorType, row.ActorID, row.Action, row.AccountID, row.RecoveryID, row.Detail, row.PrevHash, row.Hash)
	return err
}

func ListAudit(ctx context.Context, q Querier) ([]AuditRow, error) {
	rows, err := q.Query(ctx, `
		SELECT id, ts, actor_type, actor_id, action, account_id, recovery_id, detail, prev_hash, hash
		FROM audit_log
		ORDER BY id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditRow
	for rows.Next() {
		var row AuditRow
		if err := rows.Scan(
			&row.ID, &row.TS, &row.ActorType, &row.ActorID, &row.Action,
			&row.AccountID, &row.RecoveryID, &row.Detail, &row.PrevHash, &row.Hash,
		); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
