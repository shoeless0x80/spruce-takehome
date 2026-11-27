package store

import (
	"context"
	"time"
)

// OutboxMessage is one simulated delivery. Payload may contain a secret.
// Nothing else in the database may.
type OutboxMessage struct {
	ID          int64
	TS          time.Time
	Channel     string
	Destination string
	Template    string
	Payload     []byte
}

func InsertOutbox(ctx context.Context, q Querier, ts time.Time, channel, destination, template string, payload []byte) error {
	_, err := q.Exec(ctx, `
		INSERT INTO outbox (ts, channel, destination, template, payload)
		VALUES ($1, $2, $3, $4, $5::jsonb)
	`, ts, channel, destination, template, payload)
	return err
}

// ListOutboxByAccount filters on the subject id inside the payload.
// The outbox table has no account column. Requiring the filter keeps a demo
// read from returning every row in one call.
func ListOutboxByAccount(ctx context.Context, q Querier, accountID string) ([]OutboxMessage, error) {
	rows, err := q.Query(ctx, `
		SELECT id, ts, channel, destination, template, payload
		FROM outbox
		WHERE payload->>'account_id' = $1
		ORDER BY id
	`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboxMessage
	for rows.Next() {
		var m OutboxMessage
		if err := rows.Scan(&m.ID, &m.TS, &m.Channel, &m.Destination, &m.Template, &m.Payload); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
