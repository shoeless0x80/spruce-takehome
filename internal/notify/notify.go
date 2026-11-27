// Package notify is how recovery messages leave the process.
// OutboxNotifier writes rows in the caller's transaction. A real mailer or
// SMS provider would be a worker reading that table, not a call inside the request.
package notify

import (
	"context"
	"encoding/json"
	"time"

	"github.com/shoeless0x80/spruce-takehome/internal/store"
)

// Message is one delivery. Destination is chosen by the service from the
// account row. Callers must not pass an address that came from the agent.
type Message struct {
	Channel     string
	Destination string
	Template    string
	AccountID   string
	TicketID    string
	Body        string
	Token       string
	Code        string
	RecoverURL  string
	CancelURL   string
	CancelToken string
}

// Notifier stages a message. Implementations that talk to the database must
// use q so the write commits or rolls back with the state change.
type Notifier interface {
	Send(ctx context.Context, q store.Querier, ts time.Time, msg Message) error
}

// Outbox writes the simulated delivery channel. The payload is the only
// place a plaintext token or code is stored.
type Outbox struct{}

func (Outbox) Send(ctx context.Context, q store.Querier, ts time.Time, msg Message) error {
	body, err := json.Marshal(outboxPayload{
		AccountID:   msg.AccountID,
		TicketID:    msg.TicketID,
		Message:     msg.Body,
		Token:       msg.Token,
		Code:        msg.Code,
		RecoverURL:  msg.RecoverURL,
		CancelURL:   msg.CancelURL,
		CancelToken: msg.CancelToken,
	})
	if err != nil {
		return err
	}
	return store.InsertOutbox(ctx, q, ts, msg.Channel, msg.Destination, msg.Template, body)
}

type outboxPayload struct {
	AccountID   string `json:"account_id"`
	TicketID    string `json:"ticket_id,omitempty"`
	Message     string `json:"message"`
	Token       string `json:"token,omitempty"`
	Code        string `json:"code,omitempty"`
	RecoverURL  string `json:"recover_url,omitempty"`
	CancelURL   string `json:"cancel_url,omitempty"`
	CancelToken string `json:"cancel_token,omitempty"`
}
