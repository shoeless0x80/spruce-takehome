// Package recovery owns every state transition.
// Handlers decode and map errors. SQL lives in the store. This package decides
// whether a transition is allowed and performs it as one conditional UPDATE.
package recovery

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shawnbanta/spruce-takehome/internal/clock"
	"github.com/shawnbanta/spruce-takehome/internal/demo"
	"github.com/shawnbanta/spruce-takehome/internal/notify"
	"github.com/shawnbanta/spruce-takehome/internal/security"
	"github.com/shawnbanta/spruce-takehome/internal/store"
)

const (
	// Cooldown is fixed. A cancelled, expired, or locked recovery blocks a new
	// one for this long so a caller cannot spin the flow.
	Cooldown = 15 * time.Minute

	actionInitiated = "recovery.initiated"
	actionExpired   = "recovery.expired"
	actionApproved  = "recovery.approved"
	actionCompleted = "recovery.completed"
	actionLocked    = "recovery.locked"
	actionCancelled = "recovery.cancelled"

	actorAgent     = "agent"
	actorAccount   = "account"
	actorSystem    = "system"
	actorAnonymous = "anonymous"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Config is the recovery policy. Values come from the environment in the server
// and from the test harness in tests.
type Config struct {
	HMACKey          []byte
	RecoveryTTL      time.Duration
	ApprovalTTL      time.Duration
	MaxAttempts      int
	Hold             time.Duration
	AgentHourlyLimit int
	PublicBaseURL    string
}

// Service is safe for concurrent use. The HMAC hook is test-only.
type Service struct {
	store    *store.Store
	clock    clock.Clock
	cfg      Config
	notify   notify.Notifier
	hmacHook atomic.Value // *func()
}

func New(st *store.Store, clk clock.Clock, cfg Config, n notify.Notifier) (*Service, error) {
	if st == nil || clk == nil || n == nil {
		return nil, errors.New("recovery: missing dependency")
	}
	if len(cfg.HMACKey) < 16 {
		return nil, errors.New("recovery: hmac key too short")
	}
	if cfg.RecoveryTTL <= 0 || cfg.ApprovalTTL <= 0 || cfg.Hold <= 0 {
		return nil, errors.New("recovery: ttl must be positive")
	}
	if cfg.MaxAttempts < 1 || cfg.AgentHourlyLimit < 1 {
		return nil, errors.New("recovery: limits must be positive")
	}
	if cfg.PublicBaseURL == "" {
		return nil, errors.New("recovery: public base url is required")
	}
	return &Service{store: st, clock: clk, cfg: cfg, notify: n}, nil
}

// SetHMACCompareHook installs a callback invoked immediately before the real
// SMS MAC comparison, and only after a request has won an attempt slot.
// It does not run for the dummy comparison on an unknown token, and it cannot
// skip or replace the comparison. Production leaves it unset.
func (s *Service) SetHMACCompareHook(fn func()) {
	if fn == nil {
		s.hmacHook.Store((*func())(nil))
		return
	}
	s.hmacHook.Store(&fn)
}

func (s *Service) noteCompare() {
	v := s.hmacHook.Load()
	if v == nil {
		return
	}
	fn, _ := v.(*func())
	if fn != nil && *fn != nil {
		(*fn)()
	}
}

func (s *Service) Ping(ctx context.Context) error {
	return s.store.Pool().Ping(ctx)
}

// ListOutbox returns simulated deliveries for one account. The demo endpoint
// is the only caller. Payloads may contain secrets; nothing else may.
func (s *Service) ListOutbox(ctx context.Context, accountID string) ([]store.OutboxMessage, error) {
	if !validUUID(accountID) {
		return nil, ErrBadRequest
	}
	return store.ListOutboxByAccount(ctx, s.store.Pool(), accountID)
}

// DemoAccount is one seeded fake account for the demo dropdown.
// The fields are already masked. There is no email, phone, password, or token.
type DemoAccount struct {
	ID          string
	Role        string
	MaskedEmail string
	MaskedPhone string
}

// ListDemoAccounts returns the fixed seed rows only, with contact masked.
// Other accounts in the same database are not listed.
func (s *Service) ListDemoAccounts(ctx context.Context) ([]DemoAccount, error) {
	rows, err := store.ListDemoAccounts(ctx, s.store.Pool())
	if err != nil {
		return nil, err
	}
	out := make([]DemoAccount, 0, len(rows))
	for _, row := range rows {
		phone := ""
		if row.Phone != nil {
			phone = *row.Phone
		}
		out = append(out, DemoAccount{
			ID:          row.ID,
			Role:        row.Role,
			MaskedEmail: security.MaskEmail(row.Email),
			MaskedPhone: security.MaskPhone(phone),
		})
	}
	return out, nil
}

// ResetDemo rebuilds the fake dataset and restarts the audit chain.
// The demo key is the HMAC input. It is not stored.
func (s *Service) ResetDemo(ctx context.Context, demoKey string) error {
	return demo.Reset(ctx, s.store.Pool(), demoKey, s.now())
}

func (s *Service) now() time.Time {
	return s.clock.Now().UTC().Truncate(time.Microsecond)
}

func validUUID(s string) bool { return uuidPattern.MatchString(s) }

func hasPhone(p *string) bool {
	return p != nil && strings.TrimSpace(*p) != ""
}

func bounded(s string, max int) bool {
	n := utf8.RuneCountInString(s)
	return n >= 1 && n <= max
}

func isActiveConflict(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "one_active_recovery"
}

func strPtr(s string) *string { return &s }
