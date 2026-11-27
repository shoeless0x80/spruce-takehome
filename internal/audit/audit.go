// Package audit builds a hash-chained append-only log.
//
// hash = SHA-256(prev_hash || canonical row). The canonical bytes are
// produced here, not by jsonb::text, because Postgres does not promise a
// key order or whitespace. The first row's prev_hash is 32 zero bytes.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/shoeless0x80/spruce-takehome/internal/store"
)

// Entry is one audit event before it is chained.
// Detail values must be strings or bools so a JSON round-trip through
// Postgres stays byte-stable when canonicalJSON runs again.
type Entry struct {
	TS         time.Time
	ActorType  string
	ActorID    string
	Action     string
	AccountID  *string
	RecoveryID *string
	Detail     map[string]any
}

// Stored is a row as read back, including the chain links.
type Stored struct {
	Entry
	PrevHash []byte
	Hash     []byte
}

// Append locks the chain, reads the previous hash, and inserts one row.
// The caller must already be inside the transaction that made the change.
// The lock is transaction-scoped so two commits cannot fork the chain.
func Append(ctx context.Context, q store.Querier, e Entry) error {
	if e.TS.IsZero() {
		return errors.New("audit: timestamp required")
	}
	// Postgres timestamptz is microseconds. Hash the same precision we store
	// or verification fails after a round-trip.
	e.TS = e.TS.UTC().Truncate(time.Microsecond)
	if e.Detail == nil {
		e.Detail = map[string]any{}
	}
	if err := store.LockAudit(ctx, q); err != nil {
		return err
	}
	prev, err := store.LatestAuditHash(ctx, q)
	if err != nil {
		return err
	}
	if prev == nil {
		prev = make([]byte, sha256.Size)
	}
	if len(prev) != sha256.Size {
		return errors.New("audit: stored prev hash is not 32 bytes")
	}
	sum, err := Hash(prev, e)
	if err != nil {
		return err
	}
	detail, err := canonicalJSON(e.Detail)
	if err != nil {
		return err
	}
	return store.InsertAudit(ctx, q, store.AuditRow{
		TS:         e.TS,
		ActorType:  e.ActorType,
		ActorID:    e.ActorID,
		Action:     e.Action,
		AccountID:  e.AccountID,
		RecoveryID: e.RecoveryID,
		Detail:     detail,
		PrevHash:   append([]byte(nil), prev...),
		Hash:       sum,
	})
}

// Hash is SHA-256(prev || canonical(entry)).
func Hash(prev []byte, e Entry) ([]byte, error) {
	if len(prev) != sha256.Size {
		return nil, errors.New("audit: prev hash must be 32 bytes")
	}
	body, err := Canonical(e)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	_, _ = h.Write(prev)
	_, _ = h.Write(body)
	return h.Sum(nil), nil
}

// Canonical is the byte string covered by the hash.
// Version byte, then length-prefixed fields, then length-prefixed JSON.
// Field order is fixed. JSON object keys are sorted by encoding/json.
func Canonical(e Entry) ([]byte, error) {
	detail, err := canonicalJSON(e.Detail)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteByte(1)
	writeField(&buf, e.TS.UTC().Format(time.RFC3339Nano))
	writeField(&buf, e.ActorType)
	writeField(&buf, e.ActorID)
	writeField(&buf, e.Action)
	writeField(&buf, deref(e.AccountID))
	writeField(&buf, deref(e.RecoveryID))
	var n [4]byte
	if len(detail) > int(^uint32(0)) {
		return nil, errors.New("audit: detail too large")
	}
	binary.BigEndian.PutUint32(n[:], uint32(len(detail)))
	buf.Write(n[:])
	buf.Write(detail)
	return buf.Bytes(), nil
}

func writeField(buf *bytes.Buffer, s string) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	buf.Write(n[:])
	buf.WriteString(s)
}

func deref(s *string) string {
	if s == nil {
		return "-"
	}
	return *s
}

func canonicalJSON(m map[string]any) ([]byte, error) {
	if m == nil {
		m = map[string]any{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Verify recomputes every link. The first prev_hash must be 32 zero bytes.
func Verify(rows []Stored) error {
	prev := make([]byte, sha256.Size)
	for i, row := range rows {
		if !hmacEqual(row.PrevHash, prev) {
			return fmt.Errorf("audit: row %d prev_hash break", i)
		}
		want, err := Hash(prev, row.Entry)
		if err != nil {
			return err
		}
		if !hmacEqual(want, row.Hash) {
			return fmt.Errorf("audit: row %d hash mismatch", i)
		}
		prev = append([]byte(nil), row.Hash...)
	}
	return nil
}

func hmacEqual(a, b []byte) bool {
	if len(a) != len(b) || len(a) != sha256.Size {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// VerifyRows adapts store rows. Detail is re-parsed and re-canonicalized,
// so a tampered jsonb value changes the recomputed hash.
func VerifyRows(rows []store.AuditRow) error {
	stored := make([]Stored, len(rows))
	for i, row := range rows {
		detail := map[string]any{}
		if len(row.Detail) > 0 {
			dec := json.NewDecoder(bytes.NewReader(row.Detail))
			dec.UseNumber()
			if err := dec.Decode(&detail); err != nil {
				return fmt.Errorf("audit: row %d detail: %w", i, err)
			}
		}
		stored[i] = Stored{
			Entry: Entry{
				TS:         row.TS.UTC().Truncate(time.Microsecond),
				ActorType:  row.ActorType,
				ActorID:    row.ActorID,
				Action:     row.Action,
				AccountID:  row.AccountID,
				RecoveryID: row.RecoveryID,
				Detail:     detail,
			},
			PrevHash: row.PrevHash,
			Hash:     row.Hash,
		}
	}
	return Verify(stored)
}
