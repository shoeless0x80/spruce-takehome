package store

import (
	"crypto/sha256"
	"encoding/binary"
)

const (
	// Separate namespaces so a hashed id cannot collide with the audit chain
	// lock, the migration lock, or another limit. A collision would let one
	// initiate block every audit append, or share a budget with another account.
	LockNSMigrate    int32 = 11
	LockNSAudit      int32 = 22
	LockNSAgentRate  int32 = 33
	LockNSAccountCap int32 = 44
	LockKeySingle    int32 = 1
)

// AdvisoryKey folds an id into the int4 advisory-lock space.
// A collision only serializes two agents' rate-limit critical sections.
// The count query is still filtered by agent id, so they do not share a budget.
func AdvisoryKey(id string) int32 {
	sum := sha256.Sum256([]byte(id))
	return int32(binary.BigEndian.Uint32(sum[:4]))
}
