package qveil

import (
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

// ============================================================================
// TRANSACTIONAL ENTITLEMENT LEDGER (REMAINING QUOTA + IDEMPOTENT RETRY)
//
// Closes C7 (AutoConnect requesting 1 pass strands 29/364 paid passes) and
// H3 (lost HTTP response after mint returns 409 forever):
//   - Tracks `TotalQuota` and `Minted` per canonical `receiptKey`.
//   - Caches idempotent results by `(receiptKey, sha3(blindedMessages))` so an
//     exact network retry after a dropped HTTP response recovers the identical
//     blind signatures without charging twice or stranding the customer!
// ============================================================================

type entitlementEntry struct {
	TotalQuota int
	Minted     int
	Idempotent map[string][]string // reqDigestHex -> blindSignatures
}

type EntitlementLedger struct {
	mu      sync.Mutex
	entries map[string]*entitlementEntry
}

func NewEntitlementLedger() *EntitlementLedger {
	return &EntitlementLedger{
		entries: make(map[string]*entitlementEntry),
	}
}

// ComputeBlindBatchDigest deterministically hashes an ordered list of blinded messages.
func ComputeBlindBatchDigest(blindedMsgs [][]byte) string {
	h := sha3.New256()
	h.Write([]byte("qveil-blind-batch-v1:"))
	for _, m := range blindedMsgs {
		h.Write([]byte{0x1e})
		h.Write(m)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// LookupIdempotent returns cached blind signatures if this exact (receiptKey, batchDigest) already committed.
func (l *EntitlementLedger) LookupIdempotent(receiptKey, batchDigest string) ([]string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[receiptKey]
	if !ok {
		return nil, false
	}
	sigs, exists := e.Idempotent[batchDigest]
	if !exists {
		return nil, false
	}
	return append([]string(nil), sigs...), true
}

// RemainingQuota returns remaining unminted quota for receiptKey (or totalQuota if unseen).
func (l *EntitlementLedger) RemainingQuota(receiptKey string, totalQuota int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[receiptKey]
	if !ok {
		return totalQuota
	}
	rem := e.TotalQuota - e.Minted
	if rem < 0 {
		return 0
	}
	return rem
}

// CommitMint atomically debits `count` passes from `receiptKey` and stores the idempotent result.
// Returns (fullyConsumed, error).
func (l *EntitlementLedger) CommitMint(receiptKey string, totalQuota int, batchDigest string, sigs []string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[receiptKey]
	if !ok {
		e = &entitlementEntry{
			TotalQuota: totalQuota,
			Idempotent: make(map[string][]string),
		}
		l.entries[receiptKey] = e
	}
	if prev, exists := e.Idempotent[batchDigest]; exists {
		if len(prev) != len(sigs) {
			return false, errors.New("idempotent batch size mismatch")
		}
		return e.Minted >= e.TotalQuota, nil
	}
	rem := e.TotalQuota - e.Minted
	if len(sigs) > rem {
		return false, fmt.Errorf("requested %d vouchers exceeds remaining receipt quota %d", len(sigs), rem)
	}
	e.Minted += len(sigs)
	e.Idempotent[batchDigest] = append([]string(nil), sigs...)
	return e.Minted >= e.TotalQuota, nil
}
