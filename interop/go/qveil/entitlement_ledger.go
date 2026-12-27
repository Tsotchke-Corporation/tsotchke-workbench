package qveil

import (
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

// ============================================================================
// ATOMIC TRANSACTIONAL ENTITLEMENT LEDGER (ZERO LOST PASSES, ZERO OVER-MINT)
//
// Enforces a single atomic invariant across ALL /v1/vouchers/blind-sign claims
// (partial, full, concurrent, or retried):
//   Minted + InFlight <= TotalQuota
//
//   - Reserve() atomically checks idempotency cache AND reserves `requested`
//     slots in `InFlight` BEFORE any RSA blind signing runs.
//   - Commit() converts `InFlight` -> `Minted`, caches `sigs` under `idemKey`,
//     and reports whether `Minted >= TotalQuota`.
//   - Release() returns `InFlight` slots on signing failure so malformed inputs
//     never destroy a customer's paid passes.
// ============================================================================

type entitlementEntry struct {
	TotalQuota int
	Minted     int
	InFlight   int
	Idempotent map[string][]string // idemKey -> blindSignatures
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

// LookupIdempotent returns cached blind signatures if this exact (receiptKey, idemKey) already committed.
func (l *EntitlementLedger) LookupIdempotent(receiptKey, idemKey string) ([]string, bool) {
	if idemKey == "" {
		return nil, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[receiptKey]
	if !ok {
		return nil, false
	}
	sigs, exists := e.Idempotent[idemKey]
	if !exists {
		return nil, false
	}
	return append([]string(nil), sigs...), true
}

// RemainingQuota returns remaining unminted, unreserved quota for receiptKey (or totalQuota if unseen).
func (l *EntitlementLedger) RemainingQuota(receiptKey string, totalQuota int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[receiptKey]
	if !ok {
		return totalQuota
	}
	rem := e.TotalQuota - e.Minted - e.InFlight
	if rem < 0 {
		return 0
	}
	return rem
}

// Reserve atomically checks idempotent replay OR reserves `requested` quota slots in `InFlight`.
// If an exact idempotent replay exists, returns (cachedSigs, true, nil) without touching InFlight.
// Otherwise reserves `requested` slots so concurrent requests can NEVER over-mint > totalQuota.
func (l *EntitlementLedger) Reserve(receiptKey string, totalQuota, requested int, idemKey string) (cached []string, replayed bool, err error) {
	if requested <= 0 || totalQuota <= 0 {
		return nil, false, errors.New("invalid quota or requested voucher count")
	}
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
	if idemKey != "" {
		if prev, exists := e.Idempotent[idemKey]; exists {
			return append([]string(nil), prev...), true, nil
		}
	}
	rem := e.TotalQuota - e.Minted - e.InFlight
	if requested > rem {
		return nil, false, fmt.Errorf("requested %d vouchers exceeds remaining receipt quota %d", requested, rem)
	}
	e.InFlight += requested
	return nil, false, nil
}

// Release returns previously reserved `InFlight` slots when signing fails before commit.
func (l *EntitlementLedger) Release(receiptKey string, reserved int) {
	if reserved <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.entries[receiptKey]; ok {
		e.InFlight -= reserved
		if e.InFlight < 0 {
			e.InFlight = 0
		}
	}
}

// Commit converts `len(sigs)` reserved `InFlight` slots into `Minted` and caches under `idemKey`.
// Returns (fullyConsumed, remainingQuota).
func (l *EntitlementLedger) Commit(receiptKey, idemKey string, sigs []string) (fullyConsumed bool, remaining int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[receiptKey]
	if !ok {
		return true, 0
	}
	e.InFlight -= len(sigs)
	if e.InFlight < 0 {
		e.InFlight = 0
	}
	e.Minted += len(sigs)
	if idemKey != "" {
		e.Idempotent[idemKey] = append([]string(nil), sigs...)
	}
	rem := e.TotalQuota - e.Minted
	if rem < 0 {
		rem = 0
	}
	return e.Minted >= e.TotalQuota, rem
}

// CommitMint is a convenience wrapper retained for unit-test compatibility.
func (l *EntitlementLedger) CommitMint(receiptKey string, totalQuota int, batchDigest string, sigs []string) (bool, error) {
	_, replayed, err := l.Reserve(receiptKey, totalQuota, len(sigs), batchDigest)
	if err != nil {
		return false, err
	}
	if replayed {
		return l.RemainingQuota(receiptKey, totalQuota) == 0, nil
	}
	full, _ := l.Commit(receiptKey, batchDigest, sigs)
	return full, nil
}
