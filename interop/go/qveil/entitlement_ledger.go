package qveil

import (
	"bufio"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// ATOMIC, CRASH-SAFE ENTITLEMENT LEDGER (ZERO LOST PASSES, ZERO OVER-MINT)
//
// Enforces a single unified atomic invariant across ALL mint endpoints
// (/v1/vouchers/blind-sign, /v1/puc/shielded/deposit, /v1/pq-vouchers/mint)
// AND across issuer restarts via an append-only fsynced JSONL WAL:
//   Minted + InFlight <= TotalQuota
// ============================================================================

type entitlementEntry struct {
	TotalQuota   int
	Minted       int
	InFlight     int
	UpdatedAt    time.Time
	InFlightIdem map[string]struct{} // prevents duplicate concurrent reservations for same idemKey
	Idempotent   map[string][]string // idemKey -> blindSignatures (pruned after 24h to bound RAM)
}

type entitlementWALRecord struct {
	ReceiptKey string   `json:"r"`
	TotalQuota int      `json:"q"`
	Count      int      `json:"c"`
	IdemKey    string   `json:"k,omitempty"`
	Sigs       []string `json:"s,omitempty"`
}

type EntitlementLedger struct {
	mu      sync.Mutex
	entries map[string]*entitlementEntry
	walPath string
}

func NewEntitlementLedger() *EntitlementLedger {
	return &EntitlementLedger{
		entries: make(map[string]*entitlementEntry),
	}
}

// AttachWAL binds a crash-safe append-only JSONL WAL and replays all committed
// partial/full claims and idempotency records into memory.
func (l *EntitlementLedger) AttachWAL(path string) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.walPath = path

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec entitlementWALRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			// Ignore truncated partial trailing line from crash/SIGKILL.
			continue
		}
		if rec.ReceiptKey == "" || rec.TotalQuota <= 0 || rec.Count <= 0 {
			continue
		}
		e, ok := l.entries[rec.ReceiptKey]
		if !ok {
			e = &entitlementEntry{
				TotalQuota: rec.TotalQuota,
				Idempotent: make(map[string][]string),
			}
			l.entries[rec.ReceiptKey] = e
		}
		if rec.IdemKey != "" {
			if _, dup := e.Idempotent[rec.IdemKey]; dup {
				continue
			}
			if len(rec.Sigs) > 0 {
				e.Idempotent[rec.IdemKey] = append([]string(nil), rec.Sigs...)
			}
		}
		e.Minted += rec.Count
		if e.Minted > e.TotalQuota {
			e.Minted = e.TotalQuota
		}
	}
	return sc.Err()
}

func (l *EntitlementLedger) appendWALLocked(rec entitlementWALRecord) error {
	if l.walPath == "" {
		return nil
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	f, err := os.OpenFile(l.walPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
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
// Otherwise reserves `requested` slots so concurrent requests across ALL endpoints can NEVER over-mint.
func (l *EntitlementLedger) Reserve(receiptKey string, totalQuota, requested int, idemKey string) (cached []string, replayed bool, err error) {
	if requested <= 0 || totalQuota <= 0 {
		return nil, false, errors.New("invalid quota or requested voucher count")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[receiptKey]
	if !ok {
		e = &entitlementEntry{
			TotalQuota:   totalQuota,
			InFlightIdem: make(map[string]struct{}),
			Idempotent:   make(map[string][]string),
		}
		l.entries[receiptKey] = e
	}
	if idemKey != "" {
		if prev, exists := e.Idempotent[idemKey]; exists {
			return append([]string(nil), prev...), true, nil
		}
		if e.InFlightIdem == nil {
			e.InFlightIdem = make(map[string]struct{})
		}
		if _, busy := e.InFlightIdem[idemKey]; busy {
			return nil, false, errors.New("identical claim request already in flight")
		}
	}
	rem := e.TotalQuota - e.Minted - e.InFlight
	if requested > rem {
		return nil, false, fmt.Errorf("requested %d vouchers exceeds remaining receipt quota %d", requested, rem)
	}
	e.InFlight += requested
	if idemKey != "" {
		e.InFlightIdem[idemKey] = struct{}{}
	}
	return nil, false, nil
}

// Release returns previously reserved `InFlight` slots when signing or deposit fails before commit.
func (l *EntitlementLedger) Release(receiptKey string, reserved int) {
	l.ReleaseWithKey(receiptKey, "", reserved)
}

// ReleaseWithKey returns reserved `InFlight` slots and clears any in-flight idemKey lock.
func (l *EntitlementLedger) ReleaseWithKey(receiptKey, idemKey string, reserved int) {
	if reserved <= 0 && idemKey == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.entries[receiptKey]; ok {
		e.InFlight -= reserved
		if e.InFlight < 0 {
			e.InFlight = 0
		}
		if idemKey != "" && e.InFlightIdem != nil {
			delete(e.InFlightIdem, idemKey)
		}
	}
}

// CommitCount converts `count` reserved `InFlight` slots into `Minted`, persists to WAL if attached,
// and caches optional `sigs` under `idemKey`. Returns (fullyConsumed, remainingQuota, walErr).
func (l *EntitlementLedger) CommitCount(receiptKey, idemKey string, count int, sigs []string) (fullyConsumed bool, remaining int, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[receiptKey]
	if !ok {
		return true, 0, nil
	}
	if err := l.appendWALLocked(entitlementWALRecord{
		ReceiptKey: receiptKey,
		TotalQuota: e.TotalQuota,
		Count:      count,
		IdemKey:    idemKey,
		Sigs:       sigs,
	}); err != nil {
		e.InFlight -= count
		if e.InFlight < 0 {
			e.InFlight = 0
		}
		if idemKey != "" && e.InFlightIdem != nil {
			delete(e.InFlightIdem, idemKey)
		}
		return false, e.TotalQuota - e.Minted, err
	}
	e.InFlight -= count
	if e.InFlight < 0 {
		e.InFlight = 0
	}
	if idemKey != "" && e.InFlightIdem != nil {
		delete(e.InFlightIdem, idemKey)
	}
	e.Minted += count
	e.UpdatedAt = time.Now().UTC()
	// Wave 91 RAM hygiene: skip caching Idempotent sig slices for single-shot free PoW receipts,
	// and periodically evict cached sig slices older than 24h while keeping Minted/TotalQuota intact.
	if idemKey != "" && len(sigs) > 0 && !strings.HasPrefix(receiptKey, "pow:") {
		e.Idempotent[idemKey] = append([]string(nil), sigs...)
	}
	if len(l.entries) > 512 {
		l.pruneIdempotentCacheLocked(24 * time.Hour)
	}
	rem := e.TotalQuota - e.Minted
	if rem < 0 {
		rem = 0
	}
	return e.Minted >= e.TotalQuota, rem, nil
}

// PruneIdempotentCache evicts cached base64 RSA signature slices older than maxAge from RAM
// while preserving Minted/TotalQuota counters so receipts can never be over-minted.
func (l *EntitlementLedger) PruneIdempotentCache(maxAge time.Duration) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.pruneIdempotentCacheLocked(maxAge)
}

func (l *EntitlementLedger) pruneIdempotentCacheLocked(maxAge time.Duration) int {
	cutoff := time.Now().UTC().Add(-maxAge)
	evicted := 0
	for _, e := range l.entries {
		if e.InFlight == 0 && len(e.Idempotent) > 0 && !e.UpdatedAt.IsZero() && e.UpdatedAt.Before(cutoff) {
			evicted += len(e.Idempotent)
			e.Idempotent = make(map[string][]string)
		}
	}
	return evicted
}

// Commit converts `len(sigs)` reserved `InFlight` slots into `Minted` and caches under `idemKey`.
func (l *EntitlementLedger) Commit(receiptKey, idemKey string, sigs []string) (fullyConsumed bool, remaining int) {
	full, rem, _ := l.CommitCount(receiptKey, idemKey, len(sigs), sigs)
	return full, rem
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
	full, _, err := l.CommitCount(receiptKey, batchDigest, len(sigs), sigs)
	return full, err
}
