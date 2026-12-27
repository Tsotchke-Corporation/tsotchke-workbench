package qveil

import (
	"crypto/rsa"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// ============================================================================
// UNIVERSAL DURABLE BLIND-CREDIT WALLET (PHASE 1)
//
// Client-side companion to BlindCreditLedger:
//   - Holds fixed-denomination RFC 9474 blind notes ($10, $1, $0.10, $0.01)
//     usable interchangeably across Q-Veil VPN, Private Selene (qveil-zk-proxy),
//     Moonlab/QGTL Quantum Preflight, and qveil-compute.
//   - Atomic 0600 persistence + durable spent-note tombstones (<path>.spent.json)
//     so re-importing an older backup NEVER resurrects already-spent notes.
//   - Automatic minimal coin selection + pre-generated RFC 9474 blinded change
//     requests so servers return fresh unlinkable change in the same response.
// ============================================================================

type DurableBlindCreditWallet struct {
	mu           sync.Mutex
	path         string
	tombPath     string
	notes        []*DenominatedNote
	spentTomb    map[string]struct{}
}

type creditWalletDisk struct {
	Version int                `json:"version"`
	Notes   []*DenominatedNote `json:"notes"`
}

type PreparedCreditSpend struct {
	Notes         []*DenominatedNote          `json:"notes"`
	Tendered      uint64                      `json:"tendered"`
	BlindedChange map[uint64][][]byte         `json:"-"`
	PendingChange map[uint64][]*PendingVoucher `json:"-"`
}

func OpenDurableBlindCreditWallet(path string) (*DurableBlindCreditWallet, error) {
	if path == "" {
		return nil, errors.New("wallet path required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	w := &DurableBlindCreditWallet{
		path:      path,
		tombPath:  path + ".spent.json",
		spentTomb: make(map[string]struct{}),
	}
	if raw, err := os.ReadFile(w.tombPath); err == nil {
		var tombs []string
		if json.Unmarshal(raw, &tombs) == nil {
			for _, t := range tombs {
				w.spentTomb[t] = struct{}{}
			}
		}
	}
	if raw, err := os.ReadFile(path); err == nil {
		var disk creditWalletDisk
		if err := json.Unmarshal(raw, &disk); err != nil {
			return nil, fmt.Errorf("corrupt blind-credit wallet %s: %w", path, err)
		}
		for _, n := range disk.Notes {
			if n == nil || n.Voucher == nil {
				continue
			}
			key := creditNoteKey(n)
			if _, spent := w.spentTomb[key]; spent {
				continue
			}
			w.notes = append(w.notes, n)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return w, nil
}

func creditNoteKey(n *DenominatedNote) string {
	raw, _ := json.Marshal(n.Voucher)
	h := sha3.Sum256(append([]byte(fmt.Sprintf("wallet-note-v1:%d:", n.Denomination)), raw...))
	return hex.EncodeToString(h[:])
}

func (w *DurableBlindCreditWallet) saveLocked() error {
	disk := creditWalletDisk{Version: 1, Notes: w.notes}
	raw, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	tmp := w.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, w.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	tombs := make([]string, 0, len(w.spentTomb))
	for k := range w.spentTomb {
		tombs = append(tombs, k)
	}
	sort.Strings(tombs)
	traw, err := json.Marshal(tombs)
	if err != nil {
		return err
	}
	ttmp := w.tombPath + ".tmp"
	if err := os.WriteFile(ttmp, traw, 0o600); err != nil {
		return err
	}
	return os.Rename(ttmp, w.tombPath)
}

// ImportNotes adds denominated notes, silently deduplicating and skipping any
// note whose nullifier is already recorded in the durable spent tombstone file.
func (w *DurableBlindCreditWallet) ImportNotes(notes []*DenominatedNote) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	existing := make(map[string]struct{}, len(w.notes))
	for _, n := range w.notes {
		existing[creditNoteKey(n)] = struct{}{}
	}
	added := 0
	for _, n := range notes {
		if n == nil || n.Voucher == nil {
			continue
		}
		k := creditNoteKey(n)
		if _, spent := w.spentTomb[k]; spent {
			continue
		}
		if _, dup := existing[k]; dup {
			continue
		}
		w.notes = append(w.notes, n)
		existing[k] = struct{}{}
		added++
	}
	if added > 0 {
		if err := w.saveLocked(); err != nil {
			return 0, err
		}
	}
	return added, nil
}

func (w *DurableBlindCreditWallet) BalanceMicrocredits() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	var sum uint64
	for _, n := range w.notes {
		sum += n.Denomination
	}
	return sum
}

// PrepareSpend selects the minimal set of notes covering minMicrocredits, marks them
// spent in the durable tombstone file so they cannot be double-spent across crashes,
// and pre-generates RFC 9474 blinded change requests for every denomination up to
// tendered value so the server can return exact blind change in one round trip.
func (w *DurableBlindCreditWallet) PrepareSpend(
	minMicrocredits uint64,
	epoch string,
	pubKeys map[uint64]*rsa.PublicKey,
) (*PreparedCreditSpend, error) {
	if minMicrocredits == 0 {
		return nil, errors.New("minMicrocredits must be > 0")
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	// Sort ascending so we use smallest sufficient note(s) first (minimizing change)
	sorted := make([]*DenominatedNote, len(w.notes))
	copy(sorted, w.notes)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Denomination < sorted[j].Denomination
	})

	// First check if a single note >= minMicrocredits exists
	var chosen []*DenominatedNote
	var tendered uint64
	for _, n := range sorted {
		if n.Denomination >= minMicrocredits {
			chosen = []*DenominatedNote{n}
			tendered = n.Denomination
			break
		}
	}
	// Otherwise accumulate largest notes first until >= minMicrocredits
	if len(chosen) == 0 {
		for i := len(sorted) - 1; i >= 0 && tendered < minMicrocredits; i-- {
			chosen = append(chosen, sorted[i])
			tendered += sorted[i].Denomination
		}
	}
	if tendered < minMicrocredits {
		return nil, fmt.Errorf("insufficient blind-credit balance: have %d, need %d microcredits", tendered, minMicrocredits)
	}

	// Remove chosen notes and record tombstones atomically
	chosenKeys := make(map[string]struct{}, len(chosen))
	for _, n := range chosen {
		k := creditNoteKey(n)
		chosenKeys[k] = struct{}{}
		w.spentTomb[k] = struct{}{}
	}
	remaining := make([]*DenominatedNote, 0, len(w.notes)-len(chosen))
	for _, n := range w.notes {
		if _, used := chosenKeys[creditNoteKey(n)]; !used {
			remaining = append(remaining, n)
		}
	}
	w.notes = remaining
	if err := w.saveLocked(); err != nil {
		return nil, err
	}

	// Pre-generate blinded change requests for change decomposition (up to max possible change)
	blindedChange := make(map[uint64][][]byte)
	pendingChange := make(map[uint64][]*PendingVoucher)
	maxChange := tendered - minMicrocredits
	if maxChange > 0 && len(pubKeys) > 0 {
		// Provide enough $1, $0.10, $0.01 blinded slots to cover any settlement in [minMicrocredits, tendered]
		rem := maxChange
		for _, denom := range StandardDenominations {
			pk, ok := pubKeys[denom]
			if !ok || pk == nil || denom > rem {
				continue
			}
			cnt := int(rem / denom)
			if cnt > 12 {
				cnt = 12
			}
			for k := 0; k < cnt; k++ {
				b, pend, err := NewBlindedVoucherRequest(epoch, pk)
				if err != nil {
					return nil, err
				}
				blindedChange[denom] = append(blindedChange[denom], b)
				pendingChange[denom] = append(pendingChange[denom], pend)
			}
			rem -= uint64(cnt) * denom
		}
	}

	return &PreparedCreditSpend{
		Notes:         chosen,
		Tendered:      tendered,
		BlindedChange: blindedChange,
		PendingChange: pendingChange,
	}, nil
}

// FinalizeChange unblinds every server-signed change note and atomically credits
// the fresh unlinkable notes back into the durable wallet.
func (w *DurableBlindCreditWallet) FinalizeChange(
	changeSigs map[uint64][]string,
	pending map[uint64][]*PendingVoucher,
) (uint64, error) {
	var fresh []*DenominatedNote
	var credited uint64
	for denom, sigs := range changeSigs {
		pends := pending[denom]
		if len(sigs) > len(pends) {
			return 0, fmt.Errorf("server returned %d sigs for denom %d > %d pending", len(sigs), denom, len(pends))
		}
		for i, sigB64 := range sigs {
			rawSig, err := base64.StdEncoding.DecodeString(sigB64)
			if err != nil {
				return 0, fmt.Errorf("decode change sig: %w", err)
			}
			v, err := pends[i].Finalize(rawSig)
			if err != nil {
				return 0, fmt.Errorf("finalize blind change note (denom %d): %w", denom, err)
			}
			fresh = append(fresh, &DenominatedNote{Denomination: denom, Voucher: v})
			credited += denom
		}
	}
	if len(fresh) > 0 {
		if _, err := w.ImportNotes(fresh); err != nil {
			return 0, err
		}
	}
	return credited, nil
}
