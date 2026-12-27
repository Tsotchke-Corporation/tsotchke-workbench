package qveil

import (
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// ============================================================================
// DURABLE ENCRYPTED DESKTOP VOUCHER WALLET (GO-SIDE)
//
// Moves voucher custody out of volatile browser page memory into an atomic,
// encrypted per-user file with nullifier deduplication & reservation states.
// ============================================================================

type VoucherState string

const (
	VoucherAvailable VoucherState = "available"
	VoucherReserved  VoucherState = "reserved"
	VoucherSpent     VoucherState = "spent"
)

type DurableVoucherWallet struct {
	mu         sync.Mutex
	path       string
	passphrase string
	vouchers   map[string]*AccessVoucher // nullifierHex -> voucher
	states     map[string]VoucherState   // nullifierHex -> state
	order      []string                  // FIFO nullifier order
}

func voucherNullifierHex(v *AccessVoucher) string {
	h := sha3.Sum256(v.PreparedMessage)
	return hex.EncodeToString(h[:])
}

// OpenDurableVoucherWallet loads (or initializes) an encrypted per-user voucher wallet at path.
func OpenDurableVoucherWallet(path, passphrase string) (*DurableVoucherWallet, error) {
	if path == "" {
		return nil, errors.New("wallet path required")
	}
	if len(passphrase) < 8 {
		return nil, errors.New("wallet passphrase must be at least 8 characters")
	}
	w := &DurableVoucherWallet{
		path:       path,
		passphrase: passphrase,
		vouchers:   make(map[string]*AccessVoucher),
		states:     make(map[string]VoucherState),
	}
	raw, err := os.ReadFile(path)
	if err == nil && len(raw) > 0 {
		loaded, err := OpenVoucherVault(raw, passphrase)
		if err != nil {
			return nil, err
		}
		for _, v := range loaded {
			if v == nil || len(v.PreparedMessage) == 0 {
				continue
			}
			id := voucherNullifierHex(v)
			if _, dup := w.vouchers[id]; !dup {
				w.vouchers[id] = v
				w.states[id] = VoucherAvailable
				w.order = append(w.order, id)
			}
		}
	} else if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	// Reload durable spent-pass tombstones so re-importing an original pass file
	// after a restart NEVER resurrects passes that were already used!
	if spentRaw, sErr := os.ReadFile(path + ".spent.json"); sErr == nil && len(spentRaw) > 0 {
		var spentIDs []string
		if json.Unmarshal(spentRaw, &spentIDs) == nil {
			for _, id := range spentIDs {
				if id != "" {
					w.states[id] = VoucherSpent
					delete(w.vouchers, id)
				}
			}
		}
	}
	return w, nil
}

// Import merges vouchers deduplicated by canonical nullifier and atomically persists the encrypted file.
func (w *DurableVoucherWallet) Import(incoming []*AccessVoucher) (added int, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, v := range incoming {
		if v == nil || len(v.PreparedMessage) == 0 || len(v.Signature) == 0 {
			continue
		}
		id := voucherNullifierHex(v)
		if _, exists := w.states[id]; exists {
			continue // Deduplicate (and never resurrect spent tombstones)
		}
		w.vouchers[id] = v
		w.states[id] = VoucherAvailable
		w.order = append(w.order, id)
		added++
	}
	if added > 0 {
		if err := w.persistLocked(); err != nil {
			return added, err
		}
	}
	return added, nil
}

// AvailableVouchers returns a FIFO snapshot of all currently available (unspent) vouchers.
func (w *DurableVoucherWallet) AvailableVouchers() []*AccessVoucher {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]*AccessVoucher, 0, len(w.order))
	for _, id := range w.order {
		if w.states[id] == VoucherAvailable {
			if v, ok := w.vouchers[id]; ok {
				out = append(out, v)
			}
		}
	}
	return out
}

// MarkConsumed marks a specific voucher as spent and persists the updated encrypted wallet.
func (w *DurableVoucherWallet) MarkConsumed(v *AccessVoucher) error {
	if v == nil || len(v.PreparedMessage) == 0 {
		return nil
	}
	id := voucherNullifierHex(v)
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, exists := w.states[id]; !exists {
		return nil
	}
	w.states[id] = VoucherSpent
	return w.persistLocked()
}

// ReserveNext atomically reserves the next available voucher before network I/O so concurrent
// Connect clicks can NEVER double-spend the same pass.
func (w *DurableVoucherWallet) ReserveNext() (nullifierID string, v *AccessVoucher, ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, id := range w.order {
		if w.states[id] == VoucherAvailable {
			w.states[id] = VoucherReserved
			return id, w.vouchers[id], true
		}
	}
	return "", nil, false
}

// ReleaseReservation returns a reserved voucher to Available when it was definitively never sent.
func (w *DurableVoucherWallet) ReleaseReservation(nullifierID string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.states[nullifierID] == VoucherReserved {
		w.states[nullifierID] = VoucherAvailable
	}
}

// MarkSpent permanently tombstones a redeemed voucher and atomically updates the encrypted file.
func (w *DurableVoucherWallet) MarkSpent(nullifierID string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.states[nullifierID] = VoucherSpent
	delete(w.vouchers, nullifierID)
	return w.persistLocked()
}

// AvailableCount returns the number of unspent, unreserved passes in the wallet.
func (w *DurableVoucherWallet) AvailableCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, id := range w.order {
		if w.states[id] == VoucherAvailable {
			n++
		}
	}
	return n
}

func (w *DurableVoucherWallet) persistLocked() error {
	if err := os.MkdirAll(filepath.Dir(w.path), 0o700); err != nil {
		return err
	}
	avail := make([]*AccessVoucher, 0, len(w.vouchers))
	for _, id := range w.order {
		if st := w.states[id]; st == VoucherAvailable || st == VoucherReserved {
			if v := w.vouchers[id]; v != nil {
				avail = append(avail, v)
			}
		}
	}
	sealed, err := SealVoucherVault(avail, w.passphrase)
	if err != nil {
		return err
	}
	// Persist spent-pass tombstones (opaque SHA3-256 hashes only) atomically alongside vault.
	spent := make([]string, 0)
	for id, st := range w.states {
		if st == VoucherSpent {
			spent = append(spent, id)
		}
	}
	sort.Strings(spent)
	if spentBytes, jErr := json.Marshal(spent); jErr == nil {
		sTmp := w.path + ".spent.json.tmp"
		if os.WriteFile(sTmp, spentBytes, 0o600) == nil {
			_ = os.Rename(sTmp, w.path+".spent.json")
		}
	}
	tmp := w.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(sealed); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, w.path)
}
