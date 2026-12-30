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
	"strings"
	"sync"
	"time"
)

// ============================================================================
// PHASE 0 (WAVE 35): UNIVERSAL DENOMINATED BLIND-CREDIT LEDGER
//
// Solves variable-cost metering (Q-Veil VPN, streaming Private Selene tokens,
// Moonlab/TensorCore GPU seconds, QGTL QPU shots) with RFC 9474 unlinkability:
//   - 1 credit = $1.00 = 1,000,000 microcredits.
//   - Denomination is cryptographically bound by denomination-specific RSA keys
//     in the issuer directory ($10, $1, $0.10, $0.01) — NEVER client-asserted.
//   - Strict value-conservation invariant enforced on every settlement:
//       Tendered == ActualDebit + ReissuedChange + OutstandingResidual
//   - Failed or disconnected executions recover 100% of unspent value as change.
// ============================================================================

const (
	MicrocreditsPerDollar uint64 = 1_000_000
	Denom10Dollars        uint64 = 10_000_000 // $10.00
	Denom1Dollar          uint64 = 1_000_000  // $1.00
	Denom10Cents          uint64 = 100_000    // $0.10
	Denom1Cent            uint64 = 10_000     // $0.01
)

// StandardDenominations sorted descending for canonical greedy change decomposition.
var StandardDenominations = []uint64{
	Denom10Dollars,
	Denom1Dollar,
	Denom10Cents,
	Denom1Cent,
}

// DecomposeChange splits `microcredits` into canonical fixed-denomination counts + sub-cent residual.
func DecomposeChange(microcredits uint64) (counts map[uint64]int, residual uint64) {
	counts = make(map[uint64]int)
	rem := microcredits
	for _, d := range StandardDenominations {
		if rem >= d {
			c := int(rem / d)
			counts[d] = c
			rem -= uint64(c) * d
		}
	}
	return counts, rem
}

const (
	Denom1000Micro uint64 = 1_000 // $0.001
	Denom100Micro  uint64 = 100   // $0.0001
	Denom10Micro   uint64 = 10    // $0.00001
	Denom1Micro    uint64 = 1     // $0.000001
)

// StandardDenominationsV2 extends StandardDenominations down to 1 microcredit (1 uC)
// for sub-cent Swarm tensor/KV chunk settlement while keeping StandardDenominations untouched.
var StandardDenominationsV2 = []uint64{
	Denom10Dollars,
	Denom1Dollar,
	Denom10Cents,
	Denom1Cent,
	Denom1000Micro,
	Denom100Micro,
	Denom10Micro,
	Denom1Micro,
}

// DecomposeChangeV2 splits `amount` into canonical fixed-denomination counts down to 1 uC
// (residual is always 0).
func DecomposeChangeV2(amount uint64) (map[uint64]int, uint64) {
	counts := make(map[uint64]int)
	rem := amount
	for _, d := range StandardDenominationsV2 {
		if rem >= d {
			c := int(rem / d)
			counts[d] = c
			rem -= uint64(c) * d
		}
	}
	return counts, rem
}

// DenominatedNote is a bearer RFC 9474 blind note bound to a specific denomination signing key.
type DenominatedNote struct {
	Denomination uint64         `json:"denomination"` // microcredits; MUST match key in issuer directory
	Voucher      *AccessVoucher `json:"voucher"`
}

// DenominatedKeyDirectory holds one isolated RSA blind-signing keypair per fixed denomination.
type DenominatedKeyDirectory struct {
	Epoch     string
	Issuers   map[uint64]*VoucherIssuer
	Verifiers map[uint64]*VoucherVerifier
}

func NewDenominatedKeyDirectory(epoch string, bits int) (*DenominatedKeyDirectory, error) {
	if bits < 2048 {
		bits = 2048
	}
	dir := &DenominatedKeyDirectory{
		Epoch:     epoch,
		Issuers:   make(map[uint64]*VoucherIssuer, len(StandardDenominations)),
		Verifiers: make(map[uint64]*VoucherVerifier, len(StandardDenominations)),
	}
	for _, d := range StandardDenominations {
		iss, err := NewVoucherIssuer(epoch, bits)
		if err != nil {
			return nil, err
		}
		ver, err := NewVoucherVerifier(epoch, iss.PublicKey())
		if err != nil {
			return nil, err
		}
		dir.Issuers[d] = iss
		dir.Verifiers[d] = ver
	}
	return dir, nil
}

// LoadOrCreateDenominatedKeyDirectory persists each denomination's RSA-2048 blind-signing key
// as 0600 PEM files inside stateDir so minted blind credits survive server restarts & redeploys!
func LoadOrCreateDenominatedKeyDirectory(stateDir, epoch string, bits int) (*DenominatedKeyDirectory, error) {
	if stateDir == "" {
		return NewDenominatedKeyDirectory(epoch, bits)
	}
	if bits < 2048 {
		bits = 2048
	}
	dir := &DenominatedKeyDirectory{
		Epoch:     epoch,
		Issuers:   make(map[uint64]*VoucherIssuer, len(StandardDenominations)),
		Verifiers: make(map[uint64]*VoucherVerifier, len(StandardDenominations)),
	}
	for _, d := range StandardDenominations {
		keyPath := fmt.Sprintf("%s/credit_rsa_%s_%d.pem", strings.TrimRight(stateDir, "/"), epoch, d)
		iss, err := LoadOrCreateIssuerRSAKey(keyPath, fmt.Sprintf("%s:uc:%d", epoch, d), bits)
		if err != nil {
			return nil, fmt.Errorf("load/create denom %d issuer key: %w", d, err)
		}
		ver, err := NewVoucherVerifier(iss.Epoch, iss.PublicKey())
		if err != nil {
			return nil, fmt.Errorf("denom %d verifier: %w", d, err)
		}
		dir.Issuers[d] = iss
		dir.Verifiers[d] = ver
	}
	return dir, nil
}

func (d *DenominatedKeyDirectory) PublicKey(denom uint64) (*rsa.PublicKey, bool) {
	iss, ok := d.Issuers[denom]
	if !ok {
		return nil, false
	}
	return iss.PublicKey(), true
}

type ReservationState string

const (
	ReservationOpen    ReservationState = "open"
	ReservationSettled ReservationState = "settled"
	ReservationAborted ReservationState = "aborted"
)

type CreditReservation struct {
	ID                  string              `json:"reservationId"`
	Service             string              `json:"service"`
	State               ReservationState    `json:"state"`
	Tendered            uint64              `json:"tenderedMicrocredits"`
	ActualDebit         uint64              `json:"actualDebitMicrocredits"`
	ReissuedChange      uint64              `json:"reissuedChangeMicrocredits"`
	OutstandingResidual uint64              `json:"outstandingResidualMicrocredits"`
	ChangeSignatures    map[uint64][]string `json:"changeSignatures,omitempty"`
	CreatedAtUnix       int64               `json:"createdAtUnix"`
	SettledAtUnix       int64               `json:"settledAtUnix,omitempty"`
}

// BlindCreditLedger manages global serial uniqueness, bounded reservations, metered settlement,
// and blind change reissuance across all Tsotchkeverse services.
type BlindCreditLedger struct {
	mu           sync.Mutex
	dir          *DenominatedKeyDirectory
	spentSerials map[string]struct{}
	reservations map[string]*CreditReservation
	seq          uint64
	walPath      string
}

type blindCreditWALRecord struct {
	Kind        string             `json:"kind"` // "reserve" | "settle" | "abort"
	Serials     []string           `json:"serials,omitempty"`
	Reservation *CreditReservation `json:"reservation"`
}

func NewBlindCreditLedger(dir *DenominatedKeyDirectory) *BlindCreditLedger {
	return &BlindCreditLedger{
		dir:          dir,
		spentSerials: make(map[string]struct{}),
		reservations: make(map[string]*CreditReservation),
	}
}

// AttachWAL enables crash-safe append-only fsynced persistence for spent blind-credit serials
// and reservations so restarting qveil-zk-proxy or qveil-compute can NEVER replay spent notes.
func (l *BlindCreditLedger) AttachWAL(path string) error {
	if path == "" {
		return errors.New("wal path required")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var validEnd int64
	pos := 0
	for pos < len(raw) {
		nl := strings.IndexByte(string(raw[pos:]), '\n')
		var lineBytes []byte
		isLastLine := false
		if nl < 0 {
			lineBytes = raw[pos:]
			isLastLine = true
		} else {
			lineBytes = raw[pos : pos+nl]
		}
		trimmed := strings.TrimSpace(string(lineBytes))
		if trimmed != "" {
			var rec blindCreditWALRecord
			if err := json.Unmarshal([]byte(trimmed), &rec); err != nil {
				if isLastLine {
					// Power-loss / SIGKILL torn trailing write: truncate cleanly to last valid fsynced record!
					if trErr := os.Truncate(path, validEnd); trErr != nil {
						return fmt.Errorf("failed truncating torn WAL tail: %w", trErr)
					}
					break
				}
				return fmt.Errorf("corrupt interior blind-credit WAL entry: %w", err)
			}
			for _, gs := range rec.Serials {
				l.spentSerials[gs] = struct{}{}
			}
			if rec.Reservation != nil && rec.Reservation.ID != "" {
				cp := *rec.Reservation
				l.reservations[cp.ID] = &cp
				l.seq++
			}
		}
		if isLastLine {
			validEnd = int64(len(raw))
			break
		}
		pos += nl + 1
		validEnd = int64(pos)
	}
	l.walPath = path
	return nil
}

func (l *BlindCreditLedger) appendWALLocked(rec blindCreditWALRecord) error {
	if l.walPath == "" {
		return nil
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(raw, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// Reserve atomically verifies all tendered blind notes against their denomination-specific keys,
// checks global serial uniqueness across all services, burns the serials, and opens a reservation.
func (l *BlindCreditLedger) Reserve(service string, notes []*DenominatedNote, minRequired uint64) (*CreditReservation, error) {
	if len(notes) == 0 {
		return nil, errors.New("at least one denominated blind note required")
	}
	if service == "" {
		return nil, errors.New("service name required")
	}

	// Phase 1: Verify cryptographic validity & compute canonical serials before locking
	serials := make([]string, 0, len(notes))
	seenInBatch := make(map[string]struct{}, len(notes))
	var tendered uint64
	for i, n := range notes {
		if n == nil || n.Voucher == nil {
			return nil, fmt.Errorf("note %d is nil", i)
		}
		ver, ok := l.dir.Verifiers[n.Denomination]
		if !ok {
			return nil, fmt.Errorf("unsupported denomination %d", n.Denomination)
		}
		serial, err := ver.VerifySignatureOnly(n.Voucher)
		if err != nil {
			return nil, fmt.Errorf("note %d invalid for denomination %d: %w", i, n.Denomination, err)
		}
		// Bind serial with denomination domain so serials are globally unique across keys
		sh := sha3.Sum256([]byte(fmt.Sprintf("bc-serial-v1:%d:%s", n.Denomination, serial)))
		globalSerial := hex.EncodeToString(sh[:])
		if _, dup := seenInBatch[globalSerial]; dup {
			return nil, errors.New("duplicate blind note serial in reservation batch")
		}
		seenInBatch[globalSerial] = struct{}{}
		serials = append(serials, globalSerial)
		if tendered+n.Denomination < tendered {
			return nil, errors.New("tendered value overflow")
		}
		tendered += n.Denomination
	}
	if tendered < minRequired {
		return nil, fmt.Errorf("tendered %d microcredits < minimum required %d", tendered, minRequired)
	}

	// Phase 2: Atomic serial check + burn + reservation creation
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, gs := range serials {
		if _, used := l.spentSerials[gs]; used {
			return nil, errors.New("FAIL-CLOSED: blind credit note already spent (double-spend blocked)")
		}
	}
	l.seq++
	resID := fmt.Sprintf("res-%d-%d", time.Now().UnixNano(), l.seq)
	res := &CreditReservation{
		ID:                  resID,
		Service:             service,
		State:               ReservationOpen,
		Tendered:            tendered,
		OutstandingResidual: tendered,
		CreatedAtUnix:       time.Now().Unix(),
	}
	if err := l.appendWALLocked(blindCreditWALRecord{
		Kind:        "reserve",
		Serials:     serials,
		Reservation: res,
	}); err != nil {
		return nil, fmt.Errorf("FAIL-CLOSED: blind-credit WAL write failed: %w", err)
	}
	for _, gs := range serials {
		l.spentSerials[gs] = struct{}{}
	}
	l.reservations[resID] = res
	cp := *res
	return &cp, nil
}

// Settle finalizes a reservation with `actualDebit` (<= Tendered) and blind-signs any blinded
// change requests matching the canonical change decomposition.
// Idempotent: calling Settle again on an already-settled reservation returns the identical receipt!
func (l *BlindCreditLedger) Settle(reservationID string, actualDebit uint64, blindedChange map[uint64][][]byte) (*CreditReservation, error) {
	l.mu.Lock()
	res, ok := l.reservations[reservationID]
	if !ok {
		l.mu.Unlock()
		return nil, errors.New("unknown reservationId")
	}
	if res.State == ReservationSettled || res.State == ReservationAborted {
		cp := *res
		l.mu.Unlock()
		return &cp, nil
	}
	if actualDebit > res.Tendered {
		l.mu.Unlock()
		return nil, fmt.Errorf("actualDebit %d exceeds tendered reservation %d", actualDebit, res.Tendered)
	}
	changeDue := res.Tendered - actualDebit
	l.mu.Unlock()

	// Blind-sign requested change notes (bounded strictly by changeDue) outside lock
	reissued := uint64(0)
	changeSigs := make(map[uint64][]string)
	for _, denom := range StandardDenominations {
		reqs := blindedChange[denom]
		if len(reqs) == 0 {
			continue
		}
		iss, ok := l.dir.Issuers[denom]
		if !ok {
			return nil, fmt.Errorf("unknown change denomination %d", denom)
		}
		for _, blinded := range reqs {
			if reissued+denom > changeDue {
				return nil, fmt.Errorf("requested blind change exceeds changeDue (%d)", changeDue)
			}
			sig, err := iss.BlindSign(blinded)
			if err != nil {
				return nil, fmt.Errorf("blind change sign failed: %w", err)
			}
			changeSigs[denom] = append(changeSigs[denom], base64.StdEncoding.EncodeToString(sig))
			reissued += denom
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if res.State != ReservationOpen {
		cp := *res
		return &cp, nil
	}
	residual := changeDue - reissued
	// Enforce strict value-conservation invariant before committing
	if actualDebit+reissued+residual != res.Tendered {
		return nil, errors.New("INTERNAL INVARIANT VIOLATION: value conservation failed")
	}
	res.State = ReservationSettled
	res.ActualDebit = actualDebit
	res.ReissuedChange = reissued
	res.OutstandingResidual = residual
	res.ChangeSignatures = changeSigs
	res.SettledAtUnix = time.Now().Unix()
	_ = l.appendWALLocked(blindCreditWALRecord{
		Kind:        "settle",
		Reservation: res,
	})
	cp := *res
	return &cp, nil
}

// AbortAndRefund settles a failed/disconnected execution with 0 debit, returning 100% as change!
func (l *BlindCreditLedger) AbortAndRefund(reservationID string, blindedChange map[uint64][][]byte) (*CreditReservation, error) {
	res, err := l.Settle(reservationID, 0, blindedChange)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	if r, ok := l.reservations[reservationID]; ok && r.ActualDebit == 0 {
		r.State = ReservationAborted
		res.State = ReservationAborted
		_ = l.appendWALLocked(blindCreditWALRecord{
			Kind:        "abort",
			Reservation: r,
		})
	}
	l.mu.Unlock()
	return res, nil
}

// AuditValueConservation verifies Tendered == ActualDebit + ReissuedChange + OutstandingResidual
// across every single reservation in the ledger.
func (l *BlindCreditLedger) AuditValueConservation() (totalTendered, totalDebit, totalReissued, totalResidual uint64, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, r := range l.reservations {
		if r.ActualDebit+r.ReissuedChange+r.OutstandingResidual != r.Tendered {
			return 0, 0, 0, 0, fmt.Errorf("reservation %s violated conservation: %d != %d+%d+%d",
				id, r.Tendered, r.ActualDebit, r.ReissuedChange, r.OutstandingResidual)
		}
		totalTendered += r.Tendered
		totalDebit += r.ActualDebit
		totalReissued += r.ReissuedChange
		totalResidual += r.OutstandingResidual
	}
	return totalTendered, totalDebit, totalReissued, totalResidual, nil
}
