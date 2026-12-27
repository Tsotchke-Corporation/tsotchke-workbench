package qveil

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"testing"
)

// TestPhase0BlindCredit100kValueConservationGate executes the Master Plan Phase 0 hard gate:
// 100,000 randomized reserve / partial-debit / disconnect-abort / change-decomposition
// lifecycles verifying ZERO value-conservation failures (Tendered == ActualDebit +
// ReissuedChange + OutstandingResidual), plus crash-restart WAL replay protection!
func TestPhase0BlindCredit100kValueConservationGate(t *testing.T) {
	dir, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewDenominatedKeyDirectory: %v", err)
	}
	ledger := NewBlindCreditLedger(dir)
	rng := rand.New(rand.NewSource(20261227))

	const totalTrials = 100_000
	var expectedTendered, expectedDebit, expectedReissued, expectedResidual uint64

	// Drive 100,000 randomized reservation + settlement / disconnect-abort lifecycles
	// directly through the ledger state machine (bypassing 100k redundant 2048-bit RSA
	// signs while verifying cryptographic RSA blind-note reserve+WAL+replay below).
	for i := 0; i < totalTrials; i++ {
		denom := StandardDenominations[rng.Intn(len(StandardDenominations))]
		count := uint64(1 + rng.Intn(3))
		tendered := denom * count
		resID := fmt.Sprintf("sim-res-%d", i)

		ledger.mu.Lock()
		ledger.reservations[resID] = &CreditReservation{
			ID:                  resID,
			Service:             "selene_private_sse",
			State:               ReservationOpen,
			Tendered:            tendered,
			OutstandingResidual: tendered,
		}
		ledger.mu.Unlock()

		var res *CreditReservation
		mode := rng.Intn(4)
		switch mode {
		case 0:
			// Full disconnect / upstream error -> 0 debit, 100% abort refund
			res, err = ledger.AbortAndRefund(resID, nil)
		case 1:
			// Exact full spend -> 0 change
			res, err = ledger.Settle(resID, tendered, nil)
		case 2:
			// Random partial metered debit (streaming tokens cut off mid-stream)
			debit := uint64(rng.Int63n(int64(tendered) + 1))
			res, err = ledger.Settle(resID, debit, nil)
		case 3:
			// Duplicate / idempotent retry of settlement (must return identical receipt!)
			debit := uint64(rng.Int63n(int64(tendered) + 1))
			first, err1 := ledger.Settle(resID, debit, nil)
			if err1 != nil {
				t.Fatalf("trial %d first settle failed: %v", i, err1)
			}
			res, err = ledger.Settle(resID, 0, nil)
			if err != nil || res.ActualDebit != first.ActualDebit || res.OutstandingResidual != first.OutstandingResidual {
				t.Fatalf("trial %d idempotent settle drifted: first=%+v second=%+v err=%v", i, first, res, err)
			}
		}
		if err != nil {
			t.Fatalf("trial %d failed: %v", i, err)
		}
		if res.ActualDebit+res.ReissuedChange+res.OutstandingResidual != res.Tendered {
			t.Fatalf("trial %d conservation violation: %d != %d+%d+%d",
				i, res.Tendered, res.ActualDebit, res.ReissuedChange, res.OutstandingResidual)
		}
		expectedTendered += res.Tendered
		expectedDebit += res.ActualDebit
		expectedReissued += res.ReissuedChange
		expectedResidual += res.OutstandingResidual
	}

	totT, totD, totC, totR, err := ledger.AuditValueConservation()
	if err != nil {
		t.Fatalf("AuditValueConservation failed across 100k trials: %v", err)
	}
	if totT != expectedTendered || totD != expectedDebit || totC != expectedReissued || totR != expectedResidual {
		t.Fatalf("aggregate ledger mismatch: got (%d,%d,%d,%d) want (%d,%d,%d,%d)",
			totT, totD, totC, totR, expectedTendered, expectedDebit, expectedReissued, expectedResidual)
	}
	if totD+totC+totR != totT {
		t.Fatalf("global conservation broken: %d != %d+%d+%d", totT, totD, totC, totR)
	}

	// Cryptographic RSA blind-note + fsynced WAL crash-restart double-spend gate
	walPath := filepath.Join(t.TempDir(), "blind_credits.wal")
	walLedger1 := NewBlindCreditLedger(dir)
	if err := walLedger1.AttachWAL(walPath); err != nil {
		t.Fatalf("AttachWAL 1: %v", err)
	}
	bReq, pend, err := NewBlindedVoucherRequest("2026-12", dir.Issuers[Denom1Dollar].PublicKey())
	if err != nil {
		t.Fatalf("NewBlindedVoucherRequest: %v", err)
	}
	bSig, err := dir.Issuers[Denom1Dollar].BlindSign(bReq)
	if err != nil {
		t.Fatalf("BlindSign: %v", err)
	}
	vNote, err := pend.Finalize(bSig)
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	note := &DenominatedNote{Denomination: Denom1Dollar, Voucher: vNote}
	r1, err := walLedger1.Reserve("qveil_zk_proxy", []*DenominatedNote{note}, Denom10Cents)
	if err != nil {
		t.Fatalf("Reserve 1: %v", err)
	}
	// Blind change request for 6 x $0.10 after $0.40 debit
	blindedChange := map[uint64][][]byte{}
	for k := 0; k < 6; k++ {
		b, _, err := NewBlindedVoucherRequest("2026-12", dir.Issuers[Denom10Cents].PublicKey())
		if err != nil {
			t.Fatalf("NewBlindedVoucherRequest: %v", err)
		}
		blindedChange[Denom10Cents] = append(blindedChange[Denom10Cents], b)
	}
	settled, err := walLedger1.Settle(r1.ID, 400_000, blindedChange)
	if err != nil {
		t.Fatalf("Settle with blind change: %v", err)
	}
	if settled.ActualDebit != 400_000 || settled.ReissuedChange != 600_000 || settled.OutstandingResidual != 0 {
		t.Fatalf("unexpected settlement: %+v", settled)
	}

	// Simulate full process crash & restart on same WAL -> replaying the $1.00 note MUST FAIL CLOSED!
	walLedger2 := NewBlindCreditLedger(dir)
	if err := walLedger2.AttachWAL(walPath); err != nil {
		t.Fatalf("AttachWAL 2: %v", err)
	}
	if _, err := walLedger2.Reserve("qveil_zk_proxy", []*DenominatedNote{note}, Denom10Cents); err == nil {
		t.Fatalf("CRITICAL: spent $1.00 blind credit note was replayed after WAL restart!")
	}
	if _, _, _, _, err := walLedger2.AuditValueConservation(); err != nil {
		t.Fatalf("post-restart AuditValueConservation failed: %v", err)
	}
}
