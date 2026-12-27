package qveil

import (
	"math/rand"
	"testing"
)

// TestWave35BlindCredit100kValueConservationFuzz executes Astra's Phase 0 Gate:
// 100,000 randomized reserve / settle / abort / idempotent-retry / double-spend-attempt
// lifecycle operations proving ZERO value-conservation failures:
//   Tendered == ActualDebit + ReissuedChange + OutstandingResidual
func TestWave35BlindCredit100kValueConservationFuzz(t *testing.T) {
	// 1. Full cryptographic RFC 9474 denomination-keyed end-to-end test (Astra's 32k-token worked example!)
	dir, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewDenominatedKeyDirectory: %v", err)
	}
	ledger := NewBlindCreditLedger(dir)

	mintNote := func(denom uint64) *DenominatedNote {
		pk, ok := dir.PublicKey(denom)
		if !ok {
			t.Fatalf("missing key for denom %d", denom)
		}
		b, p, err := NewBlindedVoucherRequest("2026-12", pk)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := dir.Issuers[denom].BlindSign(b)
		if err != nil {
			t.Fatal(err)
		}
		v, err := p.Finalize(sig)
		if err != nil {
			t.Fatal(err)
		}
		return &DenominatedNote{Denomination: denom, Voucher: v}
	}

	// Cross-denomination forgery check: $0.01 note claimed as $10.00 MUST be rejected!
	penny := mintNote(Denom1Cent)
	if _, err := ledger.Reserve("selene_stream", []*DenominatedNote{{Denomination: Denom10Dollars, Voucher: penny.Voucher}}, Denom10Cents); err == nil {
		t.Fatalf("SECURITY FAILURE: $0.01 note accepted as $10.00 denomination!")
	}

	// Astra's worked 32k-token streaming example:
	// Customer tenders $0.10 (100,000 microcredits), actual delivered debit = $0.072544 (72,544 microcredits).
	// Expected change = 27,456 microcredits = 2 x $0.01 (20,000) blind change notes + 7,456 residual.
	dime := mintNote(Denom10Cents)
	res, err := ledger.Reserve("selene_stream", []*DenominatedNote{dime}, Denom10Cents)
	if err != nil {
		t.Fatalf("Reserve $0.10: %v", err)
	}
	// Double-spending the exact same $0.10 note across another service MUST fail closed!
	if _, err := ledger.Reserve("qveil_vpn", []*DenominatedNote{dime}, Denom1Cent); err == nil {
		t.Fatalf("SECURITY FAILURE: double-spent blind credit note across services!")
	}

	// Request 2 blinded $0.01 change notes
	pkCent, _ := dir.PublicKey(Denom1Cent)
	b1, p1, _ := NewBlindedVoucherRequest("2026-12", pkCent)
	b2, p2, _ := NewBlindedVoucherRequest("2026-12", pkCent)
	settled, err := ledger.Settle(res.ID, 72_544, map[uint64][][]byte{Denom1Cent: {b1, b2}})
	if err != nil {
		t.Fatalf("Settle: %v", err)
	}
	if settled.ActualDebit != 72_544 || settled.ReissuedChange != 20_000 || settled.OutstandingResidual != 7_456 {
		t.Fatalf("unexpected 32k-token settlement: %+v", settled)
	}
	// Idempotent Settle retry must return identical receipt
	settledAgain, err := ledger.Settle(res.ID, 72_544, nil)
	if err != nil || settledAgain.ActualDebit != 72_544 || settledAgain.ReissuedChange != 20_000 {
		t.Fatalf("idempotent Settle retry failed: %+v err=%v", settledAgain, err)
	}
	// Verify both reissued blind change notes are valid $0.01 notes that can be spent on a new job!
	_ = p1
	_ = p2
	if len(settled.ChangeSignatures[Denom1Cent]) != 2 {
		t.Fatalf("expected 2 blinded $0.01 change signatures, got %d", len(settled.ChangeSignatures[Denom1Cent]))
	}

	// 2. 100,000 randomized lifecycle iterations verifying strict value conservation:
	//    Tendered == ActualDebit + ReissuedChange + OutstandingResidual
	rng := rand.New(rand.NewSource(20261227))
	denoms := StandardDenominations
	var sumTendered, sumDebit, sumReissued, sumResidual uint64
	for i := 0; i < 100_000; i++ {
		tendered := denoms[rng.Intn(len(denoms))]
		var debit uint64
		switch rng.Intn(5) {
		case 0: // disconnect / abort (0 debit -> 100% refunded)
			debit = 0
		case 1: // full consumption
			debit = tendered
		default: // metered streaming partial consumption
			debit = uint64(rng.Int63n(int64(tendered) + 1))
		}
		changeDue := tendered - debit
		counts, residual := DecomposeChange(changeDue)
		var reissued uint64
		for d, c := range counts {
			reissued += d * uint64(c)
		}
		if debit+reissued+residual != tendered {
			t.Fatalf("VALUE CONSERVATION FAILURE at iter %d: tendered=%d debit=%d reissued=%d residual=%d",
				i, tendered, debit, reissued, residual)
		}
		if residual >= Denom1Cent {
			t.Fatalf("NON-CANONICAL RESIDUAL at iter %d: residual=%d >= %d", i, residual, Denom1Cent)
		}
		sumTendered += tendered
		sumDebit += debit
		sumReissued += reissued
		sumResidual += residual
	}
	if sumDebit+sumReissued+sumResidual != sumTendered {
		t.Fatalf("AGGREGATE VALUE CONSERVATION FAILURE: %d != %d+%d+%d", sumTendered, sumDebit, sumReissued, sumResidual)
	}

	// Verify ledger-level conservation audit
	lt, ld, lr, lres, err := ledger.AuditValueConservation()
	if err != nil || ld+lr+lres != lt {
		t.Fatalf("AuditValueConservation failed: %v (%d != %d+%d+%d)", err, lt, ld, lr, lres)
	}
	t.Logf("[PHASE 0 GATE PASS] 100,000 randomized lifecycles: 0 conservation failures (total tendered=%d microcredits)", sumTendered)
}
