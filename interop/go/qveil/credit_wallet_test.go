package qveil

import (
	"crypto/rsa"
	"path/filepath"
	"testing"
)

// TestUniversalBlindCreditWalletEndToEnd proves ONE $1.00 blind note in
// DurableBlindCreditWallet pays for two different services (Private Selene SSE
// $0.40 + qveil-compute lease $0.30) with automatic blind-change unblinding,
// crash-restart persistence, and spent-backup tombstone rejection!
func TestUniversalBlindCreditWalletEndToEnd(t *testing.T) {
	dir, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewDenominatedKeyDirectory: %v", err)
	}
	ledger := NewBlindCreditLedger(dir)
	walPath := filepath.Join(t.TempDir(), "server_credits.wal")
	if err := ledger.AttachWAL(walPath); err != nil {
		t.Fatalf("AttachWAL: %v", err)
	}

	pubKeys := make(map[uint64]*rsa.PublicKey)
	for denom, iss := range dir.Issuers {
		pubKeys[denom] = iss.PublicKey()
	}

	// Mint 1 x $1.00 blind credit note
	bReq, pend, err := NewBlindedVoucherRequest("2026-12", pubKeys[Denom1Dollar])
	if err != nil {
		t.Fatalf("NewBlindedVoucherRequest: %v", err)
	}
	bSig, err := dir.Issuers[Denom1Dollar].BlindSign(bReq)
	if err != nil {
		t.Fatalf("BlindSign: %v", err)
	}
	v1, err := pend.Finalize(bSig)
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	origNote := &DenominatedNote{Denomination: Denom1Dollar, Voucher: v1}

	wPath := filepath.Join(t.TempDir(), "client_credits.json")
	wallet, err := OpenDurableBlindCreditWallet(wPath)
	if err != nil {
		t.Fatalf("OpenDurableBlindCreditWallet: %v", err)
	}
	if added, err := wallet.ImportNotes([]*DenominatedNote{origNote}); err != nil || added != 1 {
		t.Fatalf("ImportNotes: added=%d err=%v", added, err)
	}
	if wallet.BalanceMicrocredits() != Denom1Dollar {
		t.Fatalf("expected $1.00, got %d", wallet.BalanceMicrocredits())
	}

	// Spend #1: Private Selene SSE streaming ($0.40 actual debit -> 6 x $0.10 blind change)
	spend1, err := wallet.PrepareSpend(400_000, "2026-12", pubKeys)
	if err != nil {
		t.Fatalf("PrepareSpend 1: %v", err)
	}
	res1, err := ledger.Reserve("selene_private_sse", spend1.Notes, 400_000)
	if err != nil {
		t.Fatalf("Reserve 1: %v", err)
	}
	settled1, err := ledger.Settle(res1.ID, 400_000, spend1.BlindedChange)
	if err != nil {
		t.Fatalf("Settle 1: %v", err)
	}
	credited1, err := wallet.FinalizeChange(settled1.ChangeSignatures, spend1.PendingChange)
	if err != nil || credited1 != 600_000 {
		t.Fatalf("FinalizeChange 1: credited=%d err=%v", credited1, err)
	}
	if wallet.BalanceMicrocredits() != 600_000 {
		t.Fatalf("expected $0.60 after spend 1, got %d", wallet.BalanceMicrocredits())
	}

	// Spend #2: qveil-compute lease ($0.30 actual debit using 3 x $0.10 change notes!)
	spend2, err := wallet.PrepareSpend(300_000, "2026-12", pubKeys)
	if err != nil {
		t.Fatalf("PrepareSpend 2: %v", err)
	}
	res2, err := ledger.Reserve("qveil_compute", spend2.Notes, 300_000)
	if err != nil {
		t.Fatalf("Reserve 2: %v", err)
	}
	settled2, err := ledger.Settle(res2.ID, 300_000, spend2.BlindedChange)
	if err != nil {
		t.Fatalf("Settle 2: %v", err)
	}
	if _, err := wallet.FinalizeChange(settled2.ChangeSignatures, spend2.PendingChange); err != nil {
		t.Fatalf("FinalizeChange 2: %v", err)
	}
	if wallet.BalanceMicrocredits() != 300_000 {
		t.Fatalf("expected $0.30 after spend 2, got %d", wallet.BalanceMicrocredits())
	}

	// Restart wallet from disk & attempt to re-import the original $1.00 backup note -> MUST NOT resurrect!
	wallet2, err := OpenDurableBlindCreditWallet(wPath)
	if err != nil {
		t.Fatalf("reopen wallet: %v", err)
	}
	if wallet2.BalanceMicrocredits() != 300_000 {
		t.Fatalf("reopened wallet balance drifted: got %d want 300000", wallet2.BalanceMicrocredits())
	}
	if resurrected, err := wallet2.ImportNotes([]*DenominatedNote{origNote}); err != nil || resurrected != 0 {
		t.Fatalf("CRITICAL: spent $1.00 backup note resurrected: count=%d err=%v", resurrected, err)
	}
}
