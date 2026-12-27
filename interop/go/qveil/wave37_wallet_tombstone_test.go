package qveil

import (
	"path/filepath"
	"testing"
)

// TestWave37WalletSpentTombstonesSurviveRestart verifies Eliot's note:
// after a restart, re-importing the original pass file MUST NOT resurrect passes
// that were already used/consumed.
func TestWave37WalletSpentTombstonesSurviveRestart(t *testing.T) {
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	vouchers := make([]*AccessVoucher, 3)
	for i := range vouchers {
		blinded, pend, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		sig, err := issuer.BlindSign(blinded)
		if err != nil {
			t.Fatal(err)
		}
		v, err := pend.Finalize(sig)
		if err != nil {
			t.Fatal(err)
		}
		vouchers[i] = v
	}

	walPath := filepath.Join(t.TempDir(), "wallet.enc.json")
	pass := "test-wallet-passphrase-37"

	// Boot 1: import 3 passes, consume pass #0
	w1, err := OpenDurableVoucherWallet(walPath, pass)
	if err != nil {
		t.Fatal(err)
	}
	added, err := w1.Import(vouchers)
	if err != nil || added != 3 {
		t.Fatalf("expected 3 added, got %d err=%v", added, err)
	}
	if err := w1.MarkConsumed(vouchers[0]); err != nil {
		t.Fatal(err)
	}
	if got := w1.AvailableCount(); got != 2 {
		t.Fatalf("expected 2 available after consuming 1, got %d", got)
	}

	// Boot 2 (after restart): reload wallet and re-import the ORIGINAL 3-pass file!
	w2, err := OpenDurableVoucherWallet(walPath, pass)
	if err != nil {
		t.Fatal(err)
	}
	if got := w2.AvailableCount(); got != 2 {
		t.Fatalf("expected 2 available after restart, got %d", got)
	}
	reAdded, err := w2.Import(vouchers)
	if err != nil {
		t.Fatal(err)
	}
	if reAdded != 0 {
		t.Fatalf("BUG: re-importing original pass file resurrected %d spent passes!", reAdded)
	}
	if got := w2.AvailableCount(); got != 2 {
		t.Fatalf("expected still 2 available after re-import, got %d", got)
	}
}
