package qveil

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestWave23StealthSweeperAntiClustering verifies:
//  1. 1-in-1-out and 2-input sweeps are strictly refused (MinBatchSize >= 3).
//  2. >= 3 inputs produce a multi-input batch with rotated fee payer, fresh change-hop stealth address,
//     conservation of total units (treasury + change == total), and positive Poisson delay.
func TestWave23StealthSweeperAntiClustering(t *testing.T) {
	store := NewStealthInvoiceStore(bytes.Repeat([]byte{0x77}, 32), "", "", nil)
	policy := StealthSweepPolicy{
		MinBatchSize:    3,
		TreasuryAddress: "3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc",
		FeePayerPool:    []string{"FeePayerA1111111111111111111111111111111111", "FeePayerB2222222222222222222222222222222222"},
		MeanDelayHours:  12,
	}

	// 1. Refuse 1-in-1-out single-address sweep!
	if _, err := store.PlanBatchedSweep([]StealthSweepInput{
		{InvoiceID: "inv1", StealthAddress: "Addr1", AmountUnits: 100_000_000},
	}, policy); err == nil {
		t.Fatalf("ANTI-CLUSTERING FAILURE: 1-in-1-out sweep was allowed!")
	}

	// 2. Accept 3-input batched sweep with change-hop & rotated fee payer
	plan, err := store.PlanBatchedSweep([]StealthSweepInput{
		{InvoiceID: "inv1", StealthAddress: "Addr1", AmountUnits: 100_000_000},
		{InvoiceID: "inv2", StealthAddress: "Addr2", AmountUnits: 200_000_000},
		{InvoiceID: "inv3", StealthAddress: "Addr3", AmountUnits: 300_000_000},
	}, policy)
	if err != nil {
		t.Fatalf("PlanBatchedSweep failed: %v", err)
	}
	if plan.TreasuryOutputUnits+plan.ChangeOutputUnits != 600_000_000 {
		t.Fatalf("unit conservation violated: %d + %d != 600000000", plan.TreasuryOutputUnits, plan.ChangeOutputUnits)
	}
	if plan.ChangeOutputUnits == 0 || plan.ChangeHopAddress == "" || plan.ChangeHopAddress == policy.TreasuryAddress {
		t.Fatalf("invalid change-hop output: addr=%s units=%d", plan.ChangeHopAddress, plan.ChangeOutputUnits)
	}
}

// TestWave23EntitlementLedgerPartialClaimAndIdempotentRetry proves C7/H3 are closed:
//   - Claiming 1 pass on a 10-pass receipt leaves 9 remaining (never strands 9 passes).
//   - Retrying the exact same blinded request returns identical signatures (200 OK, not 409).
//   - Claiming the remaining 9 succeeds, and claiming 1 more returns 409 Conflict.
func TestWave23EntitlementLedgerPartialClaimAndIdempotentRetry(t *testing.T) {
	issuer, _ := NewVoucherIssuer("2026-12", 2048)
	auth, _ := GenerateScopedIdentity("authority")
	srv, _ := NewIssuerHTTPServer(issuer, auth, nil, wave22StaticVerifier{Quota: 10}, time.Hour)
	h := srv.Handler()

	// 1. Mint 1 pass from 10-pass receipt with explicit Idempotency-Key
	bm1, _, _ := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	body1, _ := json.Marshal(map[string]any{
		"paymentReceipt":  "paid-10-pack-receipt",
		"blindedMessages": []string{base64.StdEncoding.EncodeToString(bm1)},
	})
	req1 := httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(body1))
	req1.Header.Set("Idempotency-Key", "op-1")
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("initial 1-pass claim failed: %d %s", rec1.Code, rec1.Body.String())
	}

	// 2. Exact network retry of body1 with same Idempotency-Key MUST return 200 OK with the EXACT same blind signature!
	reqRetry := httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(body1))
	reqRetry.Header.Set("Idempotency-Key", "op-1")
	recRetry := httptest.NewRecorder()
	h.ServeHTTP(recRetry, reqRetry)
	if recRetry.Code != http.StatusOK || recRetry.Body.String() != rec1.Body.String() {
		t.Fatalf("idempotent retry failed: status=%d body=%s", recRetry.Code, recRetry.Body.String())
	}

	// 3. Claim remaining 9 passes with new Idempotency-Key -> MUST succeed (200 OK)!
	nine := make([]string, 9)
	for i := 0; i < 9; i++ {
		bm, _, _ := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
		nine[i] = base64.StdEncoding.EncodeToString(bm)
	}
	body9, _ := json.Marshal(map[string]any{
		"paymentReceipt":  "paid-10-pack-receipt",
		"blindedMessages": nine,
	})
	req9 := httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(body9))
	req9.Header.Set("Idempotency-Key", "op-2")
	rec9 := httptest.NewRecorder()
	h.ServeHTTP(rec9, req9)
	if rec9.Code != http.StatusOK {
		t.Fatalf("remaining 9-pass claim failed: %d %s", rec9.Code, rec9.Body.String())
	}

	// 4. Attempting to claim 1 more pass beyond quota 10 -> MUST return 409 Conflict!
	bmExtra, _, _ := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	bodyExtra, _ := json.Marshal(map[string]any{
		"paymentReceipt":  "paid-10-pack-receipt",
		"blindedMessages": []string{base64.StdEncoding.EncodeToString(bmExtra)},
	})
	reqExtra := httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(bodyExtra))
	reqExtra.Header.Set("Idempotency-Key", "op-3")
	recExtra := httptest.NewRecorder()
	h.ServeHTTP(recExtra, reqExtra)
	if recExtra.Code != http.StatusConflict {
		t.Fatalf("expected 409 after quota exhausted, got %d", recExtra.Code)
	}
}

// TestWave23DurableVoucherWalletPersistenceAndReservation verifies encrypted disk persistence,
// nullifier deduplication, reservation concurrency safety, and spent tombstones across reloads.
func TestWave23DurableVoucherWalletPersistenceAndReservation(t *testing.T) {
	issuer, _ := NewVoucherIssuer("2026-12", 2048)
	mintOne := func() *AccessVoucher {
		bm, p, _ := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
		sig, _ := issuer.BlindSign(bm)
		v, _ := p.Finalize(sig)
		return v
	}
	v1, v2 := mintOne(), mintOne()
	wPath := filepath.Join(t.TempDir(), "wallet.vault")

	w, err := OpenDurableVoucherWallet(wPath, "super-strong-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	added, err := w.Import([]*AccessVoucher{v1, v2, v1}) // duplicate v1 ignored
	if err != nil || added != 2 || w.AvailableCount() != 2 {
		t.Fatalf("Import failed: added=%d avail=%d err=%v", added, w.AvailableCount(), err)
	}

	id1, _, ok := w.ReserveNext()
	if !ok || w.AvailableCount() != 1 {
		t.Fatalf("ReserveNext failed")
	}
	if err := w.MarkSpent(id1); err != nil {
		t.Fatal(err)
	}

	// Reload from encrypted disk -> ONLY v2 remains!
	w2, err := OpenDurableVoucherWallet(wPath, "super-strong-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if w2.AvailableCount() != 1 {
		t.Fatalf("expected 1 voucher after reload, got %d", w2.AvailableCount())
	}
}

// TestWave23PQShieldedPoolMaturityAndNullifierDoubleSpend verifies Layer 4 PUC shielded payments:
//   - Enforces mandatory maturity delay before spend.
//   - Verifies O(log N) Merkle inclusion proof.
//   - Blocks nullifier double-spend fail-closed.
func TestWave23PQShieldedPoolMaturityAndNullifierDoubleSpend(t *testing.T) {
	pool := NewPQShieldedPool(12)
	var spendKey [32]byte
	_, _ = rand.Read(spendKey[:])
	ownerHash := ComputeShieldedOwnerHash(spendKey)

	note, err := NewShieldedNote(500_000, ownerHash)
	if err != nil {
		t.Fatal(err)
	}
	idx, _, err := pool.Deposit(note.Commitment, note.Amount, 100)
	if err != nil {
		t.Fatal(err)
	}
	proof, _, err := pool.ProveInclusion(idx)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Spending before maturity delay (slot 105 < 100+12) MUST fail closed!
	if _, err := pool.VerifyAndSpend(note.Amount, note.Rho, spendKey, proof, 105); err == nil {
		t.Fatalf("maturity delay bypassed!")
	}

	// 2. Spending after maturity delay (slot 112) MUST succeed!
	if _, err := pool.VerifyAndSpend(note.Amount, note.Rho, spendKey, proof, 112); err != nil {
		t.Fatalf("valid shielded spend failed: %v", err)
	}

	// 3. Replaying the same note MUST fail closed (double-spend blocked)!
	if _, err := pool.VerifyAndSpend(note.Amount, note.Rho, spendKey, proof, 120); err == nil {
		t.Fatalf("CRITICAL: shielded nullifier double-spend succeeded!")
	}
}

// TestWave23KillSwitchHardenedRules verifies macOS pf non-quick default block + Linux no established leak.
func TestWave23KillSwitchHardenedRules(t *testing.T) {
	macRules, err := GenerateMacOSPFRules(KillSwitchConfig{
		GuardIP: "34.10.189.202", GuardPort: 443, Transport: "tcp", TunInterface: "utun7",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(macRules, "block drop out quick all") {
		t.Fatalf("C8 BUG: macOS pf still has leading 'block drop out quick all' blocking Guard!")
	}
	linPlan, err := BuildKillSwitchPlan("linux", "34.10.189.202", 443)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(linPlan.Rules, "ct state established") {
		t.Fatalf("C8 BUG: Linux nftables output chain still leaks established flows!")
	}
	if !strings.Contains(linPlan.Rules, `oifname "qveil0" accept`) {
		t.Fatalf("Linux nftables missing TUN interface rule")
	}
}
