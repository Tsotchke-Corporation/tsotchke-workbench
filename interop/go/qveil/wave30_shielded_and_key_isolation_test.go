package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type wave30StubVerifier struct{}

func (wave30StubVerifier) VerifyPayment(_ context.Context, receipt string) (int, string, error) {
	switch receipt {
	case "paid:receipt-1":
		return 10, "solana:paid-receipt-1", nil
	case "paid:receipt-2":
		return 30, "solana:paid-receipt-2", nil
	case "pow:trial-1":
		return 3, "pow:2026-12:trial-1", nil
	default:
		return 0, "", errors.New("unknown receipt")
	}
}

func TestWave30ShieldedPoolJournalPersistenceAndHTTPFlow(t *testing.T) {
	tmpDir := t.TempDir()
	journalPath := filepath.Join(tmpDir, "puc-shielded-pool.jsonl")

	var slot atomic.Uint64
	slot.Store(1000)

	pool := NewPQShieldedPool(12)
	pool.SlotFunc = func() uint64 { return slot.Load() }
	if err := pool.AttachJournal(journalPath); err != nil {
		t.Fatalf("AttachJournal: %v", err)
	}

	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, wave30StubVerifier{}, time.Hour)
	if err != nil {
		t.Fatalf("NewIssuerHTTPServer: %v", err)
	}
	srv.ShieldedPool = pool
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Client creates a shielded note locally (secret spendKey + rho never leave client at deposit time)
	var spendKey [32]byte
	if _, err := io.ReadFull(rand.Reader, spendKey[:]); err != nil {
		t.Fatal(err)
	}
	ownerHash := ComputeShieldedOwnerHash(spendKey)
	note, err := NewShieldedNote(10, ownerHash)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Reject free PoW trial deposit into paid shielded pool
	powDepBody, _ := json.Marshal(shieldedDepositReq{
		PaymentReceipt: "pow:trial-1",
		CommitmentHex:  hex.EncodeToString(note.Commitment[:]),
	})
	resp, err := http.Post(ts.URL+"/v1/puc/shielded/deposit", "application/json", bytes.NewReader(powDepBody))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for PoW deposit into paid shielded pool, got %d", resp.StatusCode)
	}

	// 3. Deposit paid receipt into shielded pool
	depBody, _ := json.Marshal(shieldedDepositReq{
		PaymentReceipt: "paid:receipt-1",
		CommitmentHex:  hex.EncodeToString(note.Commitment[:]),
	})
	resp, err = http.Post(ts.URL+"/v1/puc/shielded/deposit", "application/json", bytes.NewReader(depBody))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("deposit failed (%d): %s", resp.StatusCode, string(b))
	}
	var depResp shieldedDepositResp
	if err := json.NewDecoder(resp.Body).Decode(&depResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if depResp.LeafIndex != 0 || depResp.Quota != 10 || depResp.MatureAtSlot != 1012 {
		t.Fatalf("unexpected deposit response: %+v", depResp)
	}

	// 4. Cross-endpoint double-spend: reusing paid:receipt-1 on /v1/vouchers/blind-sign MUST be blocked (409)
	blindedMsg, pendingVoucher, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	dupBody, _ := json.Marshal(blindSignReq{
		PaymentReceipt:  "paid:receipt-1",
		BlindedMessages: []string{base64.StdEncoding.EncodeToString(blindedMsg)},
	})
	resp, err = http.Post(ts.URL+"/v1/vouchers/blind-sign", "application/json", bytes.NewReader(dupBody))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("SECURITY FAILURE: receipt redeemed in shielded deposit was accepted again on /v1/vouchers/blind-sign (status=%d)", resp.StatusCode)
	}

	// 5. Fetch Merkle inclusion proof via HTTP
	resp, err = http.Get(fmt.Sprintf("%s/v1/puc/shielded/proof/%d", ts.URL, depResp.LeafIndex))
	if err != nil {
		t.Fatal(err)
	}
	var proofResp shieldedProofResp
	if err := json.NewDecoder(resp.Body).Decode(&proofResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if proofResp.MerkleRootHex != depResp.MerkleRootHex {
		t.Fatalf("proof root mismatch: %s vs %s", proofResp.MerkleRootHex, depResp.MerkleRootHex)
	}

	// 6. Premature spend BEFORE maturity delay (slot 1005 < 1012) MUST fail closed (409)
	slot.Store(1005)
	spendPayload, _ := json.Marshal(shieldedSpendReq{
		Amount:          10,
		RhoHex:          hex.EncodeToString(note.Rho[:]),
		SpendKeyHex:     hex.EncodeToString(spendKey[:]),
		Proof:           proofResp.Proof,
		BlindedMessages: []string{base64.StdEncoding.EncodeToString(blindedMsg)},
	})
	resp, err = http.Post(ts.URL+"/v1/puc/shielded/spend", "application/json", bytes.NewReader(spendPayload))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for premature shielded spend, got %d", resp.StatusCode)
	}

	// 7. Advance slot past maturity delay (1015 >= 1012) -> spend & atomically blind-sign paid voucher!
	slot.Store(1015)
	resp, err = http.Post(ts.URL+"/v1/puc/shielded/spend", "application/json", bytes.NewReader(spendPayload))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("mature shielded spend failed (%d): %s", resp.StatusCode, string(b))
	}
	var spendResp shieldedSpendResp
	if err := json.NewDecoder(resp.Body).Decode(&spendResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if spendResp.Tier != "paid_shielded" || len(spendResp.BlindSignatures) != 1 {
		t.Fatalf("unexpected spend response: %+v", spendResp)
	}
	rawSig, err := base64.StdEncoding.DecodeString(spendResp.BlindSignatures[0])
	if err != nil {
		t.Fatal(err)
	}
	voucher, err := pendingVoucher.Finalize(rawSig)
	if err != nil {
		t.Fatalf("Finalize voucher from shielded spend: %v", err)
	}
	if err := srv.VoucherVerifier.Redeem(voucher); err != nil {
		t.Fatalf("Redeem shielded voucher failed: %v", err)
	}

	// 8. Simulate server crash & restart from JSONL journal -> double-spend MUST still be blocked!
	reloaded := NewPQShieldedPool(12)
	reloaded.SlotFunc = func() uint64 { return 1020 }
	if err := reloaded.AttachJournal(journalPath); err != nil {
		t.Fatalf("reload AttachJournal: %v", err)
	}
	st := reloaded.Status()
	if st.NoteCount != 1 || st.SpentCount != 1 || st.MerkleRootHex != depResp.MerkleRootHex {
		t.Fatalf("reloaded shielded pool status mismatch: %+v", st)
	}
	if _, err := reloaded.VerifyAndSpend(10, note.Rho, spendKey, proofResp.Proof, 1020); err == nil {
		t.Fatalf("SECURITY FAILURE: spent shielded note was accepted after journal reload")
	}
}

func TestWave30TrialVsPaidRSAKeyIsolation(t *testing.T) {
	paidIssuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	trialIssuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewIssuerHTTPServer(paidIssuer, auth, nil, wave30StubVerifier{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv.TrialIssuer = trialIssuer
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Blind a voucher against TrialIssuer public key and redeem with pow:trial-1
	trialBlinded, trialPending, err := NewBlindedVoucherRequest("2026-12", trialIssuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(blindSignReq{
		PaymentReceipt:  "pow:trial-1",
		BlindedMessages: []string{base64.StdEncoding.EncodeToString(trialBlinded)},
	})
	resp, err := http.Post(ts.URL+"/v1/vouchers/blind-sign", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("trial blind-sign failed (%d): %s", resp.StatusCode, string(b))
	}
	var out blindSignResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	sigBytes, _ := base64.StdEncoding.DecodeString(out.BlindSignatures[0])
	trialVoucher, err := trialPending.Finalize(sigBytes)
	if err != nil {
		t.Fatalf("Finalize(trial): %v", err)
	}

	// Trial verifier MUST accept it
	trialVerifier, err := NewVoucherVerifier("2026-12", trialIssuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := trialVerifier.Redeem(trialVoucher); err != nil {
		t.Fatalf("trial verifier rejected valid trial voucher: %v", err)
	}
	// Paid-only verifier (e.g., GPU ZK-inference) MUST cryptographically reject the trial voucher!
	if err := srv.VoucherVerifier.Redeem(trialVoucher); err == nil {
		t.Fatalf("SECURITY FAILURE: paid-only verifier accepted a free PoW trial voucher!")
	}
}
