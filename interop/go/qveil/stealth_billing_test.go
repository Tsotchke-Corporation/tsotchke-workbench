package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestStealthInvoiceOnChainPrivacyAndAntiFrontRun verifies the complete one-time Solana stealth
// deposit flow:
//  1. Every invoice derives a unique, unlinkable Solana Base58 address (never equals public treasury).
//  2. Offline sweeper deterministically recovers the exact Ed25519 keypair for that stealth address.
//  3. Wrong claimSecret is strictly rejected (100% front-run proof, works from CEX/burners without signMessage).
//  4. Valid finalized tx to stealthAddress unlocks exact locked 30-day/1-year quota via /v1/vouchers/blind-sign.
//  5. Replaying the same tx is strictly rejected (409 Conflict).
func TestStealthInvoiceOnChainPrivacyAndAntiFrontRun(t *testing.T) {
	const publicTreasury = "3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc"
	const mint = "4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump"

	// Mock live DexScreener spot price = $0.10 ($6.75 discounted 30-day = 68 tokens = 68,000,000 units)
	oracleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"pairs": []map[string]any{
				{"priceUsd": "0.10", "liquidity": map[string]any{"usd": 250000.0}},
			},
		})
	}))
	defer oracleSrv.Close()

	oracle := NewTSOTCHKEPriceOracle(mint)
	oracle.EndpointURL = oracleSrv.URL

	var fundedAddr string
	txSig := "5StealthTxSigPrivateDeposit111111111111111111111111111111111111"
	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]any{
				"meta": map[string]any{
					"err":              nil,
					"preTokenBalances": []map[string]any{},
					"postTokenBalances": []map[string]any{
						{
							"mint":          mint,
							"owner":         fundedAddr,
							"uiTokenAmount": map[string]any{"amount": "68000000"},
						},
					},
				},
			},
		})
	}))
	defer rpcSrv.Close()

	masterSeed := bytes.Repeat([]byte{0x42}, 32)
	store := NewStealthInvoiceStore(masterSeed, rpcSrv.URL, mint, oracle)

	// 1. Create two stealth invoices -> MUST produce distinct, unlinkable addresses != publicTreasury
	var secret1, secret2 [32]byte
	_, _ = rand.Read(secret1[:])
	_, _ = rand.Read(secret2[:])
	inv1, err := store.CreateInvoice(context.Background(), "30day", ComputeStealthClaimCommit(secret1[:]))
	if err != nil {
		t.Fatalf("CreateInvoice 1 failed: %v", err)
	}
	inv2, err := store.CreateInvoice(context.Background(), "30day", ComputeStealthClaimCommit(secret2[:]))
	if err != nil {
		t.Fatalf("CreateInvoice 2 failed: %v", err)
	}
	if inv1.StealthAddress == publicTreasury || inv2.StealthAddress == publicTreasury {
		t.Fatalf("PRIVACY FAILURE: stealth address reused public treasury")
	}
	if inv1.StealthAddress == inv2.StealthAddress {
		t.Fatalf("PRIVACY FAILURE: two invoices got the same stealth address %s", inv1.StealthAddress)
	}
	if inv1.VoucherQuota != 30 || inv1.RequiredUnits != 68_000_000 {
		t.Fatalf("unexpected locked quote: quota=%d units=%d", inv1.VoucherQuota, inv1.RequiredUnits)
	}

	// 2. Deterministic offline sweeper key recovery matches published Base58 stealth address
	pub, _ := store.DeriveStealthKeypair(inv1.InvoiceID, inv1.ClaimCommitHex)
	if got := encodeBase58(pub); got != inv1.StealthAddress {
		t.Fatalf("offline key recovery mismatch: %s != %s", got, inv1.StealthAddress)
	}

	// 3. Wrong claimSecret MUST be rejected (anti-front-run)
	fundedAddr = inv1.StealthAddress
	wrongReceipt := "stealthclaim:" + inv1.InvoiceID + ":" + txSig + ":" + hex.EncodeToString(secret2[:])
	if _, _, err := store.VerifyPayment(context.Background(), wrongReceipt); err == nil {
		t.Fatalf("SECURITY FAILURE: wrong claimSecret was accepted!")
	}

	// 4. Full E2E HTTP flow via IssuerHTTPServer: /v1/billing/stealth-invoice + /v1/vouchers/blind-sign
	issuer, _ := NewVoucherIssuer("2026-12", 2048)
	auth, _ := GenerateScopedIdentity("authority")
	srv, _ := NewIssuerHTTPServer(issuer, auth, nil, store, time.Hour)
	srv.StealthInvoices = store
	h := srv.Handler()

	goodReceipt := "stealthclaim:" + inv1.InvoiceID + ":" + txSig + ":" + hex.EncodeToString(secret1[:])
	blinded, _, _ := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	body, _ := json.Marshal(map[string]any{
		"paymentReceipt":  goodReceipt,
		"blindedMessages": []string{base64.StdEncoding.EncodeToString(blinded)},
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("stealth blind-sign failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Attempting to over-mint past the stealth invoice quota (1 already claimed + 30 more > 30) MUST return 409 Conflict
	overMsgs := make([]string, 30)
	for i := range overMsgs {
		fb, _, _ := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
		overMsgs[i] = base64.StdEncoding.EncodeToString(fb)
	}
	overBody, _ := json.Marshal(map[string]any{
		"paymentReceipt":  goodReceipt,
		"blindedMessages": overMsgs,
	})
	recDup := httptest.NewRecorder()
	h.ServeHTTP(recDup, httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(overBody)))
	if recDup.Code != http.StatusConflict {
		t.Fatalf("expected 409 on over-mint replay of stealth tx, got %d", recDup.Code)
	}
}
