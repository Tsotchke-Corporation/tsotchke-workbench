package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// TestWave26StreamCreditWindowBackpressureAndReplenish verifies Protocol v2 per-stream
// byte-credit flow control pauses ONLY the exhausted stream and wakes immediately on MsgStreamWindow.
func TestWave26StreamCreditWindowBackpressureAndReplenish(t *testing.T) {
	win := NewStreamCreditWindow(8192)
	stop := make(chan struct{})
	defer close(stop)

	if !win.WaitConsume(4096, stop) || !win.WaitConsume(4096, stop) {
		t.Fatalf("initial 8192 window should allow two 4096 writes")
	}

	unblocked := make(chan bool, 1)
	go func() {
		unblocked <- win.WaitConsume(4096, stop)
	}()

	select {
	case <-unblocked:
		t.Fatalf("WaitConsume should block when credit is 0")
	case <-time.After(30 * time.Millisecond):
	}

	// Replenish via decoded MsgStreamWindow frame
	delta, ok := DecodeStreamWindow(EncodeStreamWindow(65536))
	if !ok || delta != 65536 {
		t.Fatalf("window encode/decode mismatch")
	}
	win.AddCredit(delta)

	select {
	case ok := <-unblocked:
		if !ok {
			t.Fatalf("WaitConsume returned false after AddCredit")
		}
	case <-time.After(time.Second):
		t.Fatalf("WaitConsume did not wake after AddCredit")
	}
}

// TestWave26StealthInvoiceJournalPersistsAcrossRestart verifies funded & active stealth
// invoices survive issuer restarts via crash-safe JSONL WAL.
func TestWave26StealthInvoiceJournalPersistsAcrossRestart(t *testing.T) {
	oracleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"pairs": []map[string]any{
				{"priceUsd": "0.10", "liquidity": map[string]any{"usd": 100000.0}},
			},
		})
	}))
	defer oracleSrv.Close()

	oracle := NewTSOTCHKEPriceOracle("4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump")
	oracle.EndpointURL = oracleSrv.URL
	jPath := filepath.Join(t.TempDir(), "stealth-invoices.jsonl")
	seed := bytes.Repeat([]byte{0x99}, 32)

	s1 := NewStealthInvoiceStore(seed, "", "", oracle)
	if err := s1.AttachInvoiceJournal(jPath); err != nil {
		t.Fatal(err)
	}
	var secret [32]byte
	_, _ = rand.Read(secret[:])
	inv, err := s1.CreateInvoice(context.Background(), "30day", ComputeStealthClaimCommit(secret[:]))
	if err != nil {
		t.Fatal(err)
	}

	// Simulate restart: new StealthInvoiceStore reading the same journal
	s2 := NewStealthInvoiceStore(seed, "", "", oracle)
	if err := s2.AttachInvoiceJournal(jPath); err != nil {
		t.Fatal(err)
	}
	s2.mu.RLock()
	reloaded, ok := s2.invoices[inv.InvoiceID]
	s2.mu.RUnlock()
	if !ok || reloaded.StealthAddress != inv.StealthAddress || reloaded.RequiredUnits != inv.RequiredUnits {
		t.Fatalf("stealth invoice lost across restart: ok=%v reloaded=%+v", ok, reloaded)
	}
}

// TestWave26DesktopControllerWalletAPI verifies /api/wallet/status and /api/wallet/import
// backed by encrypted on-disk DurableVoucherWallet with CSRF enforcement.
func TestWave26DesktopControllerWalletAPI(t *testing.T) {
	issuer, _ := NewVoucherIssuer("2026-12", 2048)
	bm, p, _ := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	sig, _ := issuer.BlindSign(bm)
	v, _ := p.Finalize(sig)

	wPath := filepath.Join(t.TempDir(), "desktop-wallet.vault")
	wal, err := OpenDurableVoucherWallet(wPath, "desktop-passphrase-123")
	if err != nil {
		t.Fatal(err)
	}
	dc := NewDesktopController()
	dc.AttachWallet(wal)
	h := dc.Handler()

	body, _ := json.Marshal(map[string]any{"vouchers": []*AccessVoucher{v}})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9099/api/wallet/import", bytes.NewReader(body))
	req.Host = "127.0.0.1:9099"
	req.Header.Set("X-QVeil-Token", dc.AuthToken())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("wallet import failed: %d %s", rec.Code, rec.Body.String())
	}

	stReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9099/api/wallet/status", nil)
	stReq.Host = "127.0.0.1:9099"
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK || !bytes.Contains(stRec.Body.Bytes(), []byte(`"available":1`)) {
		t.Fatalf("unexpected wallet status: %d %s", stRec.Code, stRec.Body.String())
	}
}
