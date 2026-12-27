package qveil

import (
	"bytes"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWave50LiveMothraBlindCreditInference proves the FULL monetized Private Selene
// pipeline with ZERO mocks against a live local Mothra OpenAI-compatible lane
// (e.g., LIVE_MOTHRA_URL=http://127.0.0.1:8000 serving qwen3.8-flash-next):
//   DesktopController (/api/credits/zk-chat)
//     -> DurableBlindCreditWallet ($1.00 note + blinded change requests)
//     -> ZKInferenceProxy (BlindCreditLedger + crash-safe fsync WAL)
//     -> LIVE Mothra Neural Network (/v1/chat/completions streaming SSE)
//     -> Exact per-token microcredit debit + RFC 9474 blind-change return
//     -> Strict AuditValueConservation() check!
func TestWave50LiveMothraBlindCreditInference(t *testing.T) {
	liveURL := strings.TrimSpace(os.Getenv("LIVE_MOTHRA_URL"))
	if liveURL == "" {
		t.Skip("set LIVE_MOTHRA_URL=http://127.0.0.1:8000 to run live Mothra Private Selene E2E proof")
	}
	model := strings.TrimSpace(os.Getenv("LIVE_MOTHRA_MODEL"))
	if model == "" {
		model = "qwen3.8-flash-next"
	}

	tmpDir := t.TempDir()
	epoch := "2026-12"
	dir, err := NewDenominatedKeyDirectory(epoch, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ledger := NewBlindCreditLedger(dir)
	if err := ledger.AttachWAL(filepath.Join(tmpDir, "live_selene_credits.wal")); err != nil {
		t.Fatal(err)
	}

	vv, err := NewVoucherVerifier(epoch, dir.Issuers[Denom1Dollar].PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := NewZKInferenceProxy(liveURL, vv)
	if err != nil {
		t.Fatal(err)
	}
	proxy.CreditLedger = ledger
	proxy.MicrocreditsPerToken = 2500 // $0.0025 per generated SSE chunk/token
	proxySrv := httptest.NewServer(proxy.Handler())
	defer proxySrv.Close()

	// Mint a real $1.00 RFC 9474 blind credit note into DurableBlindCreditWallet
	pk1, _ := dir.PublicKey(Denom1Dollar)
	blinded, pend, err := NewBlindedVoucherRequest(epoch, pk1)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := dir.Issuers[Denom1Dollar].BlindSign(blinded)
	if err != nil {
		t.Fatal(err)
	}
	voucher, err := pend.Finalize(sig)
	if err != nil {
		t.Fatal(err)
	}

	wallet, err := OpenDurableBlindCreditWallet(filepath.Join(tmpDir, "desktop_wallet.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wallet.ImportNotes([]*DenominatedNote{{Denomination: Denom1Dollar, Voucher: voucher}}); err != nil {
		t.Fatal(err)
	}

	ctrl := NewDesktopController()
	defer ctrl.Close()
	ctrl.AttachCreditWallet(wallet, map[uint64]*rsa.PublicKey{
		Denom10Dollars: dir.Issuers[Denom10Dollars].PublicKey(),
		Denom1Dollar:   dir.Issuers[Denom1Dollar].PublicKey(),
		Denom10Cents:   dir.Issuers[Denom10Cents].PublicKey(),
		Denom1Cent:     dir.Issuers[Denom1Cent].PublicKey(),
	})
	h := ctrl.Handler()

	reqBody, _ := json.Marshal(map[string]any{
		"proxyUrl":        proxySrv.URL,
		"epoch":           epoch,
		"minMicrocredits": Denom10Cents,
		"body": map[string]any{
			"model":      model,
			"stream":     true,
			"max_tokens": 24,
			"messages": []map[string]string{
				{"role": "user", "content": "Reply with exactly five words confirming Private Selene is online."},
			},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/credits/zk-chat", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-QVeil-Token", ctrl.AuthToken())
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK {
		t.Fatalf("live Mothra zk-chat failed: HTTP %d: %s", rw.Code, rw.Body.String())
	}

	var out struct {
		Chunks                     []string           `json:"chunks"`
		Settlement                 *CreditReservation `json:"settlement"`
		CreditedChangeMicrocredits uint64             `json:"creditedChangeMicrocredits"`
		BalanceMicrocredits        uint64             `json:"balanceMicrocredits"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Chunks) == 0 || out.Settlement == nil {
		t.Fatalf("expected live streaming chunks and settlement, got chunks=%d settlement=%+v", len(out.Chunks), out.Settlement)
	}
	var reply strings.Builder
	for _, raw := range out.Chunks {
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(raw), &chunk) == nil && len(chunk.Choices) > 0 {
			reply.WriteString(chunk.Choices[0].Delta.Content)
		}
	}
	totT, totD, totR, totRes, err := ledger.AuditValueConservation()
	if err != nil {
		t.Fatalf("value conservation audit failed: %v", err)
	}
	t.Logf("LIVE MOTHRA (%s) PRIVATE SELENE REPLY: %q", model, strings.TrimSpace(reply.String()))
	t.Logf("SETTLED: chunks=%d tendered=%duC debit=%duC change_returned=%duC residual=%duC new_wallet_balance=%duC",
		len(out.Chunks), totT, totD, totR, totRes, out.BalanceMicrocredits)
	if out.CreditedChangeMicrocredits == 0 || out.BalanceMicrocredits != out.CreditedChangeMicrocredits {
		t.Fatalf("expected blind change return into wallet, got credited=%d balance=%d", out.CreditedChangeMicrocredits, out.BalanceMicrocredits)
	}
}
