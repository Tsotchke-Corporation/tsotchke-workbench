package qveil

import (
	"bytes"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// TestWave42DesktopControllerBlindCreditWalletAndZKChat proves the full Phase 1
// Private Selene desktop flow end-to-end:
//   DesktopController (/api/credits/import -> /api/credits/zk-chat)
//   -> ZKInferenceProxy (256B SSE padding + BlindCreditLedger WAL)
//   -> Upstream SSE LLM (4 tokens @ $0.10/tok = $0.40)
//   -> Automatic blind-change unblinding (6 x $0.10) back into DurableBlindCreditWallet!
func TestWave42DesktopControllerBlindCreditWalletAndZKChat(t *testing.T) {
	dir, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewDenominatedKeyDirectory: %v", err)
	}
	ledger := NewBlindCreditLedger(dir)
	if err := ledger.AttachWAL(filepath.Join(t.TempDir(), "zk_credits.wal")); err != nil {
		t.Fatalf("AttachWAL: %v", err)
	}
	pubKeys := make(map[uint64]*rsa.PublicKey)
	for denom, iss := range dir.Issuers {
		pubKeys[denom] = iss.PublicKey()
	}

	// 1. Mock OpenAI-compatible SSE backend (emits 4 token chunks + [DONE])
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		tokens := []string{"Hello", " from", " Private", " Selene"}
		for _, tok := range tokens {
			fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":%q}}]}\n\n", tok)
			if flusher != nil {
				flusher.Flush()
			}
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer upstream.Close()

	// 2. Live ZKInferenceProxy metered at 100,000 uC ($0.10) per token
	vv, err := NewVoucherVerifier("2026-12", dir.Issuers[Denom1Dollar].PublicKey())
	if err != nil {
		t.Fatalf("NewVoucherVerifier: %v", err)
	}
	proxy, err := NewZKInferenceProxy(upstream.URL, vv)
	if err != nil {
		t.Fatalf("NewZKInferenceProxy: %v", err)
	}
	proxy.CreditLedger = ledger
	proxy.MicrocreditsPerToken = 100_000
	proxySrv := httptest.NewServer(proxy.Handler())
	defer proxySrv.Close()

	// 3. Live DesktopController with DurableBlindCreditWallet
	dc := NewDesktopController()
	defer dc.Close()
	cw, err := OpenDurableBlindCreditWallet(filepath.Join(t.TempDir(), "desktop_credits.json"))
	if err != nil {
		t.Fatalf("OpenDurableBlindCreditWallet: %v", err)
	}
	dc.AttachCreditWallet(cw, pubKeys)
	dcSrv := httptest.NewServer(dc.Handler())
	defer dcSrv.Close()

	// 4. Mint 1 x $1.00 note and import via /api/credits/import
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
	impBody, _ := json.Marshal([]*DenominatedNote{{Denomination: Denom1Dollar, Voucher: v1}})
	impReq, _ := http.NewRequest(http.MethodPost, dcSrv.URL+"/api/credits/import", bytes.NewReader(impBody))
	impReq.Header.Set("X-QVeil-Token", dc.AuthToken())
	impResp, err := http.DefaultClient.Do(impReq)
	if err != nil || impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: resp=%v err=%v", impResp, err)
	}
	impResp.Body.Close()

	// 5. Execute Private Selene chat via /api/credits/zk-chat
	chatBody, _ := json.Marshal(map[string]any{
		"proxyUrl":        proxySrv.URL,
		"epoch":           "2026-12",
		"minMicrocredits": 400_000,
		"body":            map[string]any{"model": "selene-private", "stream": true, "messages": []any{map[string]any{"role": "user", "content": "hi"}}},
	})
	chatReq, _ := http.NewRequest(http.MethodPost, dcSrv.URL+"/api/credits/zk-chat", bytes.NewReader(chatBody))
	chatReq.Header.Set("X-QVeil-Token", dc.AuthToken())
	chatResp, err := http.DefaultClient.Do(chatReq)
	if err != nil {
		t.Fatalf("zk-chat request error: %v", err)
	}
	defer chatResp.Body.Close()
	if chatResp.StatusCode != http.StatusOK {
		t.Fatalf("zk-chat HTTP %d", chatResp.StatusCode)
	}
	var out struct {
		Chunks                     []string           `json:"chunks"`
		Settlement                 *CreditReservation `json:"settlement"`
		CreditedChangeMicrocredits uint64             `json:"creditedChangeMicrocredits"`
		BalanceMicrocredits        uint64             `json:"balanceMicrocredits"`
	}
	if err := json.NewDecoder(chatResp.Body).Decode(&out); err != nil {
		t.Fatalf("decode zk-chat response: %v", err)
	}
	if len(out.Chunks) != 4 {
		t.Fatalf("expected 4 streamed chunks, got %d", len(out.Chunks))
	}
	if out.CreditedChangeMicrocredits != 600_000 || out.BalanceMicrocredits != 600_000 {
		t.Fatalf("expected $0.60 blind change credited & remaining, got credited=%d balance=%d settlement=%+v",
			out.CreditedChangeMicrocredits, out.BalanceMicrocredits, out.Settlement)
	}
}
