package qveil

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIssuerMountedZKProxyBlindVoucherAndReplayDefense(t *testing.T) {
	// Mock upstream OpenAI-compatible inference engine
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-zk","choices":[{"message":{"role":"assistant","content":"quantum-safe reply"}}]}`))
	}))
	defer mockLLM.Close()

	epoch := "2026-12"
	iss, err := NewVoucherIssuer(epoch, 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	pow := &PoWTrialVerifier{Epoch: epoch, DifficultyBits: 10, TrialQuota: 3, ChallengeSecret: []byte("test-pow-secret-32bytes-minimum!")}
	srv, err := NewIssuerHTTPServer(iss, auth, nil, pow, time.Hour)
	if err != nil {
		t.Fatalf("NewIssuerHTTPServer: %v", err)
	}
	srv.PoWVerifier = pow
	srv.EnforceFreeTierPoW = false
	srv.TierRing = nil
	zkp, err := NewZKInferenceProxy(mockLLM.URL, srv.VoucherVerifier)
	if err != nil {
		t.Fatalf("NewZKInferenceProxy: %v", err)
	}
	srv.ZKProxy = zkp

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Solve server-signed PoW challenge and mint 1 blind voucher
	receipt, err := SolvePoWTrialForIssuer(t.Context(), ts.URL, epoch, 10)
	if err != nil {
		t.Fatalf("SolvePoWTrialForIssuer: %v", err)
	}
	blindedMsg, pending, err := NewBlindedVoucherRequest(epoch, iss.PublicKey())
	if err != nil {
		t.Fatalf("NewBlindedVoucherRequest: %v", err)
	}
	mintBody, _ := json.Marshal(map[string]any{
		"paymentReceipt":  receipt,
		"blindedMessages": []string{base64.StdEncoding.EncodeToString(blindedMsg)},
	})
	resp, err := http.Post(ts.URL+"/v1/vouchers/blind-sign", "application/json", bytes.NewReader(mintBody))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("blind-sign failed: err=%v status=%d", err, resp.StatusCode)
	}
	var mintResp struct {
		BlindSignatures []string `json:"blindSignatures"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&mintResp)
	resp.Body.Close()
	sigBytes, _ := base64.StdEncoding.DecodeString(mintResp.BlindSignatures[0])
	voucher, err := pending.Finalize(sigBytes)
	if err != nil {
		t.Fatalf("pending.Finalize: %v", err)
	}
	voucherJSON, _ := json.Marshal(voucher)
	voucherB64 := base64.StdEncoding.EncodeToString(voucherJSON)

	// 2. Call /v1/zk/v1/chat/completions with the unblinded voucher -> must succeed with 4096B-aligned padded JSON
	chatReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/zk/v1/chat/completions", bytes.NewReader([]byte(`{"model":"qwen","messages":[{"role":"user","content":"hi"}]}`)))
	chatReq.Header.Set("Content-Type", "application/json")
	chatReq.Header.Set("X-QVeil-Voucher", voucherB64)
	chatResp, err := http.DefaultClient.Do(chatReq)
	if err != nil {
		t.Fatalf("zk chat request: %v", err)
	}
	defer chatResp.Body.Close()
	if chatResp.StatusCode != http.StatusOK {
		t.Fatalf("zk chat expected 200, got %d", chatResp.StatusCode)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(chatResp.Body)
	if buf.Len() < 4096 || !bytes.Contains(buf.Bytes(), []byte("quantum-safe reply")) {
		t.Fatalf("expected >=4096B padded response containing assistant reply, got len=%d", buf.Len())
	}

	// 3. Replaying the exact same blind voucher MUST fail closed (double-spend prevented!)
	replayReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/zk/v1/chat/completions", bytes.NewReader([]byte(`{"model":"qwen","messages":[{"role":"user","content":"replay"}]}`)))
	replayReq.Header.Set("Content-Type", "application/json")
	replayReq.Header.Set("X-QVeil-Voucher", voucherB64)
	replayResp, err := http.DefaultClient.Do(replayReq)
	if err != nil {
		t.Fatalf("zk replay request: %v", err)
	}
	replayResp.Body.Close()
	if replayResp.StatusCode == http.StatusOK {
		t.Fatalf("SECURITY FAILURE: replayed blind voucher was accepted on /v1/zk/*")
	}
}
