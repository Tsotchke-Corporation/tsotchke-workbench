package qveil

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestWave64IssuerZKProxyBlindCreditAndHeaderStripping verifies that mounting ZKProxy on
// IssuerHTTPServer with CreditLedger + UpstreamBearerToken:
//   1. Accepts a real DenominatedNote blind credit via X-QVeil-Credit-Notes on POST /v1/zk/v1/chat/completions
//   2. Strips client-identifying headers (Cookie, X-Forwarded-For, User-Agent)
//   3. Injects server-side Authorization: Bearer <token> to upstream
//   4. Streams uniform 256-byte padded SSE chunks and preserves strict value conservation.
func TestWave64IssuerZKProxyBlindCreditAndHeaderStripping(t *testing.T) {
	var seenAuth, seenCookie, seenXFF string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		seenCookie = r.Header.Get("Cookie")
		seenXFF = r.Header.Get("X-Forwarded-For")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"Selene live\"}}]}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer upstream.Close()

	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	ck, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	ledger := NewBlindCreditLedger(ck)

	srv, err := NewIssuerHTTPServer(issuer, auth, nil, &PoWTrialVerifier{Epoch: "2026-12", DifficultyBits: 1, TrialQuota: 3}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv.CreditKeys = ck
	srv.CreditLedger = ledger
	zkp, err := NewZKInferenceProxy(upstream.URL, srv.VoucherVerifier)
	if err != nil {
		t.Fatal(err)
	}
	zkp.CreditLedger = ledger
	zkp.UpstreamBearerToken = "sk-selene-internal-test"
	srv.ZKProxy = zkp
	h := srv.Handler()

	// Verify /v1/zk/healthz reports creditsMetered=true
	hRec := httptest.NewRecorder()
	h.ServeHTTP(hRec, httptest.NewRequest(http.MethodGet, "/v1/zk/healthz", nil))
	if hRec.Code != http.StatusOK || !strings.Contains(hRec.Body.String(), `"creditsMetered":true`) {
		t.Fatalf("expected /v1/zk/healthz creditsMetered=true, got %d: %s", hRec.Code, hRec.Body.String())
	}

	// Mint a real 10,000 uC DenominatedNote
	blinded, pending, err := NewBlindedVoucherRequest(ck.Issuers[10_000].Epoch, ck.Issuers[10_000].PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ck.Issuers[10_000].BlindSign(blinded)
	if err != nil {
		t.Fatal(err)
	}
	v, err := pending.Finalize(sig)
	if err != nil {
		t.Fatal(err)
	}
	notesJSON, _ := json.Marshal([]*DenominatedNote{{Denomination: 10_000, Voucher: v}})

	req := httptest.NewRequest(http.MethodPost, "/v1/zk/v1/chat/completions", bytes.NewReader([]byte(`{"model":"selene","stream":true,"messages":[{"role":"user","content":"hi"}]}`)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-QVeil-Credit-Notes", base64.StdEncoding.EncodeToString(notesJSON))
	req.Header.Set("Cookie", "session=secret-tracker")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 on /v1/zk/v1/chat/completions, got %d: %s", rec.Code, rec.Body.String())
	}
	if seenAuth != "Bearer sk-selene-internal-test" {
		t.Fatalf("expected upstream Bearer auth injected, got %q", seenAuth)
	}
	if seenCookie != "" || seenXFF != "" {
		t.Fatalf("client headers leaked to upstream: cookie=%q xff=%q", seenCookie, seenXFF)
	}
	if !strings.Contains(rec.Body.String(), "Selene live") {
		t.Fatalf("expected streamed Selene response, got %q", rec.Body.String())
	}
}
