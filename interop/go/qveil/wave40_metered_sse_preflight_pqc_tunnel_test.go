package qveil

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWave40ZKInferenceProxyMeteredBlindCreditsAndChange(t *testing.T) {
	// Mock OpenAI SSE backend emitting 4 token chunks + [DONE]
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		for i := 0; i < 4; i++ {
			fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":\"tok%d\"}}]}\n\n", i)
			if flusher != nil {
				flusher.Flush()
			}
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer backend.Close()

	keys, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	ledger := NewBlindCreditLedger(keys)
	vv, _ := NewVoucherVerifier("2026-12", keys.Issuers[Denom1Dollar].PublicKey())
	proxy, err := NewZKInferenceProxy(backend.URL, vv)
	if err != nil {
		t.Fatal(err)
	}
	proxy.CreditLedger = ledger
	proxy.MicrocreditsPerToken = 100_000 // $0.10/token -> 4 tokens = $0.40, change = $0.60!

	ts := httptest.NewServer(proxy.Handler())
	defer ts.Close()

	// Mint $1.00 blind credit note
	pub1, _ := keys.PublicKey(Denom1Dollar)
	bm, pend, _ := NewBlindedVoucherRequest("2026-12", pub1)
	sig, _ := keys.Issuers[Denom1Dollar].BlindSign(bm)
	v1, _ := pend.Finalize(sig)
	notesJSON, _ := json.Marshal([]*DenominatedNote{{Denomination: Denom1Dollar, Voucher: v1}})

	// Prepare 6 blinded $0.10 change requests ($0.60 expected change)
	pub10c, _ := keys.PublicKey(Denom10Cents)
	chReqs := make([]string, 6)
	for i := 0; i < 6; i++ {
		cb, _, _ := NewBlindedVoucherRequest("2026-12", pub10c)
		chReqs[i] = base64.StdEncoding.EncodeToString(cb)
	}
	chJSON, _ := json.Marshal(map[string][]string{"100000": chReqs})

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/chat/completions", bytes.NewReader([]byte(`{"stream":true}`)))
	req.Header.Set("X-QVeil-Credit-Notes", base64.StdEncoding.EncodeToString(notesJSON))
	req.Header.Set("X-QVeil-Blinded-Change", base64.StdEncoding.EncodeToString(chJSON))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("metered SSE failed: err=%v resp=%v", err, resp)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if !strings.Contains(string(body), `"qveil_settlement"`) {
		t.Fatalf("expected qveil_settlement event in SSE stream, got: %s", string(body))
	}
	if !strings.Contains(string(body), `"actualDebitMicrocredits":400000`) || !strings.Contains(string(body), `"reissuedChangeMicrocredits":600000`) {
		t.Fatalf("expected 400000 debit + 600000 change, got: %s", string(body))
	}
}

func TestWave40QuantumPreflightQuoteAndSimulatedBillingGuard(t *testing.T) {
	// IonQ Forte 3,118-shot Bell witness (~$249.74) MUST require explicit approval
	q, err := ComputeQuantumPreflightQuote(BackendIonQForte, 4, 3118)
	if err != nil {
		t.Fatal(err)
	}
	if !q.RequiresApproval || q.TotalMicros < 200_000_000 {
		t.Fatalf("expected >$200 quote requiring approval, got %+v", q)
	}
	// Missing approval MUST fail closed
	if err := ValidateQuantumBillingReceipt(q, "", false, q.TotalMicros); err == nil {
		t.Fatal("expected unapproved IonQ hardware job to be rejected")
	}
	// Simulated fallback attempting to bill at hardware QPU rate MUST fail closed
	if err := ValidateQuantumBillingReceipt(q, q.QuoteHash, true, q.TotalMicros); err == nil {
		t.Fatal("CRITICAL: simulated fallback was allowed to bill at hardware QPU rate!")
	}
	// Simulated fallback billing at simulation rate succeeds
	simQ, _ := ComputeQuantumPreflightQuote(BackendMoonlabSim, 4, 3118)
	if err := ValidateQuantumBillingReceipt(q, q.QuoteHash, true, simQ.TotalMicros); err != nil {
		t.Fatalf("expected simulated fallback at sim rate to pass, got %v", err)
	}
}

func TestWave40PQCComputeTunnelForwardsGlooTraffic(t *testing.T) {
	// Echo server simulating a remote tensorcore TC_DIST_GLOO rendezvous rank
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		if c, err := echoLn.Accept(); err == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()

	g, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	x, err := StartExitQuic("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()

	vpn, err := StartClientSOCKS5Quic(context.Background(), "127.0.0.1:0", g.Addr, x.Addr, ClientCircuitOptions{PadCells: true})
	if err != nil {
		t.Fatal(err)
	}
	defer vpn.Close()

	tun, err := StartPQCComputeTunnel(context.Background(), "127.0.0.1:0", echoLn.Addr().String(), vpn)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()

	conn, err := net.Dial("tcp", tun.ListenAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	want := []byte("TCDLSTA3-DILOCO-SPARSE-DELTA-OVER-QVEIL-PQC-QUIC")
	if _, err := conn.Write(want); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("mismatch: got %q want %q", got, want)
	}
}
