package qveil

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestPUCChainSubmitterRetryAndIdempotency(t *testing.T) {
	var attempts atomic.Int32
	var seenIdemKey string
	mockL1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		seenIdemKey = r.Header.Get("Idempotency-Key")
		if n == 1 {
			http.Error(w, "temporary mempool congestion", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"txHash": "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
			"height": 1042,
		})
	}))
	defer mockL1.Close()

	sub := &PUCChainSubmitter{
		ChainID:    "puc-genesis-alpha-1",
		RPCURL:     mockL1.URL,
		AuthBearer: "alpha-tester-token",
		MaxRetries: 3,
	}
	batch := &PUCReceiptBatch{
		Epoch:          "2026-12",
		ReceiptCount:   3,
		TotalWorkUnits: 4096,
		MerkleRootHex:  "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
	}
	res, err := sub.SubmitBatch(context.Background(), batch)
	if err != nil {
		t.Fatalf("SubmitBatch failed: %v", err)
	}
	if attempts.Load() != 2 || res.Height != 1042 || res.IdempotencyKey == "" || res.IdempotencyKey != seenIdemKey {
		t.Fatalf("unexpected anchor result: %+v attempts=%d", res, attempts.Load())
	}
}

func TestAutonomousOverlayHeartbeatAndPUCReceiptEmitter(t *testing.T) {
	epoch := "2026-12"
	iss, _ := NewVoucherIssuer(epoch, 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, err := NewIssuerHTTPServer(iss, auth, nil, &PoWTrialVerifier{Epoch: epoch, DifficultyBits: 10}, time.Hour)
	if err != nil {
		t.Fatalf("NewIssuerHTTPServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Mock api.tsotchke.net entropy beacon
	mockBeacon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sequence":9001,"utcIso":"2026-12-27T06:40:00Z","pulseHashHex":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}`))
	}))
	defer mockBeacon.Close()

	// 1. Test autonomous overlay heartbeat
	bm, pending, _ := NewBlindedVoucherRequest(epoch, iss.PublicKey())
	sig, _ := iss.BlindSign(bm)
	v, _ := pending.Finalize(sig)
	ovID, _ := GenerateScopedIdentity("overlay_middle")

	hb := StartOverlayAnnounceHeartbeat(ts.URL, ovID, "198.51.100.77:8443", "CH", 39351, v, 50*time.Millisecond)
	time.Sleep(120 * time.Millisecond)
	hb.Stop()
	if hb.Announced.Load() < 1 || srv.OverlayPeers.Count() != 1 {
		t.Fatalf("expected >=1 overlay announcement & 1 peer in table, got announced=%d count=%d", hb.Announced.Load(), srv.OverlayPeers.Count())
	}

	// 2. Test autonomous PUC relay receipt emitter
	relayID, _ := GenerateScopedIdentity("exit_relay")
	em := StartPUCRelayReceiptEmitter(ts.URL, mockBeacon.URL, relayID, epoch, func() uint64 { return 512 }, 50*time.Millisecond)
	time.Sleep(150 * time.Millisecond)
	em.Stop()
	if em.Emitted.Load() < 1 {
		t.Fatalf("expected >=1 PUC relay work receipt verified by /v1/puc/verify-batch, got %d", em.Emitted.Load())
	}
}
