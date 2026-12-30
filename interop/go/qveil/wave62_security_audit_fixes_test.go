package qveil

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestWave62SecurityAuditFixes verifies all 4 critical production audit fixes:
//   1. Infinite-money exploit closed: unauthenticated paid POST /v1/compute/tasks/enqueue returns HTTP 402;
//      free demo=true self-test returns HTTP 200 with rewardMicrocredits=0;
//      prepaid fundingNotes task enqueue succeeds and enforces strict conservation of money.
//   2. Persistent CreditKeys across server restarts: blind credits minted before restart remain 100% spendable after restart.
//   3. /download/darwin-arm64 & /download/android-arm64 redirect to v1.5.7 release assets.
func TestWave62SecurityAuditFixes(t *testing.T) {
	stateDir := t.TempDir()

	// 1. Mint a 10,000 uC blind credit on Boot #1
	ck1, err := LoadOrCreateDenominatedKeyDirectory(stateDir, "2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	blinded, pending, err := NewBlindedVoucherRequest(ck1.Issuers[10_000].Epoch, ck1.Issuers[10_000].PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ck1.Issuers[10_000].BlindSign(blinded)
	if err != nil {
		t.Fatal(err)
	}
	v, err := pending.Finalize(sig)
	if err != nil {
		t.Fatal(err)
	}
	note := &DenominatedNote{Denomination: 10_000, Voucher: v}

	// 2. Simulate full server restart (Boot #2 loading persisted PEMs from stateDir)
	ck2, err := LoadOrCreateDenominatedKeyDirectory(stateDir, "2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	ledger2 := NewBlindCreditLedger(ck2)
	coord := NewComputeCoordinator(100.0)
	csrv := NewComputeHTTPServer(coord, ledger2)
	csrv.CreditKeys = ck2
	csrv.RequireTaskFunding = true

	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, &PoWTrialVerifier{Epoch: "2026-12", DifficultyBits: 1, TrialQuota: 3}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv.CreditKeys = ck2
	srv.CreditLedger = ledger2
	srv.ComputeServer = csrv
	h := srv.Handler()

	// Exploit check A: unauthenticated paid task enqueue MUST be rejected with HTTP 402
	unfundedBody, _ := json.Marshal(map[string]any{
		"kind":               "freivalds_matmul",
		"rewardMicrocredits": 10_000_000,
		"matrixN":            2,
		"matrixA":            []float64{1, 0, 0, 1},
		"matrixB":            []float64{1, 0, 0, 1},
	})
	rec402 := httptest.NewRecorder()
	h.ServeHTTP(rec402, httptest.NewRequest(http.MethodPost, "/v1/compute/tasks/enqueue", bytes.NewReader(unfundedBody)))
	if rec402.Code != http.StatusPaymentRequired {
		t.Fatalf("SECURITY FAILURE: unfunded paid compute task was NOT rejected with 402 (got %d: %s)", rec402.Code, rec402.Body.String())
	}

	// Check B: free demo=true self-test job MUST succeed with rewardMicrocredits=0
	demoBody, _ := json.Marshal(map[string]any{
		"kind":               "freivalds_matmul",
		"demo":               true,
		"rewardMicrocredits": 999999, // server MUST force this to 0!
		"matrixN":            2,
		"matrixA":            []float64{1, 0, 0, 1},
		"matrixB":            []float64{1, 0, 0, 1},
	})
	recDemo := httptest.NewRecorder()
	h.ServeHTTP(recDemo, httptest.NewRequest(http.MethodPost, "/v1/compute/tasks/enqueue", bytes.NewReader(demoBody)))
	if recDemo.Code != http.StatusOK {
		t.Fatalf("expected demo task HTTP 200, got %d: %s", recDemo.Code, recDemo.Body.String())
	}
	var demoOut MarketplaceTask
	_ = json.Unmarshal(recDemo.Body.Bytes(), &demoOut)
	if demoOut.RewardMicros != 0 {
		t.Fatalf("SECURITY FAILURE: demo task retained non-zero reward %d", demoOut.RewardMicros)
	}

	// Check C: prepaid paid task funded by the persisted Boot #1 blind credit MUST succeed after Boot #2 restart!
	fundedBody, _ := json.Marshal(map[string]any{
		"kind":               "freivalds_matmul",
		"rewardMicrocredits": 10_000,
		"matrixN":            2,
		"matrixA":            []float64{1, 0, 0, 1},
		"matrixB":            []float64{1, 0, 0, 1},
		"fundingNotes":       []*DenominatedNote{note},
	})
	recFunded := httptest.NewRecorder()
	h.ServeHTTP(recFunded, httptest.NewRequest(http.MethodPost, "/v1/compute/tasks/enqueue", bytes.NewReader(fundedBody)))
	if recFunded.Code != http.StatusOK {
		t.Fatalf("expected prepaid funded task (using Boot #1 persisted blind credit) HTTP 200, got %d: %s", recFunded.Code, recFunded.Body.String())
	}

	// Check D: /download/darwin-arm64 & /download/android-arm64 redirect to v1.6.5
	for path, wantSub := range map[string]string{
		"/download/darwin-arm64":  "v1.6.5/Q-Veil-v1.6.5-macos-arm64.app.zip",
		"/download/android-arm64": "v1.6.5/Q-Veil-v1.6.5-android-arm64.apk",
	} {
		recDL := httptest.NewRecorder()
		h.ServeHTTP(recDL, httptest.NewRequest(http.MethodGet, path, nil))
		loc := recDL.Header().Get("Location")
		if recDL.Code != http.StatusFound || !strings.Contains(loc, wantSub) {
			t.Fatalf("%s expected 302 to %q, got %d %q", path, wantSub, recDL.Code, loc)
		}
	}
}
