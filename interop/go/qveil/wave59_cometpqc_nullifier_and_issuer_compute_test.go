package qveil

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestWave59CometPQCMultiRegionBFTNullifierConsensus verifies:
//   1. 3-region CometPQC validator set (US-East, EU-Central, AP-Northeast) with 2f+1=3 quorum.
//   2. Concurrent multi-region double-spend race (2 issuers in different regions racing on the
//      exact same nullifier simultaneously): at most ONE wins; all replays rejected.
//   3. Fail-closed BFT safety when a majority of validators are partitioned/offline.
func TestWave59CometPQCMultiRegionBFTNullifierConsensus(t *testing.T) {
	vUS := httptest.NewServer(NewCometPQCValidatorNode("val-us-east", nil).Handler())
	defer vUS.Close()
	vEU := httptest.NewServer(NewCometPQCValidatorNode("val-eu-central", nil).Handler())
	defer vEU.Close()
	vAP := httptest.NewServer(NewCometPQCValidatorNode("val-ap-northeast", nil).Handler())
	defer vAP.Close()

	endpoints := []string{vUS.URL, vEU.URL, vAP.URL}
	storeUS, err := NewCometPQCNullifierStore("vouchers", endpoints, NewMemoryNullifierStore())
	if err != nil {
		t.Fatal(err)
	}
	storeEU, err := NewCometPQCNullifierStore("vouchers", endpoints, NewMemoryNullifierStore())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Fresh spend succeeds across all 3 regions
	fresh, err := storeUS.MarkSpent("aaaa111122223333444455556666777788889999aaaabbbbccccddddeeeeffff")
	if err != nil || !fresh {
		t.Fatalf("expected fresh BFT spend to succeed, got fresh=%v err=%v", fresh, err)
	}
	// 2. Cross-region replay from EU replica MUST be rejected as duplicate
	freshEU, err := storeEU.MarkSpent("aaaa111122223333444455556666777788889999aaaabbbbccccddddeeeeffff")
	if err != nil || freshEU {
		t.Fatalf("expected cross-region EU replay to be rejected, got fresh=%v err=%v", freshEU, err)
	}

	// 3. Concurrent 16-goroutine multi-region race on the exact same nullifier
	var winners atomic.Int32
	var wg sync.WaitGroup
	raceKey := "bbbb111122223333444455556666777788889999aaaabbbbccccddddeeeeffff"
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			st := storeUS
			if id%2 == 1 {
				st = storeEU
			}
			ok, mErr := st.MarkSpent(raceKey)
			if mErr == nil && ok {
				winners.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("BFT multi-region double-spend violation: expected exactly 1 winner, got %d", winners.Load())
	}

	// 4. Fail-closed under partition: shut down 2 of 3 validators -> quorum (3) impossible -> MUST fail closed
	vEU.Close()
	vAP.Close()
	okPartition, errPartition := storeUS.MarkSpent("cccc111122223333444455556666777788889999aaaabbbbccccddddeeeeffff")
	if okPartition || errPartition == nil {
		t.Fatalf("expected fail-closed error under BFT partition, got ok=%v err=%v", okPartition, errPartition)
	}
}

// TestWave59IssuerMountedComputeMarketplace verifies that mounting ComputeServer on IssuerHTTPServer
// serves both GET /worker (WebGPU portal) and /v1/compute/* atomically sharing the issuer's CreditLedger.
func TestWave59IssuerMountedComputeMarketplace(t *testing.T) {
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
	coord := NewComputeCoordinator(100.0)
	csrv := NewComputeHTTPServer(coord, ledger)
	csrv.CreditKeys = ck

	srv, err := NewIssuerHTTPServer(issuer, auth, nil, &PoWTrialVerifier{Epoch: "2026-12", DifficultyBits: 1, TrialQuota: 3}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv.CreditKeys = ck
	srv.CreditLedger = ledger
	srv.ComputeServer = csrv
	h := srv.Handler()

	// 1. GET /worker serves the live WebGPU worker portal HTML
	wRec := httptest.NewRecorder()
	h.ServeHTTP(wRec, httptest.NewRequest(http.MethodGet, "/worker", nil))
	if wRec.Code != http.StatusOK || !strings.Contains(wRec.Body.String(), "navigator.gpu") {
		t.Fatalf("expected /worker WebGPU portal HTTP 200, got %d", wRec.Code)
	}

	// 2. Register a browser_webgpu worker via /v1/compute/workers/register
	regBody, _ := json.Marshal(map[string]any{
		"workerId":         "w-live-webgpu-1",
		"participantClass": "browser_webgpu",
		"deviceName":       "Apple M4 Max WebGPU",
	})
	rRec := httptest.NewRecorder()
	h.ServeHTTP(rRec, httptest.NewRequest(http.MethodPost, "/v1/compute/workers/register", bytes.NewReader(regBody)))
	if rRec.Code != http.StatusOK {
		t.Fatalf("expected /v1/compute/workers/register HTTP 200, got %d: %s", rRec.Code, rRec.Body.String())
	}
}
