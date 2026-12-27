package qveil

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPUCVerifiableReceiptBatchAndSelfAttestationDefense(t *testing.T) {
	prov1, _ := GenerateScopedIdentity("puc_provider_1")
	prov2, _ := GenerateScopedIdentity("puc_provider_2")
	att, _ := GenerateScopedIdentity("puc_attestor")
	beaconPulse := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

	r1, err := SignPUCComputeReceipt(prov1, PUCWorkKindRelayTransport, "2026-12", 1024, "in1", "out1", 4201, beaconPulse)
	if err != nil {
		t.Fatalf("SignPUCComputeReceipt r1: %v", err)
	}
	// Provider MUST NOT be allowed to self-attest its own work!
	if err := AttestPUCComputeReceipt(r1, prov1); err == nil {
		t.Fatalf("SECURITY FAILURE: self-attestation was permitted")
	}
	if err := AttestPUCComputeReceipt(r1, att); err != nil {
		t.Fatalf("AttestPUCComputeReceipt r1: %v", err)
	}

	r2, _ := SignPUCComputeReceipt(prov2, PUCWorkKindZKInference, "2026-12", 512, "in2", "out2", 4201, beaconPulse)
	_ = AttestPUCComputeReceipt(r2, att)
	r3, _ := SignPUCComputeReceipt(prov1, PUCWorkKindQuantumJob, "2026-12", 2048, "in3", "out3", 4202, beaconPulse)
	_ = AttestPUCComputeReceipt(r3, att)

	// Verify 3-receipt (odd-tail) batch over live HTTP /v1/puc/verify-batch
	iss, _ := NewVoucherIssuer("2026-12", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, err := NewIssuerHTTPServer(iss, auth, nil, &PoWTrialVerifier{Epoch: "2026-12", DifficultyBits: 10}, time.Hour)
	if err != nil {
		t.Fatalf("NewIssuerHTTPServer: %v", err)
	}
	body, _ := json.Marshal(map[string]any{
		"epoch":                  "2026-12",
		"requireDualAttestation": true,
		"receipts":               []*PUCComputeReceipt{r1, r2, r3},
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/puc/verify-batch", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/v1/puc/verify-batch HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Verified       bool   `json:"verified"`
		ReceiptCount   int    `json:"receiptCount"`
		TotalWorkUnits uint64 `json:"totalWorkUnits"`
		MerkleRootHex  string `json:"merkleRootHex"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.Verified || resp.ReceiptCount != 3 || resp.TotalWorkUnits != 3584 || len(resp.MerkleRootHex) != 64 {
		t.Fatalf("unexpected PUC batch response: %s", rec.Body.String())
	}
}

func TestBeaconAnchoredVRFCommitteeMultiASNSelection(t *testing.T) {
	var cands []RelayDescriptor
	// 2 nodes in ASN 15169, 1 in ASN 24940, 1 in ASN 20473, 1 in ASN 39351
	asns := []uint32{15169, 15169, 24940, 20473, 39351}
	for _, asn := range asns {
		id, _ := GenerateScopedIdentity("committee_node")
		cands = append(cands, RelayDescriptor{Role: "middle", ASN: asn, Identity: id.Public()})
	}
	pulse := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	sel1, err := SelectUnbiasableCommittee(pulse, "2026-12", cands, 3)
	if err != nil || len(sel1) != 3 {
		t.Fatalf("SelectUnbiasableCommittee failed: len=%d err=%v", len(sel1), err)
	}
	// Must be 100% deterministic AND contain 3 distinct ASNs
	sel2, _ := SelectUnbiasableCommittee(pulse, "2026-12", cands, 3)
	seenASN := map[uint32]bool{}
	for i := range sel1 {
		if sel1[i].Identity.IDHex != sel2[i].Identity.IDHex {
			t.Fatalf("committee selection not deterministic")
		}
		if seenASN[sel1[i].ASN] {
			t.Fatalf("committee violated strict multi-ASN anti-collusion rule: duplicate ASN %d", sel1[i].ASN)
		}
		seenASN[sel1[i].ASN] = true
	}
}

func TestOverlayGossipHTTPEndpoints(t *testing.T) {
	epoch := "2026-12"
	iss, _ := NewVoucherIssuer(epoch, 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, err := NewIssuerHTTPServer(iss, auth, nil, &PoWTrialVerifier{Epoch: epoch, DifficultyBits: 10}, time.Hour)
	if err != nil {
		t.Fatalf("NewIssuerHTTPServer: %v", err)
	}
	bm, pending, _ := NewBlindedVoucherRequest(epoch, iss.PublicKey())
	sig, _ := iss.BlindSign(bm)
	v, _ := pending.Finalize(sig)

	peerID, _ := GenerateScopedIdentity("overlay_middle")
	ann, _ := SignOverlayPeerAnnouncement(peerID, "198.51.100.42:8443", "IS", 39351, v)
	raw, _ := json.Marshal(ann)

	req := httptest.NewRequest(http.MethodPost, "/v1/overlay/announce", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/v1/overlay/announce HTTP %d: %s", rec.Code, rec.Body.String())
	}

	req2 := httptest.NewRequest(http.MethodGet, "/v1/overlay/peers", nil)
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || !bytes.Contains(rec2.Body.Bytes(), []byte("198.51.100.42:8443")) {
		t.Fatalf("/v1/overlay/peers unexpected response HTTP %d: %s", rec2.Code, rec2.Body.String())
	}
}
