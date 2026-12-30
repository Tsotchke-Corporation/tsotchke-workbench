package qveil

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestWave60DeepAliCircleStarkAndLiveHTTPSpend verifies:
//   1. Go DEEP-ALI Circle-STARK M31 AIR proof generation & verification + 4 adversarial tamper rejections.
//   2. Live HTTP POST /v1/puc/shielded/spend-m31 accepting `deepAliProof`, minting RFC 9474 blind vouchers
//      with tier="paid_shielded_m31_deep_ali", and rejecting nullifier replay with HTTP 409.
func TestWave60DeepAliCircleStarkAndLiveHTTPSpend(t *testing.T) {
	t.Setenv("QVEIL_ALLOW_UNAUDITED_M31_PROTOTYPE", "1")
	sk := [4]M31{11, 22, 33, 44}
	rho := [4]M31{55, 66, 77, 88}
	sib0 := [4]M31{99, 100, 101, 102}
	sib1 := [4]M31{201, 202, 203, 204}
	ck := [4]M31{7, 8, 9, 10}
	cr := [4]M31{12, 13, 14, 15}

	proof, err := ProveM31DeepAliSpend(100, sk, rho, [][4]M31{sib0, sib1}, []bool{false, true}, 5, ck, cr)
	if err != nil {
		t.Fatalf("ProveM31DeepAliSpend failed: %v", err)
	}
	if !VerifyM31DeepAliSpend(proof, proof.Root) {
		t.Fatalf("VerifyM31DeepAliSpend rejected valid proof")
	}

	// Adversarial tamper rejections
	t1 := *proof
	t1.OODTraceEval = M31Add(t1.OODTraceEval, M31(1))
	if VerifyM31DeepAliSpend(&t1, proof.Root) {
		t.Fatalf("accepted tampered OODTraceEval")
	}

	t2 := *proof
	t2.Queries = append([]M31DeepAliQueryOpening(nil), proof.Queries...)
	t2.Queries[0].TraceVal = M31Add(t2.Queries[0].TraceVal, M31(1))
	if VerifyM31DeepAliSpend(&t2, proof.Root) {
		t.Fatalf("accepted tampered Merkle trace opening")
	}

	t3 := *proof
	t3.FRIFinalLayer[0] = M31Add(t3.FRIFinalLayer[0], M31(1))
	if VerifyM31DeepAliSpend(&t3, proof.Root) {
		t.Fatalf("accepted tampered FRI final layer")
	}

	wrongRoot := proof.Root
	wrongRoot[0] = M31Add(wrongRoot[0], M31(1))
	if VerifyM31DeepAliSpend(proof, wrongRoot) {
		t.Fatalf("accepted mismatched Merkle root")
	}

	// Tamper 5: mutate witness-bound M31Sponge2 OOD lane -> MUST REJECT degree-35 transition check!
	t5 := *proof
	t5.OODNextLanes[0] = M31Add(t5.OODNextLanes[0], M31(1))
	if VerifyM31DeepAliSpend(&t5, proof.Root) {
		t.Fatalf("accepted tampered M31Sponge2 OODNextLanes")
	}

	// Tamper 6: mutate OODTransQuotient -> MUST REJECT!
	t6 := *proof
	t6.OODTransQuotient = M31Add(t6.OODTransQuotient, M31(1))
	if VerifyM31DeepAliSpend(&t6, proof.Root) {
		t.Fatalf("accepted tampered OODTransQuotient")
	}

	// End-to-end HTTP POST /v1/puc/shielded/spend-m31 with deepAliProof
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
	srv.ShieldedPool = NewPQShieldedPool(0)
	srv.ShieldedPool.RegisterM31Root(proof.Root)
	h := srv.Handler()

	blinded, pending, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"deepAliProof":    proof,
		"blindedMessages": []string{base64.StdEncoding.EncodeToString(blinded)},
	})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/puc/shielded/spend-m31", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 on DEEP-ALI shielded spend, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp shieldedSpendResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Tier != "paid_shielded_m31_deep_ali" || len(resp.BlindSignatures) != 1 {
		t.Fatalf("unexpected DEEP-ALI spend response: %+v", resp)
	}
	rawSig, _ := base64.StdEncoding.DecodeString(resp.BlindSignatures[0])
	v, err := pending.Finalize(rawSig)
	if err != nil {
		t.Fatalf("finalize blind voucher failed: %v", err)
	}
	ver, err := NewVoucherVerifier("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.Redeem(v); err != nil {
		t.Fatalf("redeem blind voucher minted via DEEP-ALI failed: %v", err)
	}

	// Replay with same DEEP-ALI nullifier MUST fail with HTTP 409 Conflict
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/v1/puc/shielded/spend-m31", bytes.NewReader(body)))
	if rec2.Code != http.StatusConflict {
		t.Fatalf("expected HTTP 409 on DEEP-ALI nullifier replay, got %d", rec2.Code)
	}

	t.Logf("DEEP-ALI golden traceRoot=%s quotRoot=%s ood=(%d,%d)",
		hex.EncodeToString(proof.TraceMerkleRoot[:8]),
		hex.EncodeToString(proof.QuotientMerkleRoot[:8]),
		proof.OODPoint.X, proof.OODPoint.Y)
}
