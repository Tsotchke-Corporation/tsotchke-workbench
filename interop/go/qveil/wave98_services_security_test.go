package qveil

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWave98WhisperDeadDropSecurity(t *testing.T) {
	dd := NewWhisperDeadDropServer(time.Hour)
	dd.BurnSecret = []byte("burn-secret-wave98")
	dd.AllowedOrigins = []string{"https://vpn.tsotchke.net"}
	h := dd.Handler()

	tag := strings.Repeat("a", 64)
	env := WhisperEnvelope{Ciphertext: make([]byte, WhisperCellSize+16)}
	raw, _ := json.Marshal(env)

	// 1. Untrusted Origin must NOT receive wildcard CORS
	reqDrop := httptest.NewRequest(http.MethodPost, "/v1/whisper/drop/"+tag, bytes.NewReader(raw))
	reqDrop.Header.Set("Origin", "https://evil.example")
	recDrop := httptest.NewRecorder()
	h.ServeHTTP(recDrop, reqDrop)
	if recDrop.Code != http.StatusOK {
		t.Fatalf("drop failed: %d %s", recDrop.Code, recDrop.Body.String())
	}
	if acao := recDrop.Header().Get("Access-Control-Allow-Origin"); acao != "" {
		t.Fatalf("expected empty CORS header for untrusted origin, got %q", acao)
	}

	// Allowed Origin receives exact origin (not '*')
	reqAllowed := httptest.NewRequest(http.MethodGet, "/v1/whisper/fetch/"+tag, nil)
	reqAllowed.Header.Set("Origin", "https://vpn.tsotchke.net")
	recAllowed := httptest.NewRecorder()
	h.ServeHTTP(recAllowed, reqAllowed)
	if acao := recAllowed.Header().Get("Access-Control-Allow-Origin"); acao != "https://vpn.tsotchke.net" {
		t.Fatalf("expected exact allowed CORS origin, got %q", acao)
	}

	// 2. Unauthenticated ?burn=1 and wrong secret MUST fail closed (403) and keep message intact
	for _, secret := range []string{"", "wrong-secret"} {
		req := httptest.NewRequest(http.MethodGet, "/v1/whisper/fetch/"+tag+"?burn=1", nil)
		if secret != "" {
			req.Header.Set("X-QVeil-Burn-Secret", secret)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for unauthorized burn (secret=%q), got %d", secret, rec.Code)
		}
	}

	// Verify message was NOT deleted
	recCheck := httptest.NewRecorder()
	h.ServeHTTP(recCheck, httptest.NewRequest(http.MethodGet, "/v1/whisper/fetch/"+tag, nil))
	var fetched struct {
		Messages []json.RawMessage `json:"messages"`
	}
	_ = json.Unmarshal(recCheck.Body.Bytes(), &fetched)
	if len(fetched.Messages) != 1 {
		t.Fatalf("unauthorized burn deleted message! remaining=%d", len(fetched.Messages))
	}

	// 3. Valid HMAC-SHA256 burn secret succeeds and clears RAM
	mac := hmac.New(sha256.New, dd.BurnSecret)
	mac.Write([]byte("whisper-burn:" + tag))
	burnToken := hex.EncodeToString(mac.Sum(nil))
	reqBurn := httptest.NewRequest(http.MethodGet, "/v1/whisper/fetch/"+tag+"?burn=1", nil)
	reqBurn.Header.Set("X-QVeil-Burn-Secret", burnToken)
	recBurn := httptest.NewRecorder()
	h.ServeHTTP(recBurn, reqBurn)
	if recBurn.Code != http.StatusOK {
		t.Fatalf("authorized HMAC burn failed: %d %s", recBurn.Code, recBurn.Body.String())
	}

	recAfter := httptest.NewRecorder()
	h.ServeHTTP(recAfter, httptest.NewRequest(http.MethodGet, "/v1/whisper/fetch/"+tag, nil))
	fetched.Messages = nil
	_ = json.Unmarshal(recAfter.Body.Bytes(), &fetched)
	if len(fetched.Messages) != 0 {
		t.Fatalf("expected 0 messages after authorized burn, got %d", len(fetched.Messages))
	}

	// 4. Rate limiter rejects flood with 429
	rlDD := NewWhisperDeadDropServer(time.Hour)
	rlDD.rateLimiter = NewIPRateLimiter(1, 2)
	rlH := rlDD.Handler()
	saw429 := false
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/v1/whisper/fetch/"+tag, nil)
		req.RemoteAddr = "198.51.100.77:5555"
		rec := httptest.NewRecorder()
		rlH.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			saw429 = true
			break
		}
	}
	if !saw429 {
		t.Fatal("expected WhisperDeadDropServer rate limiter to return 429")
	}
}

func TestWave98WhisperRatchetOutOfOrderSkippedKeys(t *testing.T) {
	alice, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}
	aliceSess, err := NewWhisperInitiatorSession(alice, bob.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	bobSess, err := NewWhisperResponderSession(bob, alice.Identity.IDHex)
	if err != nil {
		t.Fatal(err)
	}

	// Send 6 messages in epoch 0 (msg0..msg5)
	envs := make([]*WhisperEnvelope, 6)
	for i := range envs {
		envs[i], err = aliceSess.Encrypt([]byte(fmt.Sprintf("msg-%d", i)), false)
		if err != nil {
			t.Fatal(err)
		}
	}

	// Decrypt msg0, then jump to msg3 (caches skipped keys for 1 and 2)
	for _, idx := range []int{0, 3, 1, 2} {
		pt, err := bobSess.Decrypt(envs[idx])
		if err != nil || string(pt) != fmt.Sprintf("msg-%d", idx) {
			t.Fatalf("out-of-order decrypt msg-%d failed: pt=%q err=%v", idx, string(pt), err)
		}
	}
	// Replay of msg1 and msg3 must fail closed
	for _, idx := range []int{1, 3} {
		if _, err := bobSess.Decrypt(envs[idx]); err == nil {
			t.Fatalf("SECURITY FAILURE: replay of msg-%d succeeded", idx)
		}
	}

	// Tampered msg5 must NOT advance recvMsgNum or poison legitimate msg5
	bad5 := *envs[5]
	bad5.Ciphertext = append([]byte(nil), envs[5].Ciphertext...)
	bad5.Ciphertext[0] ^= 0xff
	if _, err := bobSess.Decrypt(&bad5); err == nil {
		t.Fatal("tampered msg5 accepted")
	}
	if pt, err := bobSess.Decrypt(envs[5]); err != nil || string(pt) != "msg-5" {
		t.Fatalf("legit msg5 failed after tampered msg5: pt=%q err=%v", string(pt), err)
	}
	if pt, err := bobSess.Decrypt(envs[4]); err != nil || string(pt) != "msg-4" {
		t.Fatalf("skipped msg4 failed: pt=%q err=%v", string(pt), err)
	}

	// Verify bounded skipped-key map (max 64) and huge gap rejection
	var far []*WhisperEnvelope
	for i := 0; i < 70; i++ {
		e, err := aliceSess.Encrypt([]byte(fmt.Sprintf("far-%d", i)), false)
		if err != nil {
			t.Fatal(err)
		}
		far = append(far, e)
	}
	// Gap of 69 > 64 must fail closed
	if _, err := bobSess.Decrypt(far[len(far)-1]); err == nil {
		t.Fatal("expected gap > maxWhisperSkippedKeys to fail closed")
	}
	// Jumping exactly 64 caches 64 keys
	if pt, err := bobSess.Decrypt(far[64]); err != nil || string(pt) != "far-64" {
		t.Fatalf("decrypt far-64 failed: pt=%q err=%v", string(pt), err)
	}
	// Jumping 2 more evicts oldest entries so len(skippedKeys) stays <= 64
	if pt, err := bobSess.Decrypt(far[67]); err != nil || string(pt) != "far-67" {
		t.Fatalf("decrypt far-67 failed: pt=%q err=%v", string(pt), err)
	}
	bobSess.mu.Lock()
	cached := len(bobSess.skippedKeys)
	bobSess.mu.Unlock()
	if cached > maxWhisperSkippedKeys {
		t.Fatalf("skippedKeys exceeded bound: got %d > %d", cached, maxWhisperSkippedKeys)
	}
}

func TestWave98ComputeMarketplaceWithdrawDualSigAndServerDebit(t *testing.T) {
	keys, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	ledger := NewBlindCreditLedger(keys)
	srv := NewComputeHTTPServer(NewComputeCoordinator(100.0), ledger)
	srv.CreditKeys = keys
	h := srv.Handler()

	workerID, err := GenerateScopedIdentity("compute_worker")
	if err != nil {
		t.Fatal(err)
	}
	workerPub := workerID.Public()
	attackerID, err := GenerateScopedIdentity("compute_worker")
	if err != nil {
		t.Fatal(err)
	}
	attackerPub := attackerID.Public()

	// Caller-spoofed EarnedMicrocredits MUST be zeroed on registration
	regWorker, err := srv.Market.RegisterWorker(&ComputeWorker{
		WorkerID:           "w-wave98",
		Class:              ParticipantHomelabMetal,
		Accelerator:        "M4 Max",
		VRAMGB:             64,
		Identity:           &workerPub,
		EarnedMicrocredits: 999_999_999,
	})
	if err != nil {
		t.Fatal(err)
	}
	if regWorker.EarnedMicrocredits != 0 {
		t.Fatalf("SECURITY FAILURE: forged initial EarnedMicrocredits accepted: %d", regWorker.EarnedMicrocredits)
	}

	// Re-registration must NOT overwrite existing Identity
	if _, err := srv.Market.RegisterWorker(&ComputeWorker{
		WorkerID: "w-wave98",
		Class:    ParticipantHomelabMetal,
		Identity: &attackerPub,
	}); err != nil {
		t.Fatal(err)
	}

	// Earn 20,000 uC via verified 2x2 MatMul
	task, err := srv.Market.EnqueueTask(&MarketplaceTask{
		Kind: TaskFreivaldsMatMul, RewardMicros: 20_000, MatrixN: 2,
		MatrixA: []float64{1, 0, 0, 1}, MatrixB: []float64{2, 3, 4, 5},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Market.ClaimNextTask("w-wave98"); err != nil {
		t.Fatal(err)
	}
	sub, err := srv.Market.SubmitAndVerify(VerifiedSubmissionReq{
		WorkerID: "w-wave98", TaskID: task.TaskID, MatrixC: []float64{2, 3, 4, 5},
	})
	if err != nil || !sub.Verified {
		t.Fatalf("expected verified MatMul payout, got %+v err=%v", sub, err)
	}

	pk10k, _ := keys.PublicKey(10_000)
	bReq, pend, err := NewBlindedVoucherRequest("2026-12", pk10k)
	if err != nil {
		t.Fatal(err)
	}
	bB64 := base64.StdEncoding.EncodeToString(bReq)

	// Missing DualSig -> 401
	noSigBody, _ := json.Marshal(map[string]any{
		"workerId":       "w-wave98",
		"blindedByDenom": map[string][]string{"10000": {bB64}},
	})
	recNoSig := httptest.NewRecorder()
	h.ServeHTTP(recNoSig, httptest.NewRequest(http.MethodPost, "/v1/compute/workers/withdraw-credits", bytes.NewReader(noSigBody)))
	if recNoSig.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without DualSig, got %d", recNoSig.Code)
	}

	// Attacker DualSig -> 401
	badSig := attackerID.DualSign(WorkerWithdrawSignBytes("w-wave98", 10_000, "nonce-1"))
	badBody, _ := json.Marshal(map[string]any{
		"workerId":       "w-wave98",
		"blindedByDenom": map[string][]string{"10000": {bB64}},
		"nonce":          "nonce-1",
		"sig":            badSig,
	})
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/v1/compute/workers/withdraw-credits", bytes.NewReader(badBody)))
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong signer DualSig, got %d", recBad.Code)
	}

	// Valid worker DualSig -> 200
	goodSig := workerID.DualSign(WorkerWithdrawSignBytes("w-wave98", 10_000, "nonce-1"))
	goodBody, _ := json.Marshal(map[string]any{
		"workerId":       "w-wave98",
		"blindedByDenom": map[string][]string{"10000": {bB64}},
		"nonce":          "nonce-1",
		"sig":            goodSig,
	})
	recGood := httptest.NewRecorder()
	h.ServeHTTP(recGood, httptest.NewRequest(http.MethodPost, "/v1/compute/workers/withdraw-credits", bytes.NewReader(goodBody)))
	if recGood.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid DualSig withdraw, got %d: %s", recGood.Code, recGood.Body.String())
	}
	var wdResp struct {
		BlindSignaturesByDenom map[string][]string `json:"blindSignaturesByDenom"`
	}
	_ = json.Unmarshal(recGood.Body.Bytes(), &wdResp)
	rawSig, _ := base64.StdEncoding.DecodeString(wdResp.BlindSignaturesByDenom["10000"][0])
	if _, err := pend.Finalize(rawSig); err != nil {
		t.Fatalf("finalize withdrawn note failed: %v", err)
	}

	// Replay same nonce (even though 10,000 uC remains!) -> 409
	recReplay := httptest.NewRecorder()
	h.ServeHTTP(recReplay, httptest.NewRequest(http.MethodPost, "/v1/compute/workers/withdraw-credits", bytes.NewReader(goodBody)))
	if recReplay.Code != http.StatusConflict {
		t.Fatalf("expected 409 on replayed withdraw nonce, got %d", recReplay.Code)
	}

	// Server-side handleCommit metering: caller sending actual_debit_microcredits=0 MUST be charged BudgetMicros (500,000 uC)!
	pub1, _ := keys.PublicKey(Denom1Dollar)
	bm1, pend1, _ := NewBlindedVoucherRequest("2026-12", pub1)
	s1, _ := keys.Issuers[Denom1Dollar].BlindSign(bm1)
	v1, _ := pend1.Finalize(s1)
	note1 := &DenominatedNote{Denomination: Denom1Dollar, Voucher: v1}

	leaseEnv, _ := NewWireEnvelope(PrimitiveLease, "job-w98", "lease-w98", 1, 0, 1, ComputeLeasePayload{
		Reducer: ReducerQuantumShots, ManifestHash: ComputePayloadHash([]byte("m")), BudgetMicros: 500_000,
	})
	leaseReq, _ := json.Marshal(map[string]any{"envelope": leaseEnv, "creditNotes": []*DenominatedNote{note1}})
	lRec := httptest.NewRecorder()
	h.ServeHTTP(lRec, httptest.NewRequest(http.MethodPost, "/v1/compute/lease", bytes.NewReader(leaseReq)))
	if lRec.Code != http.StatusOK {
		t.Fatalf("lease failed: %d %s", lRec.Code, lRec.Body.String())
	}
	resEnv, _ := NewWireEnvelope(PrimitiveResult, "job-w98", "lease-w98", 1, 0, 1, ComputeResultPayload{
		WorkerID: "moonlab-w98", Framework: "moonlab", BaseGen: 0, Reducer: ReducerQuantumShots,
		EvidenceType: EvidenceProviderConfirmed, ShotCounts: map[string]uint64{"0": 10},
	})
	resBytes, _ := json.Marshal(resEnv)
	rRec := httptest.NewRecorder()
	h.ServeHTTP(rRec, httptest.NewRequest(http.MethodPost, "/v1/compute/result", bytes.NewReader(resBytes)))
	if rRec.Code != http.StatusOK {
		t.Fatalf("result failed: %d %s", rRec.Code, rRec.Body.String())
	}

	pub10c, _ := keys.PublicKey(Denom10Cents)
	chg10 := make([]string, 10)
	for i := range chg10 {
		cb, _, _ := NewBlindedVoucherRequest("2026-12", pub10c)
		chg10[i] = base64.StdEncoding.EncodeToString(cb)
	}
	// Attempt 100% refund theft with actual_debit_microcredits=0 and 10 x $0.10 change
	theftBody, _ := json.Marshal(map[string]any{
		"job_id": "job-w98", "lease_id": "lease-w98", "generation": 0, "reducer": ReducerQuantumShots,
		"actual_debit_microcredits": 0,
		"blinded_change_base64":     map[string][]string{"100000": chg10},
	})
	tRec := httptest.NewRecorder()
	h.ServeHTTP(tRec, httptest.NewRequest(http.MethodPost, "/v1/compute/commit", bytes.NewReader(theftBody)))
	if tRec.Code != http.StatusConflict {
		t.Fatalf("SECURITY FAILURE: 0-debit 100%% refund theft was not blocked (got %d: %s)", tRec.Code, tRec.Body.String())
	}

	// Legitimate 5 x $0.10 change request settles at full BudgetMicros (500,000 uC)
	okBody, _ := json.Marshal(map[string]any{
		"job_id": "job-w98", "lease_id": "lease-w98", "generation": 0, "reducer": ReducerQuantumShots,
		"actual_debit_microcredits": 0,
		"blinded_change_base64":     map[string][]string{"100000": chg10[:5]},
	})
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, httptest.NewRequest(http.MethodPost, "/v1/compute/commit", bytes.NewReader(okBody)))
	if okRec.Code != http.StatusOK {
		t.Fatalf("commit with ceiling change failed: %d %s", okRec.Code, okRec.Body.String())
	}
	var cOut struct {
		Settlement CreditReservation `json:"settlement"`
	}
	_ = json.Unmarshal(okRec.Body.Bytes(), &cOut)
	if cOut.Settlement.ActualDebit != 500_000 || cOut.Settlement.ReissuedChange != 500_000 {
		t.Fatalf("expected server-side 500k debit / 500k change, got %+v", cOut.Settlement)
	}
}

type countingPaymentVerifier struct {
	calls atomic.Int64
	quota int
}

func (c *countingPaymentVerifier) VerifyPayment(_ context.Context, receipt string) (int, string, error) {
	c.calls.Add(1)
	if strings.HasPrefix(receipt, "stripe:") {
		parts := strings.Split(receipt, ":")
		return c.quota, "stripe:" + parts[1], nil
	}
	if strings.HasPrefix(receipt, "solclaim:") {
		parts := strings.SplitN(receipt, ":", 3)
		return c.quota, "solana:" + parts[1], nil
	}
	return c.quota, receipt, nil
}

func TestWave98IssuerClientIPAndFastReplayRejection(t *testing.T) {
	// 1. clientIPFromRequest proxy trust checks
	rCF := httptest.NewRequest(http.MethodGet, "/", nil)
	rCF.RemoteAddr = "127.0.0.1:1234"
	rCF.Header.Set("CF-Connecting-IP", "203.0.113.55")
	rCF.Header.Set("X-Forwarded-For", "198.51.100.1, 198.51.100.2")
	if got := clientIPFromRequest(rCF); got != "203.0.113.55" {
		t.Fatalf("expected CF-Connecting-IP behind loopback proxy, got %q", got)
	}

	rXFF := httptest.NewRequest(http.MethodGet, "/", nil)
	rXFF.RemoteAddr = "10.0.0.5:8080"
	rXFF.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.9, 10.2.3.4")
	if got := clientIPFromRequest(rXFF); got != "203.0.113.9" {
		t.Fatalf("expected rightmost untrusted XFF behind private proxy, got %q", got)
	}

	rDirect := httptest.NewRequest(http.MethodGet, "/", nil)
	rDirect.RemoteAddr = "198.51.100.8:443"
	rDirect.Header.Set("CF-Connecting-IP", "203.0.113.1")
	rDirect.Header.Set("X-Forwarded-For", "203.0.113.2")
	if got := clientIPFromRequest(rDirect); got != "198.51.100.8:443" {
		t.Fatalf("direct public client must not spoof proxy headers, got %q", got)
	}

	// 2. Replayed spent receipt MUST be rejected BEFORE calling VerifyPayment (0 RPC amplification)
	iss, _ := NewVoucherIssuer("2026-12", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	cv := &countingPaymentVerifier{quota: 1}
	srv, err := NewIssuerHTTPServer(iss, auth, nil, cv, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	b1, _, _ := NewBlindedVoucherRequest("2026-12", iss.PublicKey())
	body1, _ := json.Marshal(blindSignReq{
		PaymentReceipt:  "stripe:cs_replay_test:1:sig",
		BlindedMessages: []string{base64.StdEncoding.EncodeToString(b1)},
	})
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(body1)))
	if rec1.Code != http.StatusOK || cv.calls.Load() != 1 {
		t.Fatalf("initial blind-sign failed: code=%d calls=%d body=%s", rec1.Code, cv.calls.Load(), rec1.Body.String())
	}

	// Replay with a different blinded message -> MUST return 409 with calls STILL == 1!
	b2, _, _ := NewBlindedVoucherRequest("2026-12", iss.PublicKey())
	body2, _ := json.Marshal(blindSignReq{
		PaymentReceipt:  "stripe:cs_replay_test:1:different_forged_sig",
		BlindedMessages: []string{base64.StdEncoding.EncodeToString(b2)},
	})
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(body2)))
	if rec2.Code != http.StatusConflict {
		t.Fatalf("expected 409 on replayed receipt, got %d", rec2.Code)
	}
	if cv.calls.Load() != 1 {
		t.Fatalf("SECURITY FAILURE: VerifyPayment called on already-spent receipt (calls=%d, want 1)", cv.calls.Load())
	}
}

func TestWave98ShieldedPoolM31GateAndSpendOrder(t *testing.T) {
	iss, _ := NewVoucherIssuer("2026-12", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, _ := NewIssuerHTTPServer(iss, auth, nil, fixedQuotaVerifier{quota: 5}, time.Hour)
	var slot atomic.Uint64
	slot.Store(100)
	pool := NewPQShieldedPool(12)
	pool.SlotFunc = slot.Load
	srv.ShieldedPool = pool
	h := srv.Handler()

	// 1. M31 prototype endpoint MUST return 501 unless env flag == "1"
	t.Setenv("QVEIL_ALLOW_UNAUDITED_M31_PROTOTYPE", "")
	rec501 := httptest.NewRecorder()
	h.ServeHTTP(rec501, httptest.NewRequest(http.MethodPost, "/v1/puc/shielded/spend-m31", bytes.NewReader([]byte(`{}`))))
	if rec501.Code != http.StatusNotImplemented || !strings.Contains(rec501.Body.String(), "M31 prototype disabled in production pending Stwo/Plonky3 audit") {
		t.Fatalf("expected 501 M31 disabled message, got %d: %s", rec501.Code, rec501.Body.String())
	}

	// 2. /v1/puc/shielded/spend verifies proof & nullifier BEFORE calling BlindSign
	var spendKey [32]byte
	spendKey[0] = 0x42
	ownerHash := ComputeShieldedOwnerHash(spendKey)
	note, err := NewShieldedNote(5, ownerHash)
	if err != nil {
		t.Fatal(err)
	}
	depBody, _ := json.Marshal(shieldedDepositReq{
		PaymentReceipt: "paid-receipt-w98",
		CommitmentHex:  hex.EncodeToString(note.Commitment[:]),
	})
	recDep := httptest.NewRecorder()
	h.ServeHTTP(recDep, httptest.NewRequest(http.MethodPost, "/v1/puc/shielded/deposit", bytes.NewReader(depBody)))
	if recDep.Code != http.StatusOK {
		t.Fatalf("deposit failed: %d %s", recDep.Code, recDep.Body.String())
	}
	var depResp shieldedDepositResp
	_ = json.Unmarshal(recDep.Body.Bytes(), &depResp)
	proof, _, err := srv.ShieldedPool.ProveInclusion(depResp.LeafIndex)
	if err != nil {
		t.Fatal(err)
	}
	slot.Store(112) // satisfy 12-block maturity window

	// Send wrong spendKey WITH a deliberately malformed-length blinded message (valid base64).
	// If BlindSign ran before VerifyAndSpend, this would return 400 "blind signing failed";
	// returning 409 proves VerifyAndSpend executed strictly before BlindSign.
	badSK := spendKey
	badSK[0] ^= 0xff
	bm, pend, _ := NewBlindedVoucherRequest("2026-12", iss.PublicKey())
	badSpendBody, _ := json.Marshal(shieldedSpendReq{
		Amount:          5,
		RhoHex:          hex.EncodeToString(note.Rho[:]),
		SpendKeyHex:     hex.EncodeToString(badSK[:]),
		Proof:           proof,
		BlindedMessages: []string{base64.StdEncoding.EncodeToString([]byte{0x01, 0x02, 0x03})},
	})
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/v1/puc/shielded/spend", bytes.NewReader(badSpendBody)))
	if recBad.Code != http.StatusConflict {
		t.Fatalf("expected 409 (VerifyAndSpend before BlindSign), got %d: %s", recBad.Code, recBad.Body.String())
	}

	// Valid spend still succeeds because the failed spend did not consume the note
	goodSpendBody, _ := json.Marshal(shieldedSpendReq{
		Amount:          5,
		RhoHex:          hex.EncodeToString(note.Rho[:]),
		SpendKeyHex:     hex.EncodeToString(spendKey[:]),
		Proof:           proof,
		BlindedMessages: []string{base64.StdEncoding.EncodeToString(bm)},
	})
	recGood := httptest.NewRecorder()
	h.ServeHTTP(recGood, httptest.NewRequest(http.MethodPost, "/v1/puc/shielded/spend", bytes.NewReader(goodSpendBody)))
	if recGood.Code != http.StatusOK {
		t.Fatalf("valid shielded spend failed: %d %s", recGood.Code, recGood.Body.String())
	}
	var spResp shieldedSpendResp
	_ = json.Unmarshal(recGood.Body.Bytes(), &spResp)
	sigRaw, _ := base64.StdEncoding.DecodeString(spResp.BlindSignatures[0])
	if _, err := pend.Finalize(sigRaw); err != nil {
		t.Fatalf("finalize shielded voucher failed: %v", err)
	}

	// Replayed spend with malformed blinded message MUST also return 409 (BlindSign not reached)
	replayBody, _ := json.Marshal(shieldedSpendReq{
		Amount:          5,
		RhoHex:          hex.EncodeToString(note.Rho[:]),
		SpendKeyHex:     hex.EncodeToString(spendKey[:]),
		Proof:           proof,
		BlindedMessages: []string{base64.StdEncoding.EncodeToString([]byte{0x01, 0x02, 0x03})},
	})
	recReplay := httptest.NewRecorder()
	h.ServeHTTP(recReplay, httptest.NewRequest(http.MethodPost, "/v1/puc/shielded/spend", bytes.NewReader(replayBody)))
	if recReplay.Code != http.StatusConflict {
		t.Fatalf("expected 409 on replayed shielded spend before BlindSign, got %d: %s", recReplay.Code, recReplay.Body.String())
	}
}

func TestWave98ZKProxyNonStreamingCreditSettlement(t *testing.T) {
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chat-w98","usage":{"prompt_tokens":2,"completion_tokens":3,"total_tokens":5},"choices":[{"message":{"content":"ok"}}]}`))
	}))
	defer mockLLM.Close()

	keys, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	ledger := NewBlindCreditLedger(keys)
	iss, _ := NewVoucherIssuer("2026-12", 2048)
	vv, _ := NewVoucherVerifier("2026-12", iss.PublicKey())
	proxy, err := NewZKInferenceProxy(mockLLM.URL, vv)
	if err != nil {
		t.Fatal(err)
	}
	proxy.CreditLedger = ledger
	proxy.MicrocreditsPerToken = Denom1Cent // 10,000 uC/tok -> 5 tokens = 50,000 uC

	// Mint $0.10 (100,000 uC) credit note
	pub10c, _ := keys.PublicKey(Denom10Cents)
	bm, pend, _ := NewBlindedVoucherRequest("2026-12", pub10c)
	sig, _ := keys.Issuers[Denom10Cents].BlindSign(bm)
	v, _ := pend.Finalize(sig)
	notesJSON, _ := json.Marshal([]*DenominatedNote{{Denomination: Denom10Cents, Voucher: v}})

	// Prepare 5 x $0.01 (50,000 uC) blind change requests
	pub1c, _ := keys.PublicKey(Denom1Cent)
	changeB64 := make([]string, 5)
	changePend := make([]*PendingVoucher, 5)
	for i := 0; i < 5; i++ {
		cb, cp, _ := NewBlindedVoucherRequest("2026-12", pub1c)
		changeB64[i] = base64.StdEncoding.EncodeToString(cb)
		changePend[i] = cp
	}
	changeJSON, _ := json.Marshal(map[string][]string{strconv.FormatUint(Denom1Cent, 10): changeB64})

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(`{"stream":false}`)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-QVeil-Credit-Notes", base64.StdEncoding.EncodeToString(notesJSON))
	req.Header.Set("X-QVeil-Blinded-Change", base64.StdEncoding.EncodeToString(changeJSON))
	rec := httptest.NewRecorder()
	proxy.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("zk proxy non-streaming credit request failed: %d %s", rec.Code, rec.Body.String())
	}

	settleHdr := rec.Header().Get("X-QVeil-Settlement")
	if settleHdr == "" {
		t.Fatal("expected X-QVeil-Settlement header on non-streaming blind-credit response")
	}
	settleRaw, err := base64.StdEncoding.DecodeString(settleHdr)
	if err != nil {
		t.Fatalf("decode settlement header: %v", err)
	}
	var settled CreditReservation
	if err := json.Unmarshal(settleRaw, &settled); err != nil {
		t.Fatalf("unmarshal settlement: %v", err)
	}
	if settled.State != ReservationSettled || settled.ActualDebit != 50_000 || settled.ReissuedChange != 50_000 {
		t.Fatalf("unexpected non-streaming settlement: %+v", settled)
	}
	sigs := settled.ChangeSignatures[Denom1Cent]
	if len(sigs) != 5 {
		t.Fatalf("expected 5 blind change signatures, got %d", len(sigs))
	}
	for i, b64 := range sigs {
		raw, _ := base64.StdEncoding.DecodeString(b64)
		if _, err := changePend[i].Finalize(raw); err != nil {
			t.Fatalf("finalize change note %d failed: %v", i, err)
		}
	}
}
