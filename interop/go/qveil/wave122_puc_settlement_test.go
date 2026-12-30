package qveil

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/sha3"
)

func makeWave122SignedReceipt(t *testing.T, worker *ScopedIdentity, nowUnix int64, units uint64) (*PUCJobReceipt, *SwarmDAG, *SwarmDAG) {
	t.Helper()
	inDAG, err := BuildSwarmDAG(makeDeterministicPayload(32*1024, 11))
	if err != nil {
		t.Fatalf("BuildSwarmDAG(in): %v", err)
	}
	outDAG, err := BuildSwarmDAG(makeDeterministicPayload(32*1024, 22))
	if err != nil {
		t.Fatalf("BuildSwarmDAG(out): %v", err)
	}
	receipt := &PUCJobReceipt{
		JobID:            "job-wave122-" + mustRandomNonceHex(t)[:12],
		WorkerID:         worker.IDHex,
		JobClass:         PUCJobClassGeoRefineQuant,
		InputMerkleRoot:  inDAG.Root,
		OutputMerkleRoot: outDAG.Root,
		ComputeUnits:     units,
		CompletedAtUnix:  nowUnix,
		DeadlineUnix:     nowUnix + 3600,
		NonceHex:         mustRandomNonceHex(t),
	}
	if err := SignPUCReceipt(worker, receipt); err != nil {
		t.Fatalf("SignPUCReceipt: %v", err)
	}
	return receipt, inDAG, outDAG
}

func makeRandomSolanaPubkeyB58(t *testing.T) string {
	t.Helper()
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return encodeBase58(buf[:])
}

func TestWave122PUC_EmptyTrustedVerifiersFailsClosed(t *testing.T) {
	worker, err := GenerateScopedIdentity("puc_worker")
	if err != nil {
		t.Fatal(err)
	}
	sybilV1, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatal(err)
	}
	sybilV2, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Unix()
	receipt, _, _ := makeWave122SignedReceipt(t, worker, now, 100)
	att1, err := SignPUCVerifierAttestation(sybilV1, receipt)
	if err != nil {
		t.Fatal(err)
	}
	att2, err := SignPUCVerifierAttestation(sybilV2, receipt)
	if err != nil {
		t.Fatal(err)
	}

	// Default production ledger with empty TrustedVerifiers MUST fail closed (ErrNoTrustedVerifiers).
	ledger, err := NewPUCReceiptLedger(PUCLedgerConfig{
		MinQuorum: 2,
		UnitRate:  10,
		MaxReward: 100000,
	})
	if err != nil {
		t.Fatalf("NewPUCReceiptLedger: %v", err)
	}
	if _, err := ledger.VerifyAndSettle(receipt, worker.Public(), []PUCVerifierAttestation{att1, att2}); !errors.Is(err, ErrNoTrustedVerifiers) {
		t.Fatalf("expected ErrNoTrustedVerifiers when TrustedVerifiers is empty, got: %v", err)
	}
	if _, err := ledger.SubmitReceipt(receipt, worker.Public(), []PUCVerifierAttestation{att1, att2}); !errors.Is(err, ErrNoTrustedVerifiers) {
		t.Fatalf("expected SubmitReceipt ErrNoTrustedVerifiers, got: %v", err)
	}
	if bal := ledger.CreditBalance(worker.IDHex); bal != 0 {
		t.Fatalf("Sybil self-attestation minted %d credits!", bal)
	}

	// Explicit test-only AllowSelfAttestForTests still rejects worker self-attestation.
	testLedger, err := NewPUCReceiptLedger(PUCLedgerConfig{
		MinQuorum:               1,
		UnitRate:                10,
		MaxReward:               100000,
		AllowSelfAttestForTests: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Forged self-attestation using worker's own key MUST still be rejected.
	digest, _ := PUCReceiptDigest(receipt)
	selfDigest, _ := pucVerifierAttestDigest(digest, worker.IDHex)
	selfAtt := PUCVerifierAttestation{
		VerifierID:  worker.IDHex,
		VerifierPub: worker.Public(),
		Signature:   worker.DualSign(selfDigest[:]),
	}
	if _, err := testLedger.VerifyAndSettle(receipt, worker.Public(), []PUCVerifierAttestation{selfAtt}); !errors.Is(err, ErrPUCInsufficientQuorum) {
		t.Fatalf("expected worker self-attestation to fail closed with ErrPUCInsufficientQuorum, got: %v", err)
	}
}

func TestWave122PUC_FastPathReplayBeforeSigVerifyAndWALPersistence(t *testing.T) {
	worker, err := GenerateScopedIdentity("puc_worker")
	if err != nil {
		t.Fatal(err)
	}
	v1, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatal(err)
	}
	v2, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	walPath := filepath.Join(t.TempDir(), "puc_ledger.wal.jsonl")
	cfg := PUCLedgerConfig{
		MinQuorum: 2,
		UnitRate:  25,
		MaxReward: 50000,
		TrustedVerifiers: map[string]PublicIdentity{
			v1.IDHex: v1.Public(),
			v2.IDHex: v2.Public(),
		},
		TimestampWindow: 24 * time.Hour,
		NowFunc:         func() time.Time { return now },
	}

	ledger, err := OpenPUCReceiptLedgerWAL(walPath, cfg)
	if err != nil {
		t.Fatalf("OpenPUCReceiptLedgerWAL: %v", err)
	}

	r1, _, _ := makeWave122SignedReceipt(t, worker, now.Unix()-60, 200)
	att1, err := SignPUCVerifierAttestation(v1, r1)
	if err != nil {
		t.Fatal(err)
	}
	att2, err := SignPUCVerifierAttestation(v2, r1)
	if err != nil {
		t.Fatal(err)
	}

	reward, err := ledger.VerifyAndSettle(r1, worker.Public(), []PUCVerifierAttestation{att1, att2})
	if err != nil {
		t.Fatalf("VerifyAndSettle(r1): %v", err)
	}
	if reward != 5000 {
		t.Fatalf("expected reward 5000, got %d", reward)
	}

	// CPU DoS Proof: replay with CORRUPTED signatures MUST return ErrPUCReceiptReplay
	// (NOT ErrPUCInvalidSignature), proving seenNonces is checked BEFORE PQ sig verify!
	corruptedReplay := *r1
	corruptedReplay.WorkerSig = DualSig{
		EdSig:  bytes.Repeat([]byte{0xde}, 64),
		DsaSig: bytes.Repeat([]byte{0xad}, 4627),
		SlhSig: bytes.Repeat([]byte{0xbe}, 17088),
	}
	if _, err := ledger.VerifyAndSettle(&corruptedReplay, worker.Public(), nil); !errors.Is(err, ErrPUCReceiptReplay) {
		t.Fatalf("expected fast-path ErrPUCReceiptReplay BEFORE signature verify, got: %v", err)
	}

	// Timestamp window check MUST also run BEFORE signature verification!
	staleReceipt, _, _ := makeWave122SignedReceipt(t, worker, now.Unix()-int64((25*time.Hour)/time.Second), 50)
	staleReceipt.WorkerSig = DualSig{} // empty/forged sig
	if _, err := ledger.VerifyAndSettle(staleReceipt, worker.Public(), nil); !errors.Is(err, ErrPUCTimestampOutOfWindow) {
		t.Fatalf("expected fast-path ErrPUCTimestampOutOfWindow BEFORE signature verify, got: %v", err)
	}

	// Close & reopen ledger from the same WAL file: balances and nonces MUST persist!
	if err := ledger.Close(); err != nil {
		t.Fatalf("ledger.Close: %v", err)
	}
	reopened, err := OpenPUCReceiptLedgerWAL(walPath, cfg)
	if err != nil {
		t.Fatalf("OpenPUCReceiptLedgerWAL(reopen): %v", err)
	}
	defer reopened.Close()

	if got := reopened.CreditBalance(worker.IDHex); got != 5000 {
		t.Fatalf("WAL reopen CreditBalance: got %d want 5000", got)
	}
	if !reopened.SeenNonce(r1.NonceHex) {
		t.Fatalf("WAL reopen lost settled nonce %s", r1.NonceHex)
	}
	if reopened.AcceptedCount() != 1 {
		t.Fatalf("WAL reopen AcceptedCount: got %d want 1", reopened.AcceptedCount())
	}
	// Replay after WAL reopen MUST STILL fail closed with ErrPUCReceiptReplay!
	if _, err := reopened.VerifyAndSettle(r1, worker.Public(), []PUCVerifierAttestation{att1, att2}); !errors.Is(err, ErrPUCReceiptReplay) {
		t.Fatalf("expected ErrPUCReceiptReplay after WAL reopen, got: %v", err)
	}

	// Second fresh receipt settles on top of persisted balance and survives another restart.
	r2, _, _ := makeWave122SignedReceipt(t, worker, now.Unix()-10, 40)
	att21, _ := SignPUCVerifierAttestation(v1, r2)
	att22, _ := SignPUCVerifierAttestation(v2, r2)
	reward2, err := reopened.VerifyAndSettle(r2, worker.Public(), []PUCVerifierAttestation{att21, att22})
	if err != nil || reward2 != 1000 {
		t.Fatalf("second receipt settle failed: reward=%d err=%v", reward2, err)
	}
	reopened2, err := OpenPUCReceiptLedgerWAL(walPath, cfg)
	if err != nil {
		t.Fatalf("third reopen: %v", err)
	}
	if got := reopened2.CreditBalance(worker.IDHex); got != 6000 || reopened2.AcceptedCount() != 2 {
		t.Fatalf("third reopen state mismatch: balance=%d count=%d", got, reopened2.AcceptedCount())
	}
}

func TestWave122PUC_ForgedTripleFamilySignaturesRejected(t *testing.T) {
	worker, err := GenerateScopedIdentity("puc_worker")
	if err != nil {
		t.Fatal(err)
	}
	v1, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ledger, err := NewPUCReceiptLedger(PUCLedgerConfig{
		MinQuorum: 1,
		UnitRate:  10,
		MaxReward: 10000,
		TrustedVerifiers: map[string]PublicIdentity{
			v1.IDHex: v1.Public(),
		},
		NowFunc: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	receipt, _, _ := makeWave122SignedReceipt(t, worker, now.Unix(), 50)
	att1, err := SignPUCVerifierAttestation(v1, receipt)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Forged Ed25519 worker signature
	badEd := *receipt
	badEd.WorkerSig.EdSig = append([]byte(nil), receipt.WorkerSig.EdSig...)
	badEd.WorkerSig.EdSig[0] ^= 0x01
	if _, err := ledger.VerifyAndSettle(&badEd, worker.Public(), []PUCVerifierAttestation{att1}); !errors.Is(err, ErrPUCInvalidSignature) {
		t.Fatalf("forged Ed25519 sig must fail with ErrPUCInvalidSignature, got: %v", err)
	}

	// 2. Forged ML-DSA-87 worker signature
	badDSA := *receipt
	badDSA.WorkerSig.DsaSig = append([]byte(nil), receipt.WorkerSig.DsaSig...)
	badDSA.WorkerSig.DsaSig[17] ^= 0x80
	if _, err := ledger.VerifyAndSettle(&badDSA, worker.Public(), []PUCVerifierAttestation{att1}); !errors.Is(err, ErrPUCInvalidSignature) {
		t.Fatalf("forged ML-DSA-87 sig must fail with ErrPUCInvalidSignature, got: %v", err)
	}

	// 3. Forged SLH-DSA-SHA2-128f worker signature
	badSLH := *receipt
	badSLH.WorkerSig.SlhSig = append([]byte(nil), receipt.WorkerSig.SlhSig...)
	badSLH.WorkerSig.SlhSig[100] ^= 0x40
	if _, err := ledger.VerifyAndSettle(&badSLH, worker.Public(), []PUCVerifierAttestation{att1}); !errors.Is(err, ErrPUCInvalidSignature) {
		t.Fatalf("forged SLH-DSA sig must fail with ErrPUCInvalidSignature, got: %v", err)
	}

	// 4. Forged verifier attestation ML-DSA-87 signature
	badAtt := att1
	badAtt.Signature.DsaSig = append([]byte(nil), att1.Signature.DsaSig...)
	badAtt.Signature.DsaSig[0] ^= 0xff
	if _, err := ledger.VerifyAndSettle(receipt, worker.Public(), []PUCVerifierAttestation{badAtt}); !errors.Is(err, ErrPUCInsufficientQuorum) {
		t.Fatalf("forged verifier attestation must fail with ErrPUCInsufficientQuorum, got: %v", err)
	}

	// Rejected attempts must NOT have consumed the nonce — original valid receipt still succeeds!
	if ledger.SeenNonce(receipt.NonceHex) {
		t.Fatalf("rejected forged attempts must not consume nonce")
	}
	if _, err := ledger.VerifyAndSettle(receipt, worker.Public(), []PUCVerifierAttestation{att1}); err != nil {
		t.Fatalf("valid receipt after rejected forgeries failed: %v", err)
	}
}

func TestWave122PUC_ComputeMarketplaceNoUnauthWithdrawAndAuthEnforced(t *testing.T) {
	// 1. Regression check: dead unauthenticated WithdrawBlindCredits method MUST NOT EXIST.
	if _, exists := reflect.TypeOf(&ComputeMarketplace{}).MethodByName("WithdrawBlindCredits"); exists {
		t.Fatalf("SECURITY REGRESSION: unauthenticated ComputeMarketplace.WithdrawBlindCredits still exists!")
	}
	if _, exists := reflect.TypeOf(&ComputeMarketplace{}).MethodByName("WithdrawBlindCreditsAuthorized"); !exists {
		t.Fatalf("ComputeMarketplace.WithdrawBlindCreditsAuthorized must exist")
	}

	// 2. Verify WithdrawBlindCreditsAuthorized rejects unauthenticated / forged withdrawals and accepts valid PQ DualSig.
	keys, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	mkt := NewComputeMarketplace()
	workerID, err := GenerateScopedIdentity("compute_worker")
	if err != nil {
		t.Fatal(err)
	}
	attackerID, err := GenerateScopedIdentity("compute_worker")
	if err != nil {
		t.Fatal(err)
	}
	wPub := workerID.Public()
	w, err := mkt.RegisterWorker(&ComputeWorker{
		Class: ParticipantBrowserWebGPU, Accelerator: "WebGPU", VRAMGB: 8, Identity: &wPub,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Fund worker balance via verified Freivalds task.
	A := []float64{1, 2, 3, 4}
	B := []float64{5, 6, 7, 8}
	C := []float64{19, 22, 43, 50}
	task, err := mkt.EnqueueTask(&MarketplaceTask{
		Kind: TaskFreivaldsMatMul, RewardMicros: Denom1Dollar, MatrixN: 2, MatrixA: A, MatrixB: B,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mkt.ClaimNextTask(w.WorkerID); err != nil {
		t.Fatal(err)
	}
	if _, err := mkt.SubmitAndVerify(VerifiedSubmissionReq{WorkerID: w.WorkerID, TaskID: task.TaskID, MatrixC: C}); err != nil {
		t.Fatal(err)
	}

	pk1, _ := keys.PublicKey(Denom1Dollar)
	blinded, _, err := NewBlindedVoucherRequest("2026-12", pk1)
	if err != nil {
		t.Fatal(err)
	}
	reqMap := map[uint64][][]byte{Denom1Dollar: {blinded}}

	// Nil signature -> rejected.
	if _, _, _, err := mkt.WithdrawBlindCreditsAuthorized(w.WorkerID, reqMap, keys, "nonce-nil", nil); !errors.Is(err, errWithdrawUnauthorized) {
		t.Fatalf("expected errWithdrawUnauthorized for nil sig, got: %v", err)
	}
	// Attacker's signature -> rejected.
	attackerSig := attackerID.DualSign(WorkerWithdrawSignBytes(w.WorkerID, Denom1Dollar, "nonce-attacker"))
	if _, _, _, err := mkt.WithdrawBlindCreditsAuthorized(w.WorkerID, reqMap, keys, "nonce-attacker", &attackerSig); !errors.Is(err, errWithdrawUnauthorized) {
		t.Fatalf("expected errWithdrawUnauthorized for wrong signer, got: %v", err)
	}
	// Legitimate worker PQ DualSig -> succeeds!
	goodSig := workerID.DualSign(WorkerWithdrawSignBytes(w.WorkerID, Denom1Dollar, "nonce-good"))
	withdrawn, rem, sigs, err := mkt.WithdrawBlindCreditsAuthorized(w.WorkerID, reqMap, keys, "nonce-good", &goodSig)
	if err != nil || withdrawn != Denom1Dollar || rem != 0 || len(sigs) != 1 {
		t.Fatalf("authorized withdrawal failed: withdrawn=%d rem=%d err=%v", withdrawn, rem, err)
	}
}

func TestWave122PUC_StripeCompletedAnalyticsWiredAndDeduplicated(t *testing.T) {
	sessions := map[string]map[string]any{
		"cs_test_wave122_paid_1": {
			"id":             "cs_test_wave122_paid_1",
			"object":         "checkout.session",
			"status":         "complete",
			"mode":           "payment",
			"payment_status": "paid",
			"currency":       "usd",
			"amount_total":   500,
			"metadata":       map[string]string{"application": "qveil", "plan_id": "vpn_monthly", "voucher_quota": "60"},
		},
		"cs_test_wave122_paid_2": {
			"id":             "cs_test_wave122_paid_2",
			"object":         "checkout.session",
			"status":         "complete",
			"mode":           "payment",
			"payment_status": "paid",
			"currency":       "usd",
			"amount_total":   5000,
			"metadata":       map[string]string{"application": "qveil", "plan_id": "zk_pack_50", "voucher_quota": "125"},
		},
		"cs_test_wave122_unpaid": {
			"id":             "cs_test_wave122_unpaid",
			"object":         "checkout.session",
			"status":         "open",
			"mode":           "payment",
			"payment_status": "unpaid",
			"currency":       "usd",
			"amount_total":   500,
			"metadata":       map[string]string{"application": "qveil", "plan_id": "vpn_monthly", "voucher_quota": "60"},
		},
	}

	stripeMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sid := strings.TrimPrefix(r.URL.Path, "/v1/checkout/sessions/")
		obj, ok := sessions[sid]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(obj)
	}))
	defer stripeMock.Close()

	analytics := NewPrivacyAnalytics()
	srv := &IssuerHTTPServer{
		StripeAPIBase:       stripeMock.URL,
		StripeAPIKey:        "sk_test_wave122",
		StripeReceiptSecret: []byte("wave122-receipt-secret-32bytes!!"),
		Analytics:           analytics,
	}

	// 1. Confirmed paid checkout increments StripeCompleted from 0 -> 1.
	rec1 := httptest.NewRecorder()
	srv.handleStripeSessionVerify(rec1, httptest.NewRequest(http.MethodGet, "/v1/billing/stripe-session?session_id=cs_test_wave122_paid_1", nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("paid session 1 returned HTTP %d: %s", rec1.Code, rec1.Body.String())
	}
	if got := analytics.StripeCompleted.Load(); got != 1 {
		t.Fatalf("expected StripeCompleted=1 after paid session 1, got %d", got)
	}

	// 2. Refreshing the same paid session MUST NOT double-count revenue analytics.
	rec1Dup := httptest.NewRecorder()
	srv.handleStripeSessionVerify(rec1Dup, httptest.NewRequest(http.MethodGet, "/v1/billing/stripe-session?session_id=cs_test_wave122_paid_1", nil))
	if rec1Dup.Code != http.StatusOK {
		t.Fatalf("paid session 1 refresh returned HTTP %d", rec1Dup.Code)
	}
	if got := analytics.StripeCompleted.Load(); got != 1 {
		t.Fatalf("expected StripeCompleted to stay 1 on refresh, got %d", got)
	}

	// 3. Unpaid checkout returns 402 and MUST NOT increment StripeCompleted.
	recUnpaid := httptest.NewRecorder()
	srv.handleStripeSessionVerify(recUnpaid, httptest.NewRequest(http.MethodGet, "/v1/billing/stripe-session?session_id=cs_test_wave122_unpaid", nil))
	if recUnpaid.Code != http.StatusPaymentRequired {
		t.Fatalf("expected 402 for unpaid session, got %d", recUnpaid.Code)
	}
	if got := analytics.StripeCompleted.Load(); got != 1 {
		t.Fatalf("unpaid session mutated StripeCompleted to %d", got)
	}

	// 4. Second distinct paid checkout increments StripeCompleted to 2 and reflects in Snapshot().
	rec2 := httptest.NewRecorder()
	srv.handleStripeSessionVerify(rec2, httptest.NewRequest(http.MethodGet, "/v1/billing/stripe-session?session_id=cs_test_wave122_paid_2", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("paid session 2 returned HTTP %d: %s", rec2.Code, rec2.Body.String())
	}
	if got := analytics.StripeCompleted.Load(); got != 2 {
		t.Fatalf("expected StripeCompleted=2, got %d", got)
	}
	snap := analytics.Snapshot()
	totals := snap["totals"].(map[string]uint64)
	if totals["stripeCheckoutsComplete"] != 2 {
		t.Fatalf("Snapshot stripeCheckoutsComplete=%d want 2", totals["stripeCheckoutsComplete"])
	}
}

func TestWave122PUC_QuantumBlockchainExternalRecord48ByteSHA3_384(t *testing.T) {
	worker, err := GenerateScopedIdentity("puc_worker")
	if err != nil {
		t.Fatal(err)
	}
	v1, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Unix()
	receipt, _, _ := makeWave122SignedReceipt(t, worker, now, 256)
	att1, err := SignPUCVerifierAttestation(v1, receipt)
	if err != nil {
		t.Fatal(err)
	}

	rec1, err := ToQuantumBlockchainRecord(
		receipt,
		WithQBRequester("puc1wave122requester"),
		WithQBCredits(2560),
		WithQBAttestations([]PUCVerifierAttestation{att1}),
	)
	if err != nil {
		t.Fatalf("ToQuantumBlockchainRecord: %v", err)
	}
	rec2, err := ToQuantumBlockchainRecord(
		receipt,
		WithQBRequester("puc1wave122requester"),
		WithQBCredits(2560),
		WithQBAttestations([]PUCVerifierAttestation{att1}),
	)
	if err != nil {
		t.Fatalf("ToQuantumBlockchainRecord(repeat): %v", err)
	}

	// All canonical quantum_blockchain roots MUST be exact 48-byte SHA3-384 (96 hex chars) and deterministic.
	for name, rootHex := range map[string]string{
		"AdapterProfileRootHex": rec1.AdapterProfileRootHex,
		"InputsDigestHex":       rec1.InputsDigestHex,
		"EnvironmentDigestHex":  rec1.EnvironmentDigestHex,
		"OutputsDigestHex":      rec1.OutputsDigestHex,
		"ClaimedResultRootHex":  rec1.ClaimedResultRootHex,
		"ExternalRecordRootHex": rec1.ExternalRecordRootHex,
		"DerivedJobIDHex":       rec1.DerivedJobIDHex,
		"ModelDatasetDigestHex": rec1.ModelDatasetDigestHex,
		"VerificationDigestHex": rec1.VerificationDigestHex,
	} {
		raw, err := hex.DecodeString(rootHex)
		if err != nil || len(raw) != QuantumBlockchainRootSize {
			t.Fatalf("%s must decode to exactly %d bytes (RootSize), got len=%d err=%v", name, QuantumBlockchainRootSize, len(raw), err)
		}
	}
	if rec1.ExternalRecordRoot != rec2.ExternalRecordRoot || rec1.DerivedJobID != rec2.DerivedJobID {
		t.Fatalf("ToQuantumBlockchainRecord is not deterministic")
	}
	if len(rec1.Nonce) != QuantumBlockchainNonceSize {
		t.Fatalf("Nonce length=%d want %d", len(rec1.Nonce), QuantumBlockchainNonceSize)
	}

	// Independently verify ExternalJobID formula matches quantum_blockchain/x/jobs/types.ExternalJobID bit-for-bit!
	// Keys sorted by encoded length then lex: "requester" (9 chars) before "external_record_root" (20 chars).
	var wantCBOR bytes.Buffer
	wantCBOR.WriteByte(0xa2) // map(2)
	wantCBOR.WriteByte(0x69) // text(9)
	wantCBOR.WriteString("requester")
	reqStr := "puc1wave122requester"
	wantCBOR.WriteByte(0x60 | byte(len(reqStr)))
	wantCBOR.WriteString(reqStr)
	wantCBOR.WriteByte(0x74) // text(20)
	wantCBOR.WriteString("external_record_root")
	wantCBOR.Write([]byte{0x58, 48}) // bytes(48)
	wantCBOR.Write(rec1.ExternalRecordRoot[:])
	wantJobIDInput := append(append([]byte(QuantumBlockchainExternalJobIDDomain), 0x00), wantCBOR.Bytes()...)
	wantJobID := sha3.Sum384(wantJobIDInput)
	if rec1.DerivedJobID != wantJobID {
		t.Fatalf("DerivedJobID mismatch vs canonical quantum_blockchain ExternalJobID:\ngot:  %x\nwant: %x", rec1.DerivedJobID, wantJobID)
	}

	// Mutating 1 bit of OutputMerkleRoot MUST change OutputsDigest, ClaimedResultRoot, ExternalRecordRoot, and DerivedJobID.
	mutated := *receipt
	mutated.OutputMerkleRoot[0] ^= 0x01
	recMut, err := ToQuantumBlockchainRecord(&mutated, WithQBRequester("puc1wave122requester"), WithQBCredits(2560))
	if err != nil {
		t.Fatal(err)
	}
	if recMut.OutputsDigest == rec1.OutputsDigest || recMut.ExternalRecordRoot == rec1.ExternalRecordRoot || recMut.DerivedJobID == rec1.DerivedJobID {
		t.Fatalf("1-bit OutputMerkleRoot change did not propagate to 48-byte SHA3-384 commitments")
	}

	// Verify SDK payload builders (SubmitExternalJob, CommitReceipt, AttestExternalReceipt) & tokenomics guardrails.
	submitPayload, err := rec1.BuildSubmitExternalJobPayload("puc1wave122requester", "1000", "50", "2000", QBJobDeadlines{
		FundingDeadlineHeight:      10,
		AssignmentDeadlineHeight:   20,
		ExecutionDeadlineHeight:    40,
		VerificationDeadlineHeight: 60,
		SettlementDeadlineHeight:   80,
		Sequence:                   1,
		ValidUntilHeight:           100,
	})
	if err != nil {
		t.Fatalf("BuildSubmitExternalJobPayload: %v", err)
	}
	if submitPayload.Schema != QuantumBlockchainSchemaV1 || submitPayload.Profile != QuantumBlockchainProfileClassicalOnly {
		t.Fatalf("unexpected SubmitExternalJob schema/profile: %+v", submitPayload)
	}
	if len(submitPayload.ManifestRootHex) != 96 || len(submitPayload.CapabilityRootHex) != 96 || len(submitPayload.VerificationStatementRootHex) != 96 {
		t.Fatalf("expected 96-hex (48-byte) roots in SubmitExternalJobPayload")
	}

	providerRoot := sha3.Sum384([]byte("provider-root-test"))
	commitPayload, err := rec1.BuildCommitReceiptPayload("puc1provider", providerRoot, 1, 16, 16)
	if err != nil {
		t.Fatalf("BuildCommitReceiptPayload: %v", err)
	}
	if len(commitPayload.ReceiptRootHex) != 96 || len(commitPayload.OutputRootHex) != 96 || len(commitPayload.TraceRootHex) != 96 {
		t.Fatalf("expected 96-hex (48-byte) roots in CommitReceiptPayload")
	}

	attestPayload, err := rec1.BuildAttestExternalReceiptPayload("puc1attestor", commitPayload.TraceRoot)
	if err != nil {
		t.Fatalf("BuildAttestExternalReceiptPayload: %v", err)
	}
	if len(attestPayload.EvidenceRootHex) != 96 || len(attestPayload.Attestations) != 1 {
		t.Fatalf("unexpected AttestExternalReceiptPayload: %+v", attestPayload)
	}

	// Tokenomics legal guardrail assertions: ZERO staking yield, ZERO consensus weight, ClaimBondApuc=="0".
	if rec1.ClaimBondApuc != "0" || rec1.SettlementModel != SettlementModelConsumptionOnly || rec1.StakingYieldBps != 0 || rec1.ConsensusWeight != 0 {
		t.Fatalf("tokenomics guardrail violation on QuantumBlockchainExternalRecord: %+v", rec1)
	}
	if submitPayload.StakingYieldBps != 0 || submitPayload.ConsensusWeight != 0 ||
		commitPayload.StakingYieldBps != 0 || commitPayload.ConsensusWeight != 0 ||
		attestPayload.StakingYieldBps != 0 || attestPayload.ConsensusWeight != 0 {
		t.Fatalf("tokenomics guardrail violation on SDK payloads")
	}
}

func TestWave122PUC_SolanaPQAnchorInstructionDiscriminatorAndBorshLayout(t *testing.T) {
	worker, err := GenerateScopedIdentity("puc_worker")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Unix()
	receipt, _, _ := makeWave122SignedReceipt(t, worker, now, 512)

	payer := makeRandomSolanaPubkeyB58(t)
	anchorPDA := makeRandomSolanaPubkeyB58(t)
	configPDA := makeRandomSolanaPubkeyB58(t)
	subATA := makeRandomSolanaPubkeyB58(t)
	treasuryATA := makeRandomSolanaPubkeyB58(t)

	ix, err := ToSolanaPQAnchorInstruction(
		receipt,
		SolanaTSOTCHKEPQCProgramID,
		payer,
		anchorPDA,
		WithSolanaTSASequence(424242),
		WithSolanaMetadataURI("puc://v1/georefine_quant/wave122"),
		WithSolanaAccounts(configPDA, SolanaTSOTCHKEMint, subATA, treasuryATA, ""),
	)
	if err != nil {
		t.Fatalf("ToSolanaPQAnchorInstruction: %v", err)
	}

	// 1. Exact Program ID matching QuantumFluxSolana declare_id!
	if ix.ProgramID != "3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu" {
		t.Fatalf("wrong programID: %s", ix.ProgramID)
	}

	// 2. Exact 8-byte Anchor discriminator: sha256("global:create_pq_anchor")[0..8]
	wantDiscSum := sha256.Sum256([]byte("global:create_pq_anchor"))
	if !bytes.Equal(ix.Discriminator[:], wantDiscSum[:8]) {
		t.Fatalf("Anchor discriminator mismatch: got %x want %x", ix.Discriminator[:], wantDiscSum[:8])
	}
	if !bytes.Equal(ix.Data[:8], wantDiscSum[:8]) {
		t.Fatalf("instruction data prefix mismatch vs Anchor discriminator")
	}

	// 3. Exact Borsh layout: [8B disc][32B root_hash][8B u64 LE tsa_sequence][4B u32 LE uri_len][uri bytes]
	wantURI := "puc://v1/georefine_quant/wave122"
	expectedLen := 8 + 32 + 8 + 4 + len(wantURI)
	if len(ix.Data) != expectedLen {
		t.Fatalf("Borsh data length=%d want %d", len(ix.Data), expectedLen)
	}
	if gotSeq := binary.LittleEndian.Uint64(ix.Data[40:48]); gotSeq != 424242 {
		t.Fatalf("Borsh tsa_sequence=%d want 424242", gotSeq)
	}
	if gotURILen := binary.LittleEndian.Uint32(ix.Data[48:52]); gotURILen != uint32(len(wantURI)) {
		t.Fatalf("Borsh uri len=%d want %d", gotURILen, len(wantURI))
	}
	if gotURI := string(ix.Data[52:]); gotURI != wantURI {
		t.Fatalf("Borsh uri=%q want %q", gotURI, wantURI)
	}

	// Round-trip decode check
	decRoot, decSeq, decURI, err := DecodeSolanaPQAnchorData(ix.Data)
	if err != nil {
		t.Fatalf("DecodeSolanaPQAnchorData: %v", err)
	}
	if decRoot != ix.RootHash || decSeq != 424242 || decURI != wantURI {
		t.Fatalf("Borsh round-trip mismatch: seq=%d uri=%q", decSeq, decURI)
	}

	// 4. Exact CreatePqAnchor 9-account order matching QuantumFluxSolana lib.rs
	wantNames := []string{
		"submitter", "config", "anchor", "tsotchke_mint",
		"submitter_token_account", "treasury_token_account",
		"referrer_token_account", "token_program", "system_program",
	}
	if len(ix.Accounts) != len(wantNames) {
		t.Fatalf("expected %d accounts, got %d", len(wantNames), len(ix.Accounts))
	}
	for i, name := range wantNames {
		if ix.Accounts[i].Name != name {
			t.Fatalf("account[%d] name=%q want %q", i, ix.Accounts[i].Name, name)
		}
	}
	if !ix.Accounts[0].IsSigner || !ix.Accounts[0].IsWritable || ix.Accounts[0].Pubkey != payer {
		t.Fatalf("submitter account meta invalid: %+v", ix.Accounts[0])
	}
	if ix.Accounts[2].Pubkey != anchorPDA || !ix.Accounts[2].IsWritable || ix.Accounts[2].IsSigner {
		t.Fatalf("anchor PDA account meta invalid: %+v", ix.Accounts[2])
	}
	// Omitted optional referrer uses Anchor programID placeholder (non-writable).
	if ix.Accounts[6].Pubkey != SolanaTSOTCHKEPQCProgramID || ix.Accounts[6].IsWritable {
		t.Fatalf("optional referrer placeholder invalid: %+v", ix.Accounts[6])
	}

	// 5. Fail-closed validations: oversized metadata_uri (>128B) & malformed pubkeys.
	if _, err := ToSolanaPQAnchorInstruction(receipt, SolanaTSOTCHKEPQCProgramID, payer, anchorPDA, WithSolanaMetadataURI(strings.Repeat("a", 129))); !errors.Is(err, ErrSolanaMetadataURITooLong) {
		t.Fatalf("expected ErrSolanaMetadataURITooLong for 129-byte URI, got: %v", err)
	}
	if _, err := ToSolanaPQAnchorInstruction(receipt, SolanaTSOTCHKEPQCProgramID, "not-a-valid-base58-0OIl", anchorPDA); !errors.Is(err, ErrInvalidSolanaPubkey) {
		t.Fatalf("expected ErrInvalidSolanaPubkey for bad payer, got: %v", err)
	}

	// 6. Tokenomics legal guardrail: one-way SPL burn-for-credits ONLY, ZERO staking yield, ZERO consensus weight.
	if ix.EconomicModel != SolanaEconomicModelBurnForCredits || ix.StakingYieldBps != 0 || ix.ConsensusWeight != 0 {
		t.Fatalf("Solana tokenomics guardrail violation: %+v", ix)
	}
}
