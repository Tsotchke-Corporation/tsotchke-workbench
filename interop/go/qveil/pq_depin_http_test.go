package qveil

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type pqDepinTestVerifier struct{}

func (pqDepinTestVerifier) VerifyPayment(_ context.Context, receipt string) (int, string, error) {
	return 4, "test:" + receipt, nil
}

func TestZeroRSAPQVoucherAndDePINRelayBondEndpoints(t *testing.T) {
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, pqDepinTestVerifier{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// Mock Solana RPC for DePIN Relay Bond (role == 1 vs role == 0)
	opPub, opPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const progID = "3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP"
	const pda = "RelayBondPDA1111111111111111111111111111111"

	buildAcct := func(amount uint64, unlockTs int64, role byte) string {
		buf := make([]byte, 59)
		copy(buf[0:8], []byte{65, 128, 49, 36, 94, 194, 225, 151})
		copy(buf[8:40], opPub)
		binary.LittleEndian.PutUint64(buf[40:48], amount)
		binary.LittleEndian.PutUint64(buf[48:56], uint64(unlockTs))
		buf[56] = role
		return base64.StdEncoding.EncodeToString(buf)
	}

	curData := buildAcct(10_000_000_000, time.Now().UTC().Add(30*24*time.Hour).Unix(), 1) // 10k $TSOTCHKE, role=1
	rpcMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": 1,
			"result": map[string]any{
				"value": map[string]any{"owner": progID, "data": []string{curData, "base64"}},
			},
		})
	}))
	defer rpcMock.Close()

	srv.RelayBondVerifier = &SolanaRelayBondVerifier{
		RPCURL:       rpcMock.URL,
		ProgramID:    progID,
		Epoch:        "2026-12",
		MinBondUnits: 10_000_000_000,
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// --- PART 1: Zero-RSA PQ Anonymous Vouchers (SHA3-256 + SLH-DSA + ML-DSA-87) ---
	c1, err := NewPQVoucherCommitment("2026-12")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := NewPQVoucherCommitment("2026-12")
	if err != nil {
		t.Fatal(err)
	}
	mintBody, _ := json.Marshal(map[string]any{
		"paymentReceipt": "rcpt-pq-001",
		"commitments":    []string{hex.EncodeToString(c1.Leaf[:]), hex.EncodeToString(c2.Leaf[:])},
	})
	resp, err := http.Post(ts.URL+"/v1/pq-vouchers/mint", "application/json", bytes.NewReader(mintBody))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PQ voucher mint failed: err=%v status=%v", err, resp)
	}
	var mintOut struct {
		Scheme string                `json:"scheme"`
		Epoch  string                `json:"epoch"`
		Batch  SignedPQVoucherBatch  `json:"batch"`
		Proofs [][]MerkleProofStep   `json:"proofs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&mintOut); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(mintOut.Proofs) != 2 {
		t.Fatalf("expected 2 PQ proofs, got %d", len(mintOut.Proofs))
	}

	// Redeem PQ voucher #1 -> HTTP 200 valid=true
	v1 := PQAnonymousVoucher{
		Epoch:     "2026-12",
		Salt:      c1.Salt,
		Nullifier: c1.Nullifier,
		Proof:     mintOut.Proofs[0],
		Batch:     mintOut.Batch,
	}
	v1JSON, _ := json.Marshal(v1)
	vResp1, err := http.Post(ts.URL+"/v1/pq-vouchers/verify", "application/json", bytes.NewReader(v1JSON))
	if err != nil || vResp1.StatusCode != http.StatusOK {
		t.Fatalf("PQ voucher verify #1 failed: err=%v status=%v", err, vResp1)
	}
	vResp1.Body.Close()

	// Replay PQ voucher #1 -> MUST fail closed (HTTP 403)
	vResp2, err := http.Post(ts.URL+"/v1/pq-vouchers/verify", "application/json", bytes.NewReader(v1JSON))
	if err != nil || vResp2.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: PQ voucher replay was not rejected (status=%d)", vResp2.StatusCode)
	}
	vResp2.Body.Close()

	// --- PART 2: Sybil-Resistant DePIN Relay Self-Registration (role == 1) ---
	relayID, err := GenerateScopedIdentity("guard_relay")
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(opPriv, []byte("qveil-compute-stake-v1:2026-12:"+pda))
	bondReceipt := "stake:2026-12:" + hex.EncodeToString(opPub) + ":" + pda + ":" + hex.EncodeToString(sig)

	regReq, _ := json.Marshal(map[string]any{
		"bondReceipt": bondReceipt,
		"relay": RelayDescriptor{
			Role:         "guard",
			Addr:         "198.51.100.10:8443",
			Jurisdiction: "CH",
			ASN:          64512,
			Identity:     relayID.Public(),
		},
	})
	regResp, err := http.Post(ts.URL+"/v1/relays/register", "application/json", bytes.NewReader(regReq))
	if err != nil || regResp.StatusCode != http.StatusOK {
		t.Fatalf("valid DePIN relay register failed: err=%v status=%v", err, regResp)
	}
	regResp.Body.Close()

	// Adversarial: role == 0 (regular Compute/VPN staker, NOT a DePIN Relay Bond) MUST fail closed!
	curData = buildAcct(10_000_000_000, time.Now().UTC().Add(30*24*time.Hour).Unix(), 0)
	badResp, err := http.Post(ts.URL+"/v1/relays/register", "application/json", bytes.NewReader(regReq))
	if err != nil || badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: role=0 staker allowed to register relay (status=%d)", badResp.StatusCode)
	}
	badResp.Body.Close()
}
