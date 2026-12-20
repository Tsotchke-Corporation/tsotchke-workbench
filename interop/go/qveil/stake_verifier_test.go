package qveil

import (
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

func TestSolanaComputeStakeVerifierEndToEndAndAdversarial(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const progID = "3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu"
	const pda = "StakePDA11111111111111111111111111111111111"

	buildAcct := func(staker ed25519.PublicKey, amount uint64, unlockTs int64) string {
		buf := make([]byte, 59)
		copy(buf[0:8], []byte{65, 128, 49, 36, 94, 194, 225, 151})
		copy(buf[8:40], staker)
		binary.LittleEndian.PutUint64(buf[40:48], amount)
		binary.LittleEndian.PutUint64(buf[48:56], uint64(unlockTs))
		return base64.StdEncoding.EncodeToString(buf)
	}

	var curOwner = progID
	var curData = buildAcct(pub, 500_000_000, time.Now().UTC().Add(14*24*time.Hour).Unix()) // 500 $TSOTCHKE locked 14d

	rpcMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]any{
				"value": map[string]any{
					"owner": curOwner,
					"data":  []string{curData, "base64"},
				},
			},
		})
	}))
	defer rpcMock.Close()

	ver := &SolanaComputeStakeVerifier{
		RPCURL:          rpcMock.URL,
		ProgramID:       progID,
		Epoch:           "2026-12",
		UnitsPerVoucher: 100_000_000, // 100 $TSOTCHKE per voucher -> 500 = 5 vouchers
	}

	sig := ed25519.Sign(priv, []byte("qveil-compute-stake-v1:2026-12:"+pda))
	receipt := "stake:2026-12:" + hex.EncodeToString(pub) + ":" + pda + ":" + hex.EncodeToString(sig)

	// 1. Valid locked 500 $TSOTCHKE stake -> returns quota=5 & deterministic epoch receiptID
	quota, recID, err := ver.VerifyPayment(context.Background(), receipt)
	if err != nil {
		t.Fatalf("valid compute stake rejected: %v", err)
	}
	if quota != 5 || recID != "stake:2026-12:"+hex.EncodeToString(pub) {
		t.Fatalf("unexpected quota=%d recID=%s", quota, recID)
	}

	// 2. Expired lockup MUST fail closed (prevents flash-loan / unlocked free-riding)
	curData = buildAcct(pub, 500_000_000, time.Now().UTC().Add(-1*time.Hour).Unix())
	if _, _, err := ver.VerifyPayment(context.Background(), receipt); err == nil {
		t.Fatal("SECURITY FAILURE: expired stake lockup was accepted!")
	}

	// 3. Wrong program owner MUST fail closed (defeats fake PDA spoofing)
	curData = buildAcct(pub, 500_000_000, time.Now().UTC().Add(14*24*time.Hour).Unix())
	curOwner = "FakeProgram11111111111111111111111111111111"
	if _, _, err := ver.VerifyPayment(context.Background(), receipt); err == nil {
		t.Fatal("SECURITY FAILURE: spoofed program owner was accepted!")
	}

	// 4. Forged 8-byte account discriminator MUST fail closed (defeats account-type confusion)
	curOwner = progID
	badBuf := make([]byte, 59)
	copy(badBuf[8:40], pub)
	binary.LittleEndian.PutUint64(badBuf[40:48], 500_000_000)
	binary.LittleEndian.PutUint64(badBuf[48:56], uint64(time.Now().UTC().Add(14*24*time.Hour).Unix()))
	curData = base64.StdEncoding.EncodeToString(badBuf)
	if _, _, err := ver.VerifyPayment(context.Background(), receipt); err == nil {
		t.Fatal("SECURITY FAILURE: forged account discriminator was accepted!")
	}
}
