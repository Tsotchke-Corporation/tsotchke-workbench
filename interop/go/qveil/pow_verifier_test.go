package qveil

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
)

func TestPoWTrialVerifier(t *testing.T) {
	v := &PoWTrialVerifier{Epoch: "2026-12", DifficultyBits: 12, TrialQuota: 3}
	const challenge = "0123456789abcdef0123456789abcdef"

	var validReceipt string
	for nonce := 0; nonce < 1_000_000; nonce++ {
		nHex := fmt.Sprintf("%x", nonce)
		sum := sha256.Sum256([]byte("qveil-pow-v1:2026-12:" + challenge + ":" + nHex))
		if hasLeadingZeroBits(sum[:], 12) {
			validReceipt = "pow:2026-12:" + challenge + ":" + nHex
			break
		}
	}
	if validReceipt == "" {
		t.Fatal("failed to find 12-bit PoW solution")
	}

	quota, recID, err := v.VerifyPayment(context.Background(), validReceipt)
	if err != nil || quota != 3 || recID != "pow:2026-12:"+challenge {
		t.Fatalf("valid PoW rejected: quota=%d recID=%s err=%v", quota, recID, err)
	}

	// Adversarial: insufficient difficulty (higher requirement) MUST fail closed
	vHard := &PoWTrialVerifier{Epoch: "2026-12", DifficultyBits: 32, TrialQuota: 3}
	if _, _, err := vHard.VerifyPayment(context.Background(), validReceipt); err == nil {
		t.Fatal("SECURITY FAILURE: insufficient PoW difficulty was accepted!")
	}

	// Adversarial: wrong epoch MUST fail closed
	vEpoch := &PoWTrialVerifier{Epoch: "2027-01", DifficultyBits: 12, TrialQuota: 3}
	if _, _, err := vEpoch.VerifyPayment(context.Background(), validReceipt); err == nil {
		t.Fatal("SECURITY FAILURE: wrong PoW epoch was accepted!")
	}

	_ = hex.EncodeToString
}
