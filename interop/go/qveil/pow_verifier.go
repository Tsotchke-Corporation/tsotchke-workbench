package qveil

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ============================================================================
// HASHCASH SHA-256 PROOF-OF-WORK FREE TRIAL VERIFIER (ZERO PII, ZERO CAPTCHA)
//
// Receipt format:
//   "pow:<epoch>:<challengeHex32>:<nonceHex>"
//
// Verifies SHA-256("qveil-pow-v1:" + epoch + ":" + challengeHex + ":" + nonceHex)
// has at least `DifficultyBits` (default 20 = ~1M hashes ≈ 1-2s in browser) leading
// zero bits, and returns quota = TrialQuota (default 3 free unlinkable blind vouchers).
// Atomic receipt nullifier in IssuerHTTPServer ensures each solved PoW is single-use.
// ============================================================================

type PoWTrialVerifier struct {
	Epoch          string
	DifficultyBits int // Default 20 leading zero bits (~1-2s in browser WebCrypto)
	TrialQuota     int // Default 3 free blind vouchers per solved PoW
}

func hasLeadingZeroBits(hash []byte, bits int) bool {
	fullBytes := bits / 8
	remBits := bits % 8
	for i := 0; i < fullBytes; i++ {
		if hash[i] != 0 {
			return false
		}
	}
	if remBits > 0 {
		mask := byte(0xff << (8 - remBits))
		if (hash[fullBytes] & mask) != 0 {
			return false
		}
	}
	return true
}

func (p *PoWTrialVerifier) VerifyPayment(_ context.Context, receipt string) (int, string, error) {
	if !strings.HasPrefix(receipt, "pow:") {
		return 0, "", errors.New("not a PoW trial receipt")
	}
	parts := strings.Split(receipt, ":")
	if len(parts) != 4 {
		return 0, "", errors.New("invalid PoW receipt format")
	}
	epoch, challengeHex, nonceHex := parts[1], parts[2], parts[3]
	if p.Epoch != "" && epoch != p.Epoch {
		return 0, "", fmt.Errorf("PoW epoch %q != active epoch %q", epoch, p.Epoch)
	}
	if len(challengeHex) != 32 {
		return 0, "", errors.New("challengeHex must be 32 hex chars (16 bytes)")
	}
	if _, err := hex.DecodeString(challengeHex); err != nil {
		return 0, "", errors.New("invalid challengeHex")
	}
	if len(nonceHex) == 0 || len(nonceHex) > 32 {
		return 0, "", errors.New("invalid nonceHex")
	}
	diff := p.DifficultyBits
	if diff <= 0 {
		diff = 20
	}
	quota := p.TrialQuota
	if quota <= 0 {
		quota = 3
	}
	sum := sha256.Sum256([]byte("qveil-pow-v1:" + epoch + ":" + challengeHex + ":" + nonceHex))
	if !hasLeadingZeroBits(sum[:], diff) {
		return 0, "", fmt.Errorf("FAIL-CLOSED: insufficient PoW difficulty (need %d leading zero bits)", diff)
	}
	return quota, "pow:" + epoch + ":" + challengeHex + ":" + nonceHex, nil
}
