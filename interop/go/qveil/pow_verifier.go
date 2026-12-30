package qveil

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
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
	mu              sync.RWMutex
	Epoch           string
	DifficultyBits  int    // Default 20 leading zero bits (~1-2s in browser WebCrypto)
	TrialQuota      int    // Default 3 free blind vouchers per solved PoW
	ChallengeSecret []byte // Optional HMAC-SHA256 key; when set, requires server-issued timestamped challenges (blocks offline GPU farming)
	ChallengeTTL    time.Duration
}

// GetEpoch returns the active PoW epoch safely under lock.
func (p *PoWTrialVerifier) GetEpoch() string {
	p.mu.RLock()
	ep := p.Epoch
	p.mu.RUnlock()
	return ep
}

// SetEpoch updates the active PoW epoch safely under lock during monthly rollover.
func (p *PoWTrialVerifier) SetEpoch(epoch string) {
	p.mu.Lock()
	p.Epoch = epoch
	p.mu.Unlock()
}

// IssueChallenge mints a 32-hex-char server-bound challenge tied to a 5-minute window:
//
//	challengeHex = rand16hex(16 chars) || hmac16hex(16 chars)
//	mac = HMAC-SHA256(ChallengeSecret, "qveil-pow-chal-v1:" || epoch || ":" || bucket || ":" || rand16hex)[:8]
func (p *PoWTrialVerifier) IssueChallenge(now time.Time) (string, error) {
	if len(p.ChallengeSecret) < 16 {
		var chal [16]byte
		if _, err := rand.Read(chal[:]); err != nil {
			return "", err
		}
		return hex.EncodeToString(chal[:]), nil
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	rndHex := hex.EncodeToString(rnd[:])
	ttl := p.ChallengeTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	bucket := now.UTC().Unix() / int64(ttl.Seconds())
	return rndHex + p.signChallengeBucket(rndHex, bucket), nil
}

func (p *PoWTrialVerifier) signChallengeBucket(rndHex string, bucket int64) string {
	mac := hmac.New(sha256.New, p.ChallengeSecret)
	mac.Write([]byte("qveil-pow-chal-v1:"))
	mac.Write([]byte(p.GetEpoch()))
	mac.Write([]byte(":"))
	mac.Write([]byte(strconv.FormatInt(bucket, 10)))
	mac.Write([]byte(":"))
	mac.Write([]byte(rndHex))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

func (p *PoWTrialVerifier) verifyChallenge(challengeHex string, now time.Time) error {
	if len(p.ChallengeSecret) < 16 {
		return nil
	}
	if len(challengeHex) != 32 {
		return errors.New("invalid server challenge length")
	}
	rndHex, gotMac := challengeHex[:16], challengeHex[16:]
	ttl := p.ChallengeTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	curBucket := now.UTC().Unix() / int64(ttl.Seconds())
	// Accept current or immediately preceding bucket to avoid edge-of-window rejections
	for _, b := range []int64{curBucket, curBucket - 1} {
		want := p.signChallengeBucket(rndHex, b)
		if hmac.Equal([]byte(gotMac), []byte(want)) {
			return nil
		}
	}
	return errors.New("FAIL-CLOSED: PoW challenge is expired or not server-issued (fetch GET /v1/pow/challenge)")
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
	activeEpoch := p.GetEpoch()
	if activeEpoch != "" && epoch != activeEpoch {
		return 0, "", fmt.Errorf("PoW epoch %q != active epoch %q", epoch, activeEpoch)
	}
	if len(challengeHex) != 32 {
		return 0, "", errors.New("challengeHex must be 32 hex chars (16 bytes)")
	}
	if _, err := hex.DecodeString(challengeHex); err != nil {
		return 0, "", errors.New("invalid challengeHex")
	}
	if err := p.verifyChallenge(challengeHex, time.Now()); err != nil {
		return 0, "", err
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
	// Key receipt ID strictly on (epoch, challengeHex) — NOT nonceHex — so one server challenge
	// can NEVER be mined with multiple nonces to farm unlimited free passes!
	return quota, "pow:" + epoch + ":" + challengeHex, nil
}

// SolvePoWTrialWithChallenge mines a valid SHA-256 Hashcash receipt for a specific challengeHex.
func SolvePoWTrialWithChallenge(epoch, chalHex string, difficultyBits int) (string, error) {
	if epoch == "" {
		epoch = time.Now().UTC().Format("2006-01")
	}
	if difficultyBits <= 0 {
		difficultyBits = 20
	}
	if len(chalHex) != 32 {
		var chal [16]byte
		if _, err := rand.Read(chal[:]); err != nil {
			return "", err
		}
		chalHex = hex.EncodeToString(chal[:])
	}
	prefix := "qveil-pow-v1:" + epoch + ":" + chalHex + ":"
	workers := runtime.NumCPU()
	if workers < 1 {
		workers = 1
	}
	if workers > 8 {
		workers = 8
	}
	var found atomic.Bool
	resCh := make(chan string, 1)
	for w := 0; w < workers; w++ {
		go func(start uint64) {
			for nonce := start; !found.Load(); nonce += uint64(workers) {
				nonceHex := strconv.FormatUint(nonce, 16)
				sum := sha256.Sum256([]byte(prefix + nonceHex))
				if hasLeadingZeroBits(sum[:], difficultyBits) {
					if found.CompareAndSwap(false, true) {
						resCh <- "pow:" + epoch + ":" + chalHex + ":" + nonceHex
					}
					return
				}
			}
		}(uint64(w))
	}
	return <-resCh, nil
}

// SolvePoWTrial mines a valid 20-bit SHA-256 Hashcash receipt ("pow:<epoch>:<challengeHex>:<nonceHex>")
// locally in ~100ms so desktop users can 1-click connect with zero account or payment friction.
func SolvePoWTrial(epoch string, difficultyBits int) (string, error) {
	return SolvePoWTrialWithChallenge(epoch, "", difficultyBits)
}

// SolvePoWTrialForIssuer fetches a server-signed HMAC challenge from GET <issuerURL>/v1/pow/challenge
// before mining the Hashcash proof (falling back to a local challenge if the server is older).
func SolvePoWTrialForIssuer(ctx context.Context, issuerURL, fallbackEpoch string, fallbackDiff int) (string, error) {
	epoch := fallbackEpoch
	diff := fallbackDiff
	chalHex := ""
	if issuerURL != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(issuerURL, "/")+"/v1/pow/challenge", nil)
		if err == nil {
			client := &http.Client{Timeout: 8 * time.Second}
			if resp, err := client.Do(req); err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					var ch struct {
						Epoch          string `json:"epoch"`
						DifficultyBits int    `json:"difficultyBits"`
						ChallengeHex   string `json:"challengeHex"`
					}
					if json.NewDecoder(resp.Body).Decode(&ch) == nil && len(ch.ChallengeHex) == 32 {
						if ch.Epoch != "" {
							epoch = ch.Epoch
						}
						if ch.DifficultyBits > 0 {
							diff = ch.DifficultyBits
						}
						chalHex = ch.ChallengeHex
					}
				}
			}
		}
	}
	return SolvePoWTrialWithChallenge(epoch, chalHex, diff)
}
