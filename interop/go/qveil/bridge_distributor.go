package qveil

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"sort"
	"sync"
)

// StealthBridgeDescriptor describes an unlisted Guard/Stealth bridge distributed only via
// voucher-gated consistent hashing (POST /v1/bridges/claim), preventing full-fleet enumeration.
type StealthBridgeDescriptor struct {
	RelayDescriptor
	SNI             string `json:"sni,omitempty"`
	RealityUpstream string `json:"realityUpstream,omitempty"`
	BridgeSecret    string `json:"bridgeSecret,omitempty"`
}

// BridgeDistributor partitions unlisted Stealth/REALITY Guard bridges into deterministic
// consistent-hash buckets keyed by HMAC-SHA3-256(secret, voucherNullifier).
// Each paid voucher always receives the exact same small subset (e.g. 2 bridges), so a censor
// cannot enumerate the full Guard fleet without purchasing many independent vouchers.
type BridgeDistributor struct {
	mu         sync.RWMutex
	secret     []byte
	bucketSize int
	bridges    []StealthBridgeDescriptor
}

// NewBridgeDistributor creates a voucher-gated bridge distributor.
func NewBridgeDistributor(bridges []StealthBridgeDescriptor, bucketSize int, secret []byte) (*BridgeDistributor, error) {
	if bucketSize <= 0 {
		bucketSize = 2
	}
	key := append([]byte(nil), secret...)
	if len(key) < 32 {
		key = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
			return nil, err
		}
	}
	copied := append([]StealthBridgeDescriptor(nil), bridges...)
	return &BridgeDistributor{
		secret:     key,
		bucketSize: bucketSize,
		bridges:    copied,
	}, nil
}

// UpdateBridges atomically replaces the active unlisted bridge pool (e.g. after dynamic-IP rotation).
func (bd *BridgeDistributor) UpdateBridges(bridges []StealthBridgeDescriptor) {
	bd.mu.Lock()
	bd.bridges = append([]StealthBridgeDescriptor(nil), bridges...)
	bd.mu.Unlock()
}

// ClaimForNullifier deterministically selects up to bucketSize bridges for a verified voucher nullifier.
// Repeated calls with the same voucher nullifier always return the exact same bridge subset.
func (bd *BridgeDistributor) ClaimForNullifier(nullifierHex string) ([]StealthBridgeDescriptor, error) {
	if nullifierHex == "" {
		return nil, errors.New("missing voucher nullifier")
	}
	bd.mu.RLock()
	pool := append([]StealthBridgeDescriptor(nil), bd.bridges...)
	k := bd.bucketSize
	secret := bd.secret
	bd.mu.RUnlock()

	if len(pool) == 0 {
		return nil, errors.New("no stealth bridges available")
	}
	if k > len(pool) {
		k = len(pool)
	}

	// Score each bridge with Rendezvous Hashing (HRW): HMAC-SHA3-256(secret, nullifier || ":" || bridge.Addr)
	type scored struct {
		score uint64
		b     StealthBridgeDescriptor
	}
	items := make([]scored, len(pool))
	for i, br := range pool {
		mac := hmac.New(func() hash.Hash { return sha3.New256() }, secret)
		mac.Write([]byte("qveil-bridge-hrw-v1:"))
		mac.Write([]byte(nullifierHex))
		mac.Write([]byte(":"))
		mac.Write([]byte(br.Addr))
		mac.Write([]byte(":"))
		mac.Write([]byte(br.Identity.IDHex))
		sum := mac.Sum(nil)
		items[i] = scored{score: binary.BigEndian.Uint64(sum[:8]), b: br}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].score != items[j].score {
			return items[i].score > items[j].score
		}
		return items[i].b.Addr < items[j].b.Addr
	})

	out := make([]StealthBridgeDescriptor, k)
	for i := 0; i < k; i++ {
		out[i] = items[i].b
	}
	return out, nil
}
