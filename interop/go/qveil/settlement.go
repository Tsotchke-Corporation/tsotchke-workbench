package qveil

import (
	"crypto/rsa"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

// OperatorSettlementLedger tracks privacy-preserving, double-spend-free voucher redemption receipts
// for community-operated RAM-only Guard/Exit relays. It NEVER records user IPs or payer identities—
// only the cryptographic nullifier hash + relay operator IDHex + epoch, producing a deterministic
// domain-separated SHA3-256 Merkle root suitable for batch $TSOTCHKE / fiat operator payouts.
type OperatorSettlementLedger struct {
	Epoch string

	mu       sync.Mutex
	verifier blindrsa.Verifier
	hasPK    bool
	seenNull map[string]struct{}
	counts   map[string]uint64
	receipts []string
}

func NewOperatorSettlementLedger(epoch string) *OperatorSettlementLedger {
	return &OperatorSettlementLedger{
		Epoch:    epoch,
		seenNull: make(map[string]struct{}),
		counts:   make(map[string]uint64),
	}
}

// NewVerifiedOperatorSettlementLedger binds the ledger to the Issuer's RSA public key so every
// RecordRedemption call cryptographically verifies the RFC 9474 blind signature before crediting
// a relay operator (prevents fabricated-voucher payout fraud).
func NewVerifiedOperatorSettlementLedger(epoch string, issuerPK *rsa.PublicKey) (*OperatorSettlementLedger, error) {
	if issuerPK == nil {
		return nil, errors.New("issuer public key is required")
	}
	v, err := blindrsa.NewVerifier(blindrsa.SHA384PSSRandomized, issuerPK)
	if err != nil {
		return nil, err
	}
	l := NewOperatorSettlementLedger(epoch)
	l.verifier = v
	l.hasPK = true
	return l, nil
}

// RecordRedemption records one verified RFC 9474 blind voucher redemption for a relay operator.
// Rejects forged signatures (when bound to an issuer PK) and duplicate nullifiers across the epoch.
func (l *OperatorSettlementLedger) RecordRedemption(relayIDHex string, v *AccessVoucher) (string, error) {
	if relayIDHex == "" || v == nil {
		return "", errors.New("relayIDHex and voucher are required")
	}
	if len(v.PreparedMessage) == 0 || len(v.Signature) == 0 {
		return "", errors.New("settlement rejected: empty voucher message or signature")
	}
	if v.Epoch != l.Epoch {
		return "", errors.New("voucher epoch does not match settlement ledger epoch")
	}
	if l.hasPK {
		if err := l.verifier.Verify(v.PreparedMessage, v.Signature); err != nil {
			return "", fmt.Errorf("settlement rejected: invalid RFC 9474 voucher signature: %w", err)
		}
	}
	nh := sha3.Sum256(v.PreparedMessage)
	nullKey := hex.EncodeToString(nh[:])

	l.mu.Lock()
	defer l.mu.Unlock()
	if _, dup := l.seenNull[nullKey]; dup {
		return "", errors.New("settlement rejected: voucher nullifier already claimed")
	}
	l.seenNull[nullKey] = struct{}{}
	l.counts[relayIDHex]++

	rh := sha3.New256()
	rh.Write([]byte("qveil-settlement-v1:" + l.Epoch + ":" + relayIDHex + ":"))
	rh.Write(nh[:])
	receiptHex := hex.EncodeToString(rh.Sum(nil))
	l.receipts = append(l.receipts, receiptHex)
	return receiptHex, nil
}

// PayoutSummary returns deterministic per-operator redeemed voucher counts and a domain-separated
// SHA3-256 Merkle root (0x00 leaf prefix, 0x01 internal node prefix, odd-tail promotion with no
// CVE-2012-2459 leaf duplication) over all sorted redemption receipts.
func (l *OperatorSettlementLedger) PayoutSummary() (counts map[string]uint64, merkleRootHex string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	counts = make(map[string]uint64, len(l.counts))
	for k, v := range l.counts {
		counts[k] = v
	}
	if len(l.receipts) == 0 {
		h := sha3.Sum256([]byte("qveil-settlement-empty:" + l.Epoch))
		return counts, hex.EncodeToString(h[:])
	}

	sorted := append([]string(nil), l.receipts...)
	sort.Strings(sorted)
	level := make([][32]byte, len(sorted))
	for i, hexStr := range sorted {
		b, _ := hex.DecodeString(hexStr)
		lh := sha3.New256()
		lh.Write([]byte{0x00}) // RFC 6962 leaf domain separation
		lh.Write(b)
		copy(level[i][:], lh.Sum(nil))
	}
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 >= len(level) {
				// Domain-separated 0x02 odd-tail promotion (prevents second-preimage / CVE-2012-2459)
				oh := sha3.New256()
				oh.Write([]byte{0x02})
				oh.Write(level[i][:])
				var oddNode [32]byte
				copy(oddNode[:], oh.Sum(nil))
				next = append(next, oddNode)
				continue
			}
			h := sha3.New256()
			h.Write([]byte{0x01}) // RFC 6962 internal node domain separation
			h.Write(level[i][:])
			h.Write(level[i+1][:])
			var node [32]byte
			copy(node[:], h.Sum(nil))
			next = append(next, node)
		}
		level = next
	}
	return counts, hex.EncodeToString(level[0][:])
}
