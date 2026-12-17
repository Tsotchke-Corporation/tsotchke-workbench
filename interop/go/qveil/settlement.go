package qveil

import (
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"sort"
	"sync"
)

// OperatorSettlementLedger tracks privacy-preserving, double-spend-free voucher redemption receipts
// for community-operated RAM-only Guard/Exit relays. It NEVER records user IPs or payer identities—
// only the cryptographic nullifier hash + relay operator IDHex + epoch, producing a deterministic
// SHA3-256 Merkle root suitable for batch $TSOTCHKE / fiat operator payouts.
type OperatorSettlementLedger struct {
	Epoch string

	mu       sync.Mutex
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

// RecordRedemption records one verified RFC 9474 blind voucher redemption for a relay operator.
// Rejects duplicate nullifiers across the entire settlement epoch (zero double-claim fraud).
func (l *OperatorSettlementLedger) RecordRedemption(relayIDHex string, v *AccessVoucher) (string, error) {
	if relayIDHex == "" || v == nil {
		return "", errors.New("relayIDHex and voucher are required")
	}
	if v.Epoch != l.Epoch {
		return "", errors.New("voucher epoch does not match settlement ledger epoch")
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

// PayoutSummary returns deterministic per-operator redeemed voucher counts and a SHA3-256 Merkle root
// over all sorted redemption receipts for auditable on-chain / Squads treasury payout settlement.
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
		copy(level[i][:], b)
	}
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left
			if i+1 < len(level) {
				right = level[i+1]
			}
			h := sha3.New256()
			h.Write(left[:])
			h.Write(right[:])
			var node [32]byte
			copy(node[:], h.Sum(nil))
			next = append(next, node)
		}
		level = next
	}
	return counts, hex.EncodeToString(level[0][:])
}
