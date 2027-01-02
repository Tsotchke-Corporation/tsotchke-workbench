package qveil

import (
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

// ============================================================================
// Q-VEIL P2P OVERLAY GOSSIP & ANTI-ECLIPSE PEER TABLE (@Named666 Mesh Layer)
//
// Enables opt-in Client-as-Overlay-Node middle relays to discover each other
// without relying on a central directory, while defending against:
//   1. Sybil flooding: every announcement requires a valid RFC 9474 blind pass
//      (verified signature-only via VerifySignatureOnly so peers stay anonymous).
//   2. Eclipse attacks: hard cap of maxPeersPerSubnet (8) per IPv4 /16 and
//      maxPeersPerASN (16) per ASN, plus hard global cap (512).
//   3. Replay / stale routes: signed Unix timestamp + strict 15-minute TTL.
// ============================================================================

const (
	OverlayMaxPeers           = 512
	OverlayMaxPeersPerASN     = 16
	OverlayMaxPeersPerZeroASN = 8 // Hard cap on peers declaring ASN == 0 (anti-eclipse)
	OverlayMaxPeersPerPrefix  = 8 // Max peers per IPv4 /16 or IPv6 /48 prefix
	OverlayPeerTTL            = 15 * time.Minute
	OverlayGossipBatchSize    = 16 // Constant-size gossip exchange batch
)

// OverlayPeerAnnouncement is a dual-signed (Ed25519 + SLH-DSA + ML-DSA-87), blind-pass-gated
// P2P overlay middle-relay advertisement.
type OverlayPeerAnnouncement struct {
	Addr          string         `json:"addr"`
	Jurisdiction  string         `json:"jurisdiction"`
	ASN           uint32         `json:"asn"`
	TimestampUnix int64          `json:"timestampUnix"`
	Identity      PublicIdentity `json:"identity"`
	Voucher       AccessVoucher  `json:"voucher"`
	Signature     DualSig        `json:"signature"`
}

func overlayAnnouncementDigest(a *OverlayPeerAnnouncement) []byte {
	h := sha3.New256()
	h.Write([]byte("qveil-overlay-gossip-v1:"))
	h.Write([]byte(a.Addr))
	h.Write([]byte{0})
	h.Write([]byte(a.Jurisdiction))
	var buf [12]byte
	binary.BigEndian.PutUint32(buf[0:4], a.ASN)
	binary.BigEndian.PutUint64(buf[4:12], uint64(a.TimestampUnix))
	h.Write(buf[:])
	h.Write([]byte(a.Identity.IDHex))
	h.Write(a.Voucher.Signature)
	return h.Sum(nil)
}

// SignOverlayPeerAnnouncement creates a cryptographically signed, blind-pass-gated P2P overlay announcement.
func SignOverlayPeerAnnouncement(id *ScopedIdentity, addr, jurisdiction string, asn uint32, voucher *AccessVoucher) (*OverlayPeerAnnouncement, error) {
	if id == nil || voucher == nil || addr == "" {
		return nil, errors.New("identity, addr, and voucher are required")
	}
	ann := &OverlayPeerAnnouncement{
		Addr:          addr,
		Jurisdiction:  jurisdiction,
		ASN:           asn,
		TimestampUnix: time.Now().UTC().Unix(),
		Identity:      id.Public(),
		Voucher:       *voucher,
	}
	ann.Signature = id.DualSign(overlayAnnouncementDigest(ann))
	return ann, nil
}

// OverlayPeerTable maintains a Sybil-resistant, anti-eclipse P2P overlay middle-relay table.
type OverlayPeerTable struct {
	verifier      *VoucherVerifier
	multiVerifier *MultiEpochVoucherVerifier
	mu            sync.RWMutex
	peers         map[string]*OverlayPeerAnnouncement // keyed by Identity.IDHex
}

func NewOverlayPeerTable(verifier *VoucherVerifier) *OverlayPeerTable {
	return &OverlayPeerTable{
		verifier: verifier,
		peers:    make(map[string]*OverlayPeerAnnouncement),
	}
}

// SetMultiEpochVerifier attaches an optional MultiEpochVoucherVerifier so overlay gossip
// verifies blind passes across monthly epoch rollovers without burning passes.
func (t *OverlayPeerTable) SetMultiEpochVerifier(mv *MultiEpochVoucherVerifier) {
	t.mu.Lock()
	t.multiVerifier = mv
	t.mu.Unlock()
}

func ipNetworkPrefix(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return "v4:" + hex.EncodeToString(v4[:2])
	}
	if v6 := ip.To16(); v6 != nil {
		return "v6:" + hex.EncodeToString(v6[:6]) // IPv6 /48 prefix
	}
	return ""
}

// Admit verifies the announcement's blind pass, dual PQ signature, TTL freshness, and
// anti-eclipse ASN / /16 diversity caps before inserting into the gossip table.
func (t *OverlayPeerTable) Admit(ann *OverlayPeerAnnouncement, now time.Time) error {
	if ann == nil || ann.Addr == "" || ann.Identity.IDHex == "" {
		return errors.New("invalid overlay announcement")
	}
	// 1. Freshness check (reject expired or far-future announcements)
	age := now.UTC().Sub(time.Unix(ann.TimestampUnix, 0).UTC())
	if age > OverlayPeerTTL || age < -2*time.Minute {
		return errors.New("overlay announcement outside valid TTL window")
	}
	// 2. Blind-pass membership check (zero user identity, never burns pass)
	t.mu.RLock()
	mv := t.multiVerifier
	sv := t.verifier
	t.mu.RUnlock()
	if mv != nil {
		mv.mu.RLock()
		vv := mv.verifiers[ann.Voucher.Epoch]
		mv.mu.RUnlock()
		if vv == nil {
			return fmt.Errorf("overlay blind-pass membership rejected: unsupported or expired voucher epoch %q", ann.Voucher.Epoch)
		}
		if _, err := vv.VerifySignatureOnly(&ann.Voucher); err != nil {
			return errors.New("overlay blind-pass membership rejected: " + err.Error())
		}
	} else if sv != nil {
		if _, err := sv.VerifySignatureOnly(&ann.Voucher); err != nil {
			return errors.New("overlay blind-pass membership rejected: " + err.Error())
		}
	}
	// 3. Verify triple-signature (Ed25519 + SLH-DSA + ML-DSA-87)
	if err := DualVerify(ann.Identity, overlayAnnouncementDigest(ann), ann.Signature); err != nil {
		return errors.New("overlay announcement signature invalid: " + err.Error())
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	t.evictExpiredLocked(now)

	// Allow in-place refresh of an existing peer if timestamp is strictly newer
	if prev, exists := t.peers[ann.Identity.IDHex]; exists {
		if ann.TimestampUnix < prev.TimestampUnix {
			return errors.New("stale overlay announcement")
		}
		cp := *ann
		t.peers[ann.Identity.IDHex] = &cp
		return nil
	}

	// 4. Anti-eclipse diversity enforcement (global cap, ASN cap, ASN==0 cap, IPv4 /16 & IPv6 /48 cap)
	if len(t.peers) >= OverlayMaxPeers {
		return errors.New("overlay peer table full")
	}
	prefix := ipNetworkPrefix(ann.Addr)
	asnCount, zeroASNCount, prefixCount := 0, 0, 0
	for _, p := range t.peers {
		if ann.ASN != 0 && p.ASN == ann.ASN {
			asnCount++
		}
		if ann.ASN == 0 && p.ASN == 0 {
			zeroASNCount++
		}
		if prefix != "" && ipNetworkPrefix(p.Addr) == prefix {
			prefixCount++
		}
	}
	if ann.ASN != 0 && asnCount >= OverlayMaxPeersPerASN {
		return errors.New("anti-eclipse: ASN peer quota exceeded")
	}
	if ann.ASN == 0 && zeroASNCount >= OverlayMaxPeersPerZeroASN {
		return errors.New("anti-eclipse: undeclared ASN (0) peer quota exceeded")
	}
	if prefix != "" && prefixCount >= OverlayMaxPeersPerPrefix {
		return errors.New("anti-eclipse: IPv4 /16 or IPv6 /48 subnet quota exceeded")
	}

	cp := *ann
	t.peers[ann.Identity.IDHex] = &cp
	return nil
}

func (t *OverlayPeerTable) evictExpiredLocked(now time.Time) {
	cutoff := now.UTC().Add(-OverlayPeerTTL).Unix()
	for id, p := range t.peers {
		if p.TimestampUnix < cutoff {
			delete(t.peers, id)
		}
	}
}

// SampleGossipBatch returns up to OverlayGossipBatchSize cryptographically shuffled live peers.
func (t *OverlayPeerTable) SampleGossipBatch(now time.Time) []*OverlayPeerAnnouncement {
	t.mu.Lock()
	t.evictExpiredLocked(now)
	all := make([]*OverlayPeerAnnouncement, 0, len(t.peers))
	for _, p := range t.peers {
		cp := *p
		cp.Voucher = AccessVoucher{} // NEVER leak a peer's bearer AccessVoucher in public gossip responses!
		all = append(all, &cp)
	}
	t.mu.Unlock()

	// Deterministic sort then CSPRNG Fisher-Yates shuffle (uint32 modulo avoids negative index on 32-bit builds)
	sort.Slice(all, func(i, j int) bool { return all[i].Identity.IDHex < all[j].Identity.IDHex })
	for i := len(all) - 1; i > 0; i-- {
		var b [4]byte
		_, _ = rand.Read(b[:])
		j := int(binary.BigEndian.Uint32(b[:]) % uint32(i+1))
		all[i], all[j] = all[j], all[i]
	}
	if len(all) > OverlayGossipBatchSize {
		all = all[:OverlayGossipBatchSize]
	}
	return all
}

func (t *OverlayPeerTable) Count() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.peers)
}

func (t *OverlayPeerTable) MarshalGossipJSON(now time.Time) ([]byte, error) {
	return json.Marshal(t.SampleGossipBatch(now))
}
