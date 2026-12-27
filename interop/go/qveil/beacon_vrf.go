package qveil

import (
	"context"
	"crypto/sha3"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"time"
)

// ============================================================================
// BEACON-ANCHORED UNBIASABLE VRF COMMITTEE & RELAY SELECTION
//
// Consumes the live ML-DSA-87 + SLH-DSA-SHAKE-128f quantum entropy beacon from
// https://api.tsotchke.net/v1/entropy/beacon to derive publicly verifiable,
// unbiasable, multi-ASN verifier committees for PUC dual-attestation and
// Q-Veil overlay mesh epoch routing.
// ============================================================================

// EntropyBeaconPulse represents a live pulse from api.tsotchke.net/v1/entropy/beacon.
type EntropyBeaconPulse struct {
	Sequence     uint64 `json:"sequence"`
	UtcISO       string `json:"utcIso"`
	PulseHashHex string `json:"pulseHashHex"`
	EntropyHex   string `json:"entropyHex"`
	SignatureHex string `json:"signatureHex"`
}

func (p *EntropyBeaconPulse) EffectivePulseHex() string {
	if p.PulseHashHex != "" {
		return p.PulseHashHex
	}
	return p.EntropyHex
}

// FetchLiveEntropyBeacon retrieves the latest quantum entropy pulse from api.tsotchke.net.
func FetchLiveEntropyBeacon(ctx context.Context, beaconURL string) (*EntropyBeaconPulse, error) {
	if beaconURL == "" {
		beaconURL = "https://api.tsotchke.net/v1/entropy/beacon"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, beaconURL, nil)
	if err != nil {
		return nil, err
	}
	cli := &http.Client{Timeout: 6 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("entropy beacon HTTP error")
	}
	var pulse EntropyBeaconPulse
	if err := json.NewDecoder(resp.Body).Decode(&pulse); err != nil {
		return nil, err
	}
	if pulse.EffectivePulseHex() == "" {
		return nil, errors.New("entropy beacon returned empty pulse")
	}
	return &pulse, nil
}

// SelectUnbiasableCommittee deterministically selects up to `committeeSize` verifier nodes
// from `candidates` using SHA3-256(beaconPulse || epoch || nodeID) while enforcing strict
// ASN diversity (at most 1 committee member per ASN when enough distinct ASNs exist).
func SelectUnbiasableCommittee(beaconPulseHex, epoch string, candidates []RelayDescriptor, committeeSize int) ([]RelayDescriptor, error) {
	if beaconPulseHex == "" || epoch == "" || committeeSize <= 0 {
		return nil, errors.New("beaconPulseHex, epoch, and positive committeeSize are required")
	}
	if len(candidates) == 0 {
		return nil, errors.New("no candidate nodes provided")
	}
	type scored struct {
		desc  RelayDescriptor
		score uint64
	}
	ranked := make([]scored, 0, len(candidates))
	for _, c := range candidates {
		h := sha3.New256()
		h.Write([]byte("qveil-puc-vrf-committee-v1:"))
		h.Write([]byte(beaconPulseHex))
		h.Write([]byte{0})
		h.Write([]byte(epoch))
		h.Write([]byte{0})
		h.Write([]byte(c.Identity.IDHex))
		sum := h.Sum(nil)
		ranked = append(ranked, scored{
			desc:  c,
			score: binary.BigEndian.Uint64(sum[:8]),
		})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score < ranked[j].score
		}
		return ranked[i].desc.Identity.IDHex < ranked[j].desc.Identity.IDHex
	})

	selected := make([]RelayDescriptor, 0, committeeSize)
	usedASN := make(map[uint32]bool)
	for _, item := range ranked {
		if len(selected) >= committeeSize {
			break
		}
		if item.desc.ASN != 0 && usedASN[item.desc.ASN] {
			continue // Strict multi-ASN anti-collusion diversity
		}
		if item.desc.ASN != 0 {
			usedASN[item.desc.ASN] = true
		}
		selected = append(selected, item.desc)
	}
	return selected, nil
}
