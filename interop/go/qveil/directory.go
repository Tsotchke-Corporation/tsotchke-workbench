package qveil

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"
)

// RelayDescriptor describes a single RAM-only Q-Veil Guard or Exit relay in the signed directory.
type RelayDescriptor struct {
	Role          string         `json:"role"`                    // "guard" or "exit"
	Addr          string         `json:"addr"`                    // host:port (TCP)
	QuicAddr      string         `json:"quicAddr"`                // optional host:port (UDP QUIC / HTTP/3)
	RealityAddr   string         `json:"realityAddr,omitempty"`   // optional host:443 (TCP TLS 1.3 REALITY fallback)
	RealitySNI    string         `json:"realitySni,omitempty"`    // optional same-ASN target SNI for REALITY
	RealitySecret string         `json:"realitySecret,omitempty"` // optional bridge secret for REALITY SessionId auth
	Draining      bool           `json:"draining,omitempty"`      // true when relay is draining for zero-downtime maintenance
	Region        string         `json:"region"`                  // e.g. "eu-zurich", "is-reykjavik", "us-va"
	Jurisdiction  string         `json:"jurisdiction"`            // ISO-3166-1 alpha-2, e.g. "CH", "IS", "SE"
	ASN           uint32         `json:"asn"`                     // Autonomous System Number (enforces distinct network operators)
	Identity      PublicIdentity `json:"identity"`
}

// DirectoryPayload is the canonical body signed by the Directory Authority's Ed25519 + ML-DSA-87 keys.
type DirectoryPayload struct {
	Version                 string            `json:"version"`
	Epoch                   string            `json:"epoch"`
	PreviousEpoch           string            `json:"previousEpoch,omitempty"`           // Grace-window epoch so month-end vouchers stay valid across rollover
	PreviousIssuerRSAPubDER string            `json:"previousIssuerRsaPubDer,omitempty"` // base64 PKIX DER for PreviousEpoch
	IssuedAtUnix            int64             `json:"issuedAtUnix"`
	ExpiresAtUnix           int64             `json:"expiresAtUnix"`
	IssuerRSAPubDER         string            `json:"issuerRsaPubDer"` // base64 PKIX DER for RFC 9474 voucher blinding
	Relays                  []RelayDescriptor `json:"relays"`
}

// SignedDirectory wraps a DirectoryPayload with a dual classical (Ed25519) + post-quantum (ML-DSA-87) signature.
type SignedDirectory struct {
	Payload   DirectoryPayload `json:"payload"`
	Authority PublicIdentity   `json:"authority"`
	Sigs      DualSig          `json:"sigs"`
}

// SignDirectory signs a DirectoryPayload using the Directory Authority's dual Ed25519 + ML-DSA-87 keys.
func SignDirectory(payload DirectoryPayload, authority *ScopedIdentity) (*SignedDirectory, error) {
	if authority == nil {
		return nil, errors.New("missing directory authority identity")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	sigs := authority.DualSign(raw)
	return &SignedDirectory{
		Payload:   payload,
		Authority: authority.Public(),
		Sigs:      sigs,
	}, nil
}

// VerifyDirectory verifies the dual Ed25519 + ML-DSA-87 signature against a pinned Directory Authority key
// and enforces expiration. Never trusts unpinned authorities.
func VerifyDirectory(sd *SignedDirectory, pinnedAuthorityIDHex string, now time.Time) (*rsa.PublicKey, error) {
	if sd == nil {
		return nil, errors.New("nil signed directory")
	}
	if pinnedAuthorityIDHex == "" {
		return nil, errors.New("FAIL-CLOSED: pinnedAuthorityIDHex is required")
	}
	if sd.Authority.IDHex != pinnedAuthorityIDHex {
		return nil, fmt.Errorf("directory authority mismatch: got %s want pinned %s", sd.Authority.IDHex, pinnedAuthorityIDHex)
	}
	if now.Unix() > sd.Payload.ExpiresAtUnix {
		return nil, errors.New("signed directory has expired")
	}
	raw, err := json.Marshal(sd.Payload)
	if err != nil {
		return nil, err
	}
	if err := DualVerify(sd.Authority, raw, sd.Sigs); err != nil {
		return nil, fmt.Errorf("directory dual signature invalid: %w", err)
	}

	var rsaPub *rsa.PublicKey
	if sd.Payload.IssuerRSAPubDER != "" {
		der, err := base64.StdEncoding.DecodeString(sd.Payload.IssuerRSAPubDER)
		if err != nil {
			return nil, fmt.Errorf("decode issuer RSA pubkey: %w", err)
		}
		pubAny, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, fmt.Errorf("parse issuer RSA pubkey: %w", err)
		}
		var ok bool
		rsaPub, ok = pubAny.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("issuer public key is not RSA")
		}
	}
	return rsaPub, nil
}

// EncodeRSAPublicKeyDER encodes an *rsa.PublicKey as base64 PKIX DER for inclusion in DirectoryPayload.
func EncodeRSAPublicKeyDER(pk *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pk)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// SelectTwoHopCircuit picks a (Guard, Exit) pair from a verified directory while strictly enforcing:
// 1. Distinct NodeIDs (Guard.Identity.IDHex != Exit.Identity.IDHex)
// 2. Distinct Jurisdictions (Guard.Jurisdiction != Exit.Jurisdiction)
// 3. Distinct Network Operators / ASNs (Guard.ASN != Exit.ASN)
// Fails closed if no compliant 2-hop pair exists.
func SelectTwoHopCircuit(dir *DirectoryPayload, preferGuardJurisdiction, preferExitJurisdiction string) (guard RelayDescriptor, exit RelayDescriptor, err error) {
	if dir == nil {
		return guard, exit, errors.New("nil directory payload")
	}
	var guards, exits []RelayDescriptor
	for _, r := range dir.Relays {
		if r.Draining {
			continue
		}
		switch r.Role {
		case "guard":
			guards = append(guards, r)
		case "exit":
			exits = append(exits, r)
		}
	}
	if len(guards) == 0 || len(exits) == 0 {
		return guard, exit, errors.New("FAIL-CLOSED: directory must contain at least one guard and one exit")
	}

	// Score pairs: prefer requested jurisdictions, strictly reject any pair sharing ID, Addr, Jurisdiction, or ASN.
	// Among all pairs tied for bestScore, pick uniformly at random via crypto/rand to prevent traffic concentration.
	type pair struct {
		g, e RelayDescriptor
	}
	bestScore := -1
	var bestPairs []pair
	for _, g := range guards {
		for _, e := range exits {
			if g.Addr == e.Addr || g.Identity.IDHex == e.Identity.IDHex {
				continue
			}
			if g.Jurisdiction == "" || e.Jurisdiction == "" || g.Jurisdiction == e.Jurisdiction {
				continue
			}
			if g.ASN == 0 || e.ASN == 0 || g.ASN == e.ASN {
				continue
			}
			score := 0
			if preferGuardJurisdiction != "" && g.Jurisdiction == preferGuardJurisdiction {
				score += 2
			}
			if preferExitJurisdiction != "" && e.Jurisdiction == preferExitJurisdiction {
				score += 2
			}
			if score > bestScore {
				bestScore = score
				bestPairs = []pair{{g: g, e: e}}
			} else if score == bestScore {
				bestPairs = append(bestPairs, pair{g: g, e: e})
			}
		}
	}
	if bestScore < 0 || len(bestPairs) == 0 {
		return guard, exit, errors.New("FAIL-CLOSED: no 2-hop circuit satisfies distinct Jurisdiction + distinct ASN + distinct NodeID")
	}
	idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(bestPairs))))
	if err != nil {
		return guard, exit, err
	}
	chosen := bestPairs[idx.Int64()]
	return chosen.g, chosen.e, nil
}

// SelectFastestTwoHopCircuit enforces the exact same privacy invariants as SelectTwoHopCircuit
// (distinct NodeID, distinct Jurisdiction, distinct ASN, plus any explicit preferences),
// then probes candidate relay TCP connect RTTs in parallel (450ms budget) so "Fastest Auto"
// selects the lowest-latency Guard+Exit pair (e.g., US->US-EAST ~40ms instead of DE->CH ~112ms).
func SelectFastestTwoHopCircuit(ctx context.Context, dir *DirectoryPayload, preferGuardJurisdiction, preferExitJurisdiction string) (guard RelayDescriptor, exit RelayDescriptor, err error) {
	return selectFastestTwoHopWithProber(ctx, dir, preferGuardJurisdiction, preferExitJurisdiction, probeRelayTCPConnectRTT)
}

func probeRelayTCPConnectRTT(ctx context.Context, addr string) (time.Duration, bool) {
	if addr == "" {
		return 0, false
	}
	d := net.Dialer{Timeout: 450 * time.Millisecond}
	pCtx, cancel := context.WithTimeout(ctx, 450*time.Millisecond)
	defer cancel()
	start := time.Now()
	c, err := d.DialContext(pCtx, "tcp", addr)
	if err != nil {
		return 0, false
	}
	rtt := time.Since(start)
	_ = c.Close()
	return rtt, true
}

func selectFastestTwoHopWithProber(
	ctx context.Context,
	dir *DirectoryPayload,
	preferGuardJurisdiction, preferExitJurisdiction string,
	prober func(context.Context, string) (time.Duration, bool),
) (guard RelayDescriptor, exit RelayDescriptor, err error) {
	if dir == nil {
		return guard, exit, errors.New("nil directory payload")
	}
	var guards, exits []RelayDescriptor
	for _, r := range dir.Relays {
		if r.Draining {
			continue
		}
		switch r.Role {
		case "guard":
			guards = append(guards, r)
		case "exit":
			exits = append(exits, r)
		}
	}
	if len(guards) == 0 || len(exits) == 0 {
		return guard, exit, errors.New("FAIL-CLOSED: directory must contain at least one guard and one exit")
	}

	type pair struct {
		g, e RelayDescriptor
	}
	bestScore := -1
	var bestPairs []pair
	for _, g := range guards {
		for _, e := range exits {
			if g.Addr == e.Addr || g.Identity.IDHex == e.Identity.IDHex {
				continue
			}
			if g.Jurisdiction == "" || e.Jurisdiction == "" || g.Jurisdiction == e.Jurisdiction {
				continue
			}
			if g.ASN == 0 || e.ASN == 0 || g.ASN == e.ASN {
				continue
			}
			score := 0
			if preferGuardJurisdiction != "" && g.Jurisdiction == preferGuardJurisdiction {
				score += 2
			}
			if preferExitJurisdiction != "" && e.Jurisdiction == preferExitJurisdiction {
				score += 2
			}
			if score > bestScore {
				bestScore = score
				bestPairs = []pair{{g: g, e: e}}
			} else if score == bestScore {
				bestPairs = append(bestPairs, pair{g: g, e: e})
			}
		}
	}
	if bestScore < 0 || len(bestPairs) == 0 {
		return guard, exit, errors.New("FAIL-CLOSED: no 2-hop circuit satisfies distinct Jurisdiction + distinct ASN + distinct NodeID")
	}
	if len(bestPairs) == 1 || prober == nil {
		return bestPairs[0].g, bestPairs[0].e, nil
	}

	// Probe each unique candidate relay address in parallel.
	uniqueAddrs := make(map[string]struct{}, len(bestPairs)*2)
	for _, p := range bestPairs {
		if p.g.Addr != "" {
			uniqueAddrs[p.g.Addr] = struct{}{}
		}
		if p.e.Addr != "" {
			uniqueAddrs[p.e.Addr] = struct{}{}
		}
	}
	rtts := make(map[string]time.Duration, len(uniqueAddrs))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for addr := range uniqueAddrs {
		wg.Add(1)
		go func(a string) {
			defer wg.Done()
			if d, ok := prober(ctx, a); ok {
				mu.Lock()
				rtts[a] = d
				mu.Unlock()
			}
		}(addr)
	}
	wg.Wait()

	// If no probes succeeded (e.g. offline/mock addresses), fall back to uniform random choice.
	if len(rtts) == 0 {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(bestPairs))))
		if err != nil {
			return guard, exit, err
		}
		return bestPairs[idx.Int64()].g, bestPairs[idx.Int64()].e, nil
	}

	const unreachablePenalty = 600 * time.Millisecond
	pairRTT := func(p pair) time.Duration {
		gr, gok := rtts[p.g.Addr]
		if !gok {
			gr = unreachablePenalty
		}
		er, eok := rtts[p.e.Addr]
		if !eok {
			er = unreachablePenalty
		}
		return gr + er
	}

	minRTT := pairRTT(bestPairs[0])
	for _, p := range bestPairs[1:] {
		if r := pairRTT(p); r < minRTT {
			minRTT = r
		}
	}
	// Tie-break randomly among pairs within 15ms of the fastest for natural load balancing.
	var fastest []pair
	for _, p := range bestPairs {
		if pairRTT(p) <= minRTT+15*time.Millisecond {
			fastest = append(fastest, p)
		}
	}
	idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(fastest))))
	if err != nil {
		return guard, exit, err
	}
	chosen := fastest[idx.Int64()]
	return chosen.g, chosen.e, nil
}
