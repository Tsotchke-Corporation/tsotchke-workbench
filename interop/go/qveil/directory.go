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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RelayDescriptor describes a single RAM-only Q-Veil Guard or Exit relay in the signed directory.
type RelayDescriptor struct {
	Role                      string         `json:"role"`                                // "guard" or "exit"
	Addr                      string         `json:"addr"`                                // host:port (TCP)
	QuicAddr                  string         `json:"quicAddr"`                            // optional host:port (UDP QUIC / HTTP/3)
	RealityAddr               string         `json:"realityAddr,omitempty"`               // optional host:443 (TCP TLS 1.3 REALITY fallback)
	RealitySNI                string         `json:"realitySni,omitempty"`                // optional same-ASN target SNI for REALITY
	RealitySecret             string         `json:"realitySecret,omitempty"`             // optional bridge secret for REALITY SessionId auth
	Draining                  bool           `json:"draining,omitempty"`                  // true when relay is draining for zero-downtime maintenance
	Region                    string         `json:"region"`                              // e.g. "eu-zurich", "is-reykjavik", "us-va"
	Jurisdiction              string         `json:"jurisdiction"`                        // ISO-3166-1 alpha-2, e.g. "CH", "IS", "SE"
	ASN                       uint32         `json:"asn"`                                 // Autonomous System Number (enforces distinct network operators)
	Identity                  PublicIdentity `json:"identity"`
	UFTWebTransportAddr       string         `json:"uftWebTransportAddr,omitempty"`       // optional public host:port (HTTP/3 WebTransport UFT v2)
	UFTQUICAddr               string         `json:"uftQuicAddr,omitempty"`               // optional public host:port (UDP QUIC UFT v2)
	UFTWebTransportCertHashes []string       `json:"uftWebTransportCertHashes,omitempty"` // lowercase 64-hex SHA-256 leaf fingerprints from WebTransportCertManager.ActiveCertHashes()
	DescriptorSig             *DualSig       `json:"descriptorSig,omitempty"`             // optional relay self-signature (Ed25519 + SLH-DSA + ML-DSA-87)
}

const (
	relayDescriptorDomainPrefix = "qveil-relay-descriptor-v1:"
	maxUFTCertHashesPerRelay    = 8
)

// IsValidSHA256Hex returns true iff s is a strict 64-character lowercase hexadecimal SHA-256 digest.
func IsValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validateUFTHostPort(addr string) error {
	if addr == "" || strings.TrimSpace(addr) != addr {
		return errors.New("invalid UFT host:port: empty or padded with whitespace")
	}
	if strings.ContainsAny(addr, "/?#@\\ \t\r\n") || strings.Contains(addr, "://") {
		return fmt.Errorf("invalid UFT host:port %q: disallowed characters", addr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid UFT host:port %q: %w", addr, err)
	}
	if host == "" {
		return fmt.Errorf("invalid UFT host:port %q: empty host", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid UFT host:port %q: port out of range [1,65535]", addr)
	}
	return nil
}

// HasUFTDescriptorFields reports whether a RelayDescriptor carries any optional UFT v2 fields.
func HasUFTDescriptorFields(d RelayDescriptor) bool {
	return d.UFTWebTransportAddr != "" || d.UFTQUICAddr != "" || len(d.UFTWebTransportCertHashes) > 0
}

// ValidateRelayUFTFields strictly validates optional UFT v2 discovery fields whenever present.
func ValidateRelayUFTFields(d RelayDescriptor) error {
	if !HasUFTDescriptorFields(d) {
		return nil
	}
	if d.UFTWebTransportAddr != "" {
		if err := validateUFTHostPort(d.UFTWebTransportAddr); err != nil {
			return fmt.Errorf("uftWebTransportAddr: %w", err)
		}
	}
	if d.UFTQUICAddr != "" {
		if err := validateUFTHostPort(d.UFTQUICAddr); err != nil {
			return fmt.Errorf("uftQuicAddr: %w", err)
		}
	}
	if len(d.UFTWebTransportCertHashes) > maxUFTCertHashesPerRelay {
		return fmt.Errorf("uftWebTransportCertHashes: too many hashes (%d > %d)", len(d.UFTWebTransportCertHashes), maxUFTCertHashesPerRelay)
	}
	for i, h := range d.UFTWebTransportCertHashes {
		if !IsValidSHA256Hex(h) {
			return fmt.Errorf("uftWebTransportCertHashes[%d]: must be 64-char lowercase hex SHA-256", i)
		}
	}
	return nil
}

type relayDescriptorTranscriptLegacy struct {
	Role          string         `json:"role"`
	Addr          string         `json:"addr"`
	QuicAddr      string         `json:"quicAddr"`
	RealityAddr   string         `json:"realityAddr,omitempty"`
	RealitySNI    string         `json:"realitySni,omitempty"`
	RealitySecret string         `json:"realitySecret,omitempty"`
	Draining      bool           `json:"draining,omitempty"`
	Region        string         `json:"region"`
	Jurisdiction  string         `json:"jurisdiction"`
	ASN           uint32         `json:"asn"`
	Identity      PublicIdentity `json:"identity"`
}

type relayDescriptorTranscriptUFT struct {
	relayDescriptorTranscriptLegacy
	UFTWebTransportAddr       string   `json:"uftWebTransportAddr,omitempty"`
	UFTQUICAddr               string   `json:"uftQuicAddr,omitempty"`
	UFTWebTransportCertHashes []string `json:"uftWebTransportCertHashes,omitempty"`
}

// relayDescriptorSigningTranscript produces the canonical domain-separated bytes signed by a relay's
// Ed25519 + SLH-DSA + ML-DSA-87 identity. For backwards compatibility during rolling upgrades, UFT v2
// fields are included ONLY when at least one of them is non-empty (and strictly validated when present).
func relayDescriptorSigningTranscript(desc RelayDescriptor) ([]byte, error) {
	legacy := relayDescriptorTranscriptLegacy{
		Role:          desc.Role,
		Addr:          desc.Addr,
		QuicAddr:      desc.QuicAddr,
		RealityAddr:   desc.RealityAddr,
		RealitySNI:    desc.RealitySNI,
		RealitySecret: desc.RealitySecret,
		Draining:      desc.Draining,
		Region:        desc.Region,
		Jurisdiction:  desc.Jurisdiction,
		ASN:           desc.ASN,
		Identity:      desc.Identity,
	}
	var raw []byte
	var err error
	if HasUFTDescriptorFields(desc) {
		if err := ValidateRelayUFTFields(desc); err != nil {
			return nil, err
		}
		withUFT := relayDescriptorTranscriptUFT{
			relayDescriptorTranscriptLegacy: legacy,
			UFTWebTransportAddr:             desc.UFTWebTransportAddr,
			UFTQUICAddr:                     desc.UFTQUICAddr,
			UFTWebTransportCertHashes:       desc.UFTWebTransportCertHashes,
		}
		raw, err = json.Marshal(withUFT)
	} else {
		raw, err = json.Marshal(legacy)
	}
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(relayDescriptorDomainPrefix)+len(raw))
	copy(out, relayDescriptorDomainPrefix)
	copy(out[len(relayDescriptorDomainPrefix):], raw)
	return out, nil
}

// SignRelayDescriptor cryptographically signs a RelayDescriptor using the relay's own triple-family
// identity (Ed25519 + FIPS-205 SLH-DSA-SHA2-128f + FIPS-204 ML-DSA-87), binding any UFT v2 addresses
// and WebTransport serverCertificateHashes into the canonical transcript.
func SignRelayDescriptor(desc *RelayDescriptor, signer *ScopedIdentity) error {
	if desc == nil {
		return errors.New("nil relay descriptor")
	}
	if signer == nil {
		return errors.New("missing relay signer identity")
	}
	if desc.Identity.IDHex == "" {
		desc.Identity = signer.Public()
	} else if desc.Identity.IDHex != signer.IDHex {
		return fmt.Errorf("FAIL-CLOSED: relay descriptor identity %s does not match signer %s", desc.Identity.IDHex, signer.IDHex)
	}
	transcript, err := relayDescriptorSigningTranscript(*desc)
	if err != nil {
		return err
	}
	sig := signer.DualSign(transcript)
	desc.DescriptorSig = &sig
	return nil
}

// VerifyRelayDescriptor verifies a self-signed RelayDescriptor's Ed25519 + SLH-DSA + ML-DSA-87
// signature and strictly validates any embedded UFT v2 fields (including 64-hex cert hashes).
func VerifyRelayDescriptor(desc *RelayDescriptor) error {
	if desc == nil {
		return errors.New("nil relay descriptor")
	}
	if desc.DescriptorSig == nil {
		return errors.New("FAIL-CLOSED: relay descriptor missing PQ signature")
	}
	if err := desc.Identity.Validate(); err != nil {
		return err
	}
	transcript, err := relayDescriptorSigningTranscript(*desc)
	if err != nil {
		return fmt.Errorf("relay descriptor UFT validation failed: %w", err)
	}
	if err := DualVerify(desc.Identity, transcript, *desc.DescriptorSig); err != nil {
		return fmt.Errorf("relay descriptor dual signature invalid: %w", err)
	}
	return nil
}

// WriteSignedRelayDescriptorAtomic signs desc with signer and atomically writes the JSON descriptor
// to path via temp file + fsync + os.Rename so readers never observe a partial descriptor during rotation.
func WriteSignedRelayDescriptorAtomic(path string, desc *RelayDescriptor, signer *ScopedIdentity) error {
	if path == "" {
		return errors.New("descriptor output path is required")
	}
	if desc == nil || signer == nil {
		return errors.New("descriptor and signer are required")
	}
	cp := *desc
	if len(desc.UFTWebTransportCertHashes) > 0 {
		cp.UFTWebTransportCertHashes = append([]string(nil), desc.UFTWebTransportCertHashes...)
	}
	cp.DescriptorSig = nil
	if err := SignRelayDescriptor(&cp, signer); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("mkdir descriptor dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".qveil-descriptor-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp descriptor: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(raw); err != nil {
		cleanup()
		return fmt.Errorf("write temp descriptor: %w", err)
	}
	if err := tmp.Chmod(0644); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp descriptor: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("fsync temp descriptor: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp descriptor: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("atomic rename descriptor: %w", err)
	}
	desc.Identity = cp.Identity
	desc.DescriptorSig = cp.DescriptorSig
	return nil
}

// DirectoryPayload is the canonical body signed by the Directory Authority's Ed25519 + ML-DSA-87 keys.
type DirectoryPayload struct {
	Version                 string            `json:"version"`
	Epoch                   string            `json:"epoch"`
	PreviousEpoch           string            `json:"previousEpoch,omitempty"`           // Grace-window epoch so month-end vouchers stay valid across rollover
	PreviousIssuerRSAPubDER string            `json:"previousIssuerRsaPubDer,omitempty"` // base64 PKIX DER for PreviousEpoch
	IssuedAtUnix            int64             `json:"issuedAtUnix"`
	ExpiresAtUnix           int64             `json:"expiresAtUnix"`
	IssuerRSAPubDER         string            `json:"issuerRsaPubDer"`          // base64 PKIX DER for RFC 9474 voucher blinding
	TierRSAPubDER           map[string]string `json:"tierRsaPubDer,omitempty"`  // Signed "<epoch>:<tier>" -> base64 PKIX DER for tier-isolated blind vouchers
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
	for tierTag, tierDERB64 := range sd.Payload.TierRSAPubDER {
		if strings.TrimSpace(tierTag) == "" || strings.TrimSpace(tierDERB64) == "" {
			return nil, fmt.Errorf("invalid empty entry in tierRsaPubDer[%q]", tierTag)
		}
		der, err := base64.StdEncoding.DecodeString(tierDERB64)
		if err != nil {
			return nil, fmt.Errorf("decode tierRsaPubDer[%q]: %w", tierTag, err)
		}
		pubAny, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, fmt.Errorf("parse tierRsaPubDer[%q]: %w", tierTag, err)
		}
		if _, ok := pubAny.(*rsa.PublicKey); !ok {
			return nil, fmt.Errorf("tierRsaPubDer[%q] is not an RSA public key", tierTag)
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
