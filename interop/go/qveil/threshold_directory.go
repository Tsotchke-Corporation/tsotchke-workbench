package qveil

import (
	"crypto/rsa"
	"crypto/sha3"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// AuthoritySignature binds a single independent Directory Authority's triple-signature
// (Ed25519 + FIPS-205 SLH-DSA-SHAKE-128f + FIPS-204 ML-DSA-87) to a DirectoryPayload.
type AuthoritySignature struct {
	Authority PublicIdentity `json:"authority"`
	Sigs      DualSig        `json:"sigs"`
}

// ThresholdSignedDirectory wraps a DirectoryPayload with k-of-n independent authority signatures
// so compromising any single issuer server (e.g. vpn.tsotchke.net) cannot inject rogue relays.
type ThresholdSignedDirectory struct {
	Version    string               `json:"version"`
	Threshold  int                  `json:"threshold"`
	Payload    DirectoryPayload     `json:"payload"`
	Signatures []AuthoritySignature `json:"signatures"`
}

// SignThresholdDirectory signs a DirectoryPayload with n independent authorities (requiring threshold >= 2).
func SignThresholdDirectory(payload DirectoryPayload, authorities []*ScopedIdentity, threshold int) (*ThresholdSignedDirectory, error) {
	if threshold < 2 {
		return nil, errors.New("FAIL-CLOSED: threshold directory requires quorum >= 2")
	}
	if len(authorities) < threshold {
		return nil, fmt.Errorf("need at least %d authorities to meet threshold %d, got %d", threshold, threshold, len(authorities))
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	sigs := make([]AuthoritySignature, 0, len(authorities))
	seen := make(map[string]struct{}, len(authorities))
	for _, a := range authorities {
		if a == nil {
			return nil, errors.New("nil directory authority")
		}
		if _, dup := seen[a.IDHex]; dup {
			return nil, fmt.Errorf("duplicate authority %s", a.IDHex)
		}
		seen[a.IDHex] = struct{}{}
		sigs = append(sigs, AuthoritySignature{
			Authority: a.Public(),
			Sigs:      a.DualSign(raw),
		})
	}
	return &ThresholdSignedDirectory{
		Version:    "QVEIL-DIR-THRESHOLD-V1",
		Threshold:  threshold,
		Payload:    payload,
		Signatures: sigs,
	}, nil
}

// recomputePublicIdentityIDHex recomputes the canonical SHA3-256 identity hash from (Role, EdPub, SlhPub, DsaPub)
// so a forged Authority.IDHex field can never impersonate a pinned authority.
func recomputePublicIdentityIDHex(pub PublicIdentity) string {
	h := sha3.New256()
	h.Write([]byte("qveil-id:" + pub.Role + ":"))
	h.Write(pub.EdPub)
	h.Write(pub.SlhPub)
	h.Write(pub.DsaPub)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// VerifyThresholdDirectory verifies a k-of-n ThresholdSignedDirectory against a pinned set of
// independent Directory Authority IDs. Fails closed unless >= minQuorum distinct pinned authorities
// produce valid Ed25519 + SLH-DSA + ML-DSA-87 signatures and the directory is within its validity window.
func VerifyThresholdDirectory(tsd *ThresholdSignedDirectory, pinnedAuthorityIDs []string, minQuorum int, now time.Time) (*rsa.PublicKey, error) {
	if tsd == nil {
		return nil, errors.New("nil threshold signed directory")
	}
	if minQuorum < 2 {
		return nil, errors.New("FAIL-CLOSED: minQuorum must be >= 2")
	}
	pinned := make(map[string]struct{}, len(pinnedAuthorityIDs))
	for _, id := range pinnedAuthorityIDs {
		if id != "" {
			pinned[id] = struct{}{}
		}
	}
	if len(pinned) < minQuorum {
		return nil, fmt.Errorf("FAIL-CLOSED: need at least %d distinct pinned authorities, got %d", minQuorum, len(pinned))
	}
	if now.Unix() > tsd.Payload.ExpiresAtUnix {
		return nil, errors.New("threshold signed directory has expired")
	}
	if tsd.Payload.IssuedAtUnix > 0 && now.Unix()+300 < tsd.Payload.IssuedAtUnix {
		return nil, errors.New("threshold signed directory issuedAtUnix is in the future")
	}

	raw, err := json.Marshal(tsd.Payload)
	if err != nil {
		return nil, err
	}

	validSigners := make(map[string]struct{})
	for _, entry := range tsd.Signatures {
		derivedID := recomputePublicIdentityIDHex(entry.Authority)
		if derivedID != entry.Authority.IDHex {
			continue // forged IDHex claim
		}
		if _, isPinned := pinned[derivedID]; !isPinned {
			continue // unpinned authority
		}
		if _, alreadyCounted := validSigners[derivedID]; alreadyCounted {
			continue // duplicate signature from same authority
		}
		if err := DualVerify(entry.Authority, raw, entry.Sigs); err != nil {
			continue // invalid Ed25519 + SLH-DSA + ML-DSA-87 signature
		}
		validSigners[derivedID] = struct{}{}
	}
	if len(validSigners) < minQuorum {
		return nil, fmt.Errorf("FAIL-CLOSED: threshold quorum not met (%d/%d valid pinned authorities)", len(validSigners), minQuorum)
	}

	var rsaPub *rsa.PublicKey
	if tsd.Payload.IssuerRSAPubDER != "" {
		der, err := base64.StdEncoding.DecodeString(tsd.Payload.IssuerRSAPubDER)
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
