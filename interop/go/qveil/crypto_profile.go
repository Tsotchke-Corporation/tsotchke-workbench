package qveil

import (
	"crypto/hmac"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// CryptoProfile identifies an auditable, fail-closed Q-Veil cryptographic policy profile.
type CryptoProfile string

const (
	// ProfileCNSA20Strict enforces NSA CNSA 2.0 (Jan 1, 2027 NSS acquisition compliance):
	// NIST Category-5 ML-KEM-1024 (FIPS-203), ML-DSA-87 (FIPS-204), AES-256-GCM, and SHA-384/SHA-512.
	// Rejects ML-KEM-768, ML-DSA-65, classical-only RSA/X25519/Ed25519, AES-128, and SHA-1 fail-closed.
	ProfileCNSA20Strict CryptoProfile = "cnsa-2.0-strict"

	// ProfileZeroLatticeSPOF is the default sovereign defense-in-depth policy eliminating any single
	// mathematical family point of failure:
	//   KEM:       X25519 + HQC-256 (NIST IR 8545 code-based) + ML-KEM-1024 (FIPS-203 lattice)
	//   Signature: Ed25519 + SLH-DSA-SHA2-128f (FIPS-205 hash-based) + ML-DSA-87 (FIPS-204 lattice)
	//   Symmetric: AES-256-GCM
	//   Hash:      SHA3-256 or BLAKE2b-256
	ProfileZeroLatticeSPOF CryptoProfile = "zero-lattice-spof"

	// ProfilePureNonLattice enforces zero-lattice, zero-ECC post-quantum cryptography backed by
	// CombinePureNonLatticeSecret:
	//   KEM:       HQC-256 (NIST IR 8545 code-based)
	//   Signature: SLH-DSA-SHA2-128f (FIPS-205 hash-based)
	//   Symmetric: AES-256-GCM
	//   Hash:      SHA3-256
	ProfilePureNonLattice CryptoProfile = "pure-non-lattice"

	// DefaultCryptoProfile is the default open-core sovereign cryptographic profile.
	DefaultCryptoProfile CryptoProfile = ProfileZeroLatticeSPOF

	// CNSA20StrictDomain is the domain separator for NSA CNSA 2.0 strict ML-KEM-1024 key derivation.
	CNSA20StrictDomain = "QIP-01/CNSA-2.0-STRICT-MLKEM1024-MLDSA87-V1"

	// ProtocolIDCNSA20Strict identifies the strict NSA CNSA 2.0 protocol binding.
	ProtocolIDCNSA20Strict = "QIP-01/CNSA-2.0-STRICT-V1"
)

// SupportedCryptoProfiles returns all supported fail-closed cryptographic policy profiles in canonical order.
func SupportedCryptoProfiles() []CryptoProfile {
	return []CryptoProfile{
		ProfileCNSA20Strict,
		ProfileZeroLatticeSPOF,
		ProfilePureNonLattice,
	}
}

// ParseCryptoProfile parses a cryptographic profile identifier fail-closed.
// Empty or unrecognized values always return an error.
func ParseCryptoProfile(raw string) (CryptoProfile, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch CryptoProfile(norm) {
	case ProfileCNSA20Strict:
		return ProfileCNSA20Strict, nil
	case ProfileZeroLatticeSPOF:
		return ProfileZeroLatticeSPOF, nil
	case ProfilePureNonLattice:
		return ProfilePureNonLattice, nil
	default:
		return "", fmt.Errorf("FAIL-CLOSED: unsupported crypto profile %q (allowed: %q, %q, %q)",
			raw, ProfileCNSA20Strict, ProfileZeroLatticeSPOF, ProfilePureNonLattice)
	}
}

// CryptoProfileDescriptor is the machine-readable compliance attestation structure serialized by ProfileDescriptor.
type CryptoProfileDescriptor struct {
	SchemaVersion         string   `json:"schemaVersion"`
	Profile               string   `json:"profile"`
	DisplayName           string   `json:"displayName"`
	ComplianceStandard    string   `json:"complianceStandard"`
	EffectiveDate         string   `json:"effectiveDate,omitempty"`
	NISTSecurityCategory  int      `json:"nistSecurityCategory"`
	FailClosed            bool     `json:"failClosed"`
	CNSA20Compliant       bool     `json:"cnsa20Compliant"`
	ZeroLatticeSPOF       bool     `json:"zeroLatticeSpof"`
	ZeroLattice           bool     `json:"zeroLattice"`
	ZeroECC               bool     `json:"zeroEcc"`
	KEMSuite              string   `json:"kemSuite"`
	AllowedKEMs           []string `json:"allowedKems"`
	SignatureSuite        string   `json:"signatureSuite"`
	AllowedSignatures     []string `json:"allowedSignatures"`
	SymmetricCiphers      []string `json:"symmetricCiphers"`
	HashAlgorithms        []string `json:"hashAlgorithms"`
	CombinerDomain        string   `json:"combinerDomain"`
	CombinerFunction      string   `json:"combinerFunction"`
	ProtocolID            string   `json:"protocolId"`
	RejectedExamples      []string `json:"rejectedExamples"`
	AttestationDigestSHA3 string   `json:"attestationDigestSha3,omitempty"`
}

// BuildProfileDescriptor constructs the deterministic compliance descriptor for profile (fail-closed on unknown profile).
func BuildProfileDescriptor(profile CryptoProfile) (CryptoProfileDescriptor, error) {
	var desc CryptoProfileDescriptor
	switch profile {
	case ProfileCNSA20Strict:
		desc = CryptoProfileDescriptor{
			SchemaVersion:        "qveil.crypto_profile.v1",
			Profile:              string(ProfileCNSA20Strict),
			DisplayName:          "NSA CNSA 2.0 Strict (NSS Acquisition Compliance)",
			ComplianceStandard:   "NSA CNSA 2.0 (Jan 1, 2027 NSS Acquisition: FIPS-203 ML-KEM-1024, FIPS-204 ML-DSA-87, AES-256-GCM, SHA-384/SHA-512)",
			EffectiveDate:        "2027-01-01",
			NISTSecurityCategory: 5,
			FailClosed:           true,
			CNSA20Compliant:      true,
			ZeroLatticeSPOF:      false,
			ZeroLattice:          false,
			ZeroECC:              true,
			KEMSuite:             "ML-KEM-1024",
			AllowedKEMs:          []string{"ML-KEM-1024"},
			SignatureSuite:       "ML-DSA-87",
			AllowedSignatures:    []string{"ML-DSA-87"},
			SymmetricCiphers:     []string{"AES-256-GCM"},
			HashAlgorithms:       []string{"SHA-384", "SHA-512"},
			CombinerDomain:       CNSA20StrictDomain,
			CombinerFunction:     "CombineProfileSecret(ProfileCNSA20Strict) [HKDF-SHA-384]",
			ProtocolID:           ProtocolIDCNSA20Strict,
			RejectedExamples: []string{
				"ML-KEM-768",
				"ML-KEM-512",
				"ML-DSA-65",
				"ML-DSA-44",
				"RSA-2048",
				"RSA-4096",
				"X25519",
				"Ed25519",
				"AES-128-GCM",
				"SHA-1",
				"SHA-256",
			},
		}
	case ProfileZeroLatticeSPOF:
		desc = CryptoProfileDescriptor{
			SchemaVersion:        "qveil.crypto_profile.v1",
			Profile:              string(ProfileZeroLatticeSPOF),
			DisplayName:          "Q-Veil Sovereign Zero-Lattice-SPOF Defense-in-Depth",
			ComplianceStandard:   "QIP-01 Triple-Family Hybrid PQC (X25519 + NIST IR 8545 HQC-256 + FIPS-203 ML-KEM-1024 / Ed25519 + FIPS-205 SLH-DSA-SHA2-128f + FIPS-204 ML-DSA-87)",
			NISTSecurityCategory: 5,
			FailClosed:           true,
			CNSA20Compliant:      false,
			ZeroLatticeSPOF:      true,
			ZeroLattice:          false,
			ZeroECC:              false,
			KEMSuite:             "X25519 + HQC-256 + ML-KEM-1024",
			AllowedKEMs:          []string{"X25519 + HQC-256 + ML-KEM-1024"},
			SignatureSuite:       "Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87",
			AllowedSignatures:    []string{"Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87"},
			SymmetricCiphers:     []string{"AES-256-GCM"},
			HashAlgorithms:       []string{"SHA3-256", "BLAKE2b-256"},
			CombinerDomain:       TripleHybridDomain,
			CombinerFunction:     "CombineTripleHybridSecrets",
			ProtocolID:           ProtocolID,
			RejectedExamples: []string{
				"ML-KEM-1024",
				"X25519 + ML-KEM-1024",
				"ML-KEM-768",
				"ML-DSA-65",
				"Ed25519",
				"RSA-2048",
				"AES-128-GCM",
				"SHA-1",
			},
		}
	case ProfilePureNonLattice:
		desc = CryptoProfileDescriptor{
			SchemaVersion:        "qveil.crypto_profile.v1",
			Profile:              string(ProfilePureNonLattice),
			DisplayName:          "Q-Veil Pure Non-Lattice / Zero-ECC Post-Quantum",
			ComplianceStandard:   "QIP-01 Zero-Lattice Zero-ECC PQC (NIST IR 8545 HQC-256 code-based KEM + FIPS-205 SLH-DSA-SHA2-128f hash-based signatures)",
			NISTSecurityCategory: 5,
			FailClosed:           true,
			CNSA20Compliant:      false,
			ZeroLatticeSPOF:      true,
			ZeroLattice:          true,
			ZeroECC:              true,
			KEMSuite:             "HQC-256",
			AllowedKEMs:          []string{"HQC-256"},
			SignatureSuite:       "SLH-DSA-SHA2-128f",
			AllowedSignatures:    []string{"SLH-DSA-SHA2-128f"},
			SymmetricCiphers:     []string{"AES-256-GCM"},
			HashAlgorithms:       []string{"SHA3-256"},
			CombinerDomain:       PureNonLatticeDomain,
			CombinerFunction:     "CombinePureNonLatticeSecret",
			ProtocolID:           ProtocolIDPureNonLattice,
			RejectedExamples: []string{
				"ML-KEM-1024",
				"ML-KEM-768",
				"ML-DSA-87",
				"ML-DSA-65",
				"X25519",
				"Ed25519",
				"RSA-2048",
				"AES-128-GCM",
				"SHA-1",
			},
		}
	default:
		return CryptoProfileDescriptor{}, fmt.Errorf("FAIL-CLOSED: unknown crypto profile %q", profile)
	}

	canonical, err := json.Marshal(desc)
	if err != nil {
		return CryptoProfileDescriptor{}, err
	}
	digest := sha3.Sum256(canonical)
	desc.AttestationDigestSHA3 = hex.EncodeToString(digest[:])
	return desc, nil
}

// ProfileDescriptor returns deterministic, machine-readable compliance attestation JSON for profile.
// Unknown or empty profiles fail closed with an error.
func ProfileDescriptor(profile CryptoProfile) ([]byte, error) {
	desc, err := BuildProfileDescriptor(profile)
	if err != nil {
		return nil, err
	}
	return json.Marshal(desc)
}

func normalizeAlgToken(raw string) string {
	return strings.ToUpper(strings.TrimSpace(raw))
}

// matchExactHybridSet checks that raw is a '+'-separated suite containing every required
// canonical algorithm exactly once (order-independent, fail-closed on missing, duplicate,
// empty, or extra components).
func matchExactHybridSet(raw string, required ...string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	parts := strings.Split(trimmed, "+")
	if len(parts) != len(required) {
		return false
	}
	want := make(map[string]struct{}, len(required))
	for _, r := range required {
		want[normalizeAlgToken(r)] = struct{}{}
	}
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		tok := normalizeAlgToken(p)
		if tok == "" {
			return false
		}
		if _, ok := want[tok]; !ok {
			return false
		}
		if _, dup := seen[tok]; dup {
			return false
		}
		seen[tok] = struct{}{}
	}
	return len(seen) == len(want)
}

// ValidateAlgorithmSuite enforces strict, fail-closed cryptographic compliance for the selected profile.
// Every component (KEM, signature, symmetric cipher, hash) MUST satisfy the profile allowlist.
func ValidateAlgorithmSuite(profile CryptoProfile, kem, sig, symmetric, hash string) error {
	kemNorm := normalizeAlgToken(kem)
	sigNorm := normalizeAlgToken(sig)
	symNorm := normalizeAlgToken(symmetric)
	hashNorm := normalizeAlgToken(hash)

	switch profile {
	case ProfileCNSA20Strict:
		if kemNorm != "ML-KEM-1024" {
			return fmt.Errorf("FAIL-CLOSED [%s]: KEM %q rejected (NSA CNSA 2.0 strict requires Category-5 ML-KEM-1024)", profile, kem)
		}
		if sigNorm != "ML-DSA-87" {
			return fmt.Errorf("FAIL-CLOSED [%s]: signature %q rejected (NSA CNSA 2.0 strict requires Category-5 ML-DSA-87)", profile, sig)
		}
		if symNorm != "AES-256-GCM" {
			return fmt.Errorf("FAIL-CLOSED [%s]: symmetric cipher %q rejected (NSA CNSA 2.0 strict requires AES-256-GCM)", profile, symmetric)
		}
		if hashNorm != "SHA-384" && hashNorm != "SHA-512" {
			return fmt.Errorf("FAIL-CLOSED [%s]: hash %q rejected (NSA CNSA 2.0 strict requires SHA-384 or SHA-512)", profile, hash)
		}
		return nil

	case ProfileZeroLatticeSPOF:
		if !matchExactHybridSet(kem, "X25519", "HQC-256", "ML-KEM-1024") {
			return fmt.Errorf("FAIL-CLOSED [%s]: KEM %q rejected (requires triple-family X25519 + HQC-256 + ML-KEM-1024)", profile, kem)
		}
		if !matchExactHybridSet(sig, "Ed25519", "SLH-DSA-SHA2-128f", "ML-DSA-87") {
			return fmt.Errorf("FAIL-CLOSED [%s]: signature %q rejected (requires triple-family Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87)", profile, sig)
		}
		if symNorm != "AES-256-GCM" {
			return fmt.Errorf("FAIL-CLOSED [%s]: symmetric cipher %q rejected (requires AES-256-GCM)", profile, symmetric)
		}
		if hashNorm != "SHA3-256" && hashNorm != "BLAKE2B-256" {
			return fmt.Errorf("FAIL-CLOSED [%s]: hash %q rejected (requires SHA3-256 or BLAKE2b-256)", profile, hash)
		}
		return nil

	case ProfilePureNonLattice:
		if kemNorm != "HQC-256" {
			return fmt.Errorf("FAIL-CLOSED [%s]: KEM %q rejected (pure non-lattice profile requires exclusively HQC-256)", profile, kem)
		}
		if sigNorm != "SLH-DSA-SHA2-128F" {
			return fmt.Errorf("FAIL-CLOSED [%s]: signature %q rejected (pure non-lattice profile requires exclusively SLH-DSA-SHA2-128f)", profile, sig)
		}
		if symNorm != "AES-256-GCM" {
			return fmt.Errorf("FAIL-CLOSED [%s]: symmetric cipher %q rejected (requires AES-256-GCM)", profile, symmetric)
		}
		if hashNorm != "SHA3-256" {
			return fmt.Errorf("FAIL-CLOSED [%s]: hash %q rejected (pure non-lattice profile requires SHA3-256)", profile, hash)
		}
		return nil

	default:
		return fmt.Errorf("FAIL-CLOSED: unsupported crypto profile %q", profile)
	}
}

// hkdfSha384 implements RFC 5869 HKDF using SHA-384 for ProfileCNSA20Strict key derivation.
func hkdfSha384(ikm, salt []byte, info string, length int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha512.Size384)
	}
	extract := hmac.New(sha512.New384, salt)
	extract.Write(ikm)
	prk := extract.Sum(nil)
	defer zeroBytes(prk)

	out := make([]byte, 0, length)
	var prev []byte
	for ctr := byte(1); len(out) < length; ctr++ {
		mac := hmac.New(sha512.New384, prk)
		mac.Write(prev)
		mac.Write([]byte(info))
		mac.Write([]byte{ctr})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

// CombineProfileSecret derives a 32-byte master secret strictly bound to profile's approved KEM inputs.
// Passing unapproved secret material for a strict profile fails closed.
func CombineProfileSecret(profile CryptoProfile, x25519SS, mlkem1024SS, hqc256SS, transcriptSalt []byte) ([]byte, error) {
	switch profile {
	case ProfileZeroLatticeSPOF:
		return CombineTripleHybridSecrets(x25519SS, mlkem1024SS, hqc256SS, transcriptSalt)

	case ProfilePureNonLattice:
		if len(x25519SS) != 0 || len(mlkem1024SS) != 0 {
			return nil, errors.New("FAIL-CLOSED [pure-non-lattice]: classical X25519 and lattice ML-KEM secrets are forbidden")
		}
		return CombinePureNonLatticeSecret(hqc256SS, transcriptSalt)

	case ProfileCNSA20Strict:
		if len(x25519SS) != 0 || len(hqc256SS) != 0 {
			return nil, errors.New("FAIL-CLOSED [cnsa-2.0-strict]: non-CNSA KEM secrets (X25519/HQC-256) are forbidden")
		}
		if len(mlkem1024SS) != 32 {
			return nil, errors.New("FAIL-CLOSED [cnsa-2.0-strict]: ML-KEM-1024 shared secret must be 32 bytes")
		}
		ikm := make([]byte, 0, 4+len(mlkem1024SS))
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(mlkem1024SS)))
		ikm = append(ikm, l[:]...)
		ikm = append(ikm, mlkem1024SS...)
		defer zeroBytes(ikm)

		h := sha512.New384()
		h.Write([]byte(CNSA20StrictDomain))
		h.Write(transcriptSalt)
		salt := h.Sum(nil)

		return hkdfSha384(ikm, salt, CNSA20StrictDomain, 32), nil

	default:
		return nil, fmt.Errorf("FAIL-CLOSED: unsupported crypto profile %q", profile)
	}
}

// ValidateSessionProfile checks whether an active Q-Veil transport Session satisfies the given CryptoProfile.
func ValidateSessionProfile(s *Session, profile CryptoProfile) error {
	if s == nil {
		return errors.New("FAIL-CLOSED: nil session")
	}
	switch profile {
	case ProfileZeroLatticeSPOF:
		if s.PureNonLattice {
			return errors.New("FAIL-CLOSED [zero-lattice-spof]: pure-non-lattice session lacks triple-hybrid ML-KEM-1024 + X25519 defense-in-depth")
		}
		return nil
	case ProfilePureNonLattice:
		if !s.PureNonLattice {
			return errors.New("FAIL-CLOSED [pure-non-lattice]: triple-hybrid session includes lattice/ECC primitives")
		}
		return nil
	case ProfileCNSA20Strict:
		return errors.New("FAIL-CLOSED [cnsa-2.0-strict]: Q-Veil wire Session uses HQC-256/SLH-DSA (non-CNSA); use CNSA 2.0 strict ML-KEM-1024 + ML-DSA-87 transport binding")
	default:
		return fmt.Errorf("FAIL-CLOSED: unsupported crypto profile %q", profile)
	}
}
