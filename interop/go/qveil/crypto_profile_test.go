package qveil

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func TestCryptoProfileParseFailClosed(t *testing.T) {
	validCases := map[string]CryptoProfile{
		"cnsa-2.0-strict":     ProfileCNSA20Strict,
		"CNSA-2.0-STRICT":     ProfileCNSA20Strict,
		"  cnsa-2.0-strict  ": ProfileCNSA20Strict,
		"zero-lattice-spof":   ProfileZeroLatticeSPOF,
		"Zero-Lattice-SPOF":   ProfileZeroLatticeSPOF,
		"pure-non-lattice":    ProfilePureNonLattice,
		"PURE-NON-LATTICE":    ProfilePureNonLattice,
	}
	for raw, want := range validCases {
		got, err := ParseCryptoProfile(raw)
		if err != nil {
			t.Fatalf("ParseCryptoProfile(%q) unexpected error: %v", raw, err)
		}
		if got != want {
			t.Fatalf("ParseCryptoProfile(%q) = %q, want %q", raw, got, want)
		}
	}

	invalidCases := []string{
		"",
		"   ",
		"cnsa-1.0",
		"cnsa-2.0",
		"classical",
		"tls-1.2",
		"fips-140-2",
		"lattice-only",
		"zero_lattice_spof",
		"pure-non-lattice-v2",
	}
	for _, raw := range invalidCases {
		if got, err := ParseCryptoProfile(raw); err == nil {
			t.Fatalf("FAIL-CLOSED violation: ParseCryptoProfile(%q) unexpectedly succeeded with %q", raw, got)
		}
	}
}

func TestCryptoProfileCNSA20StrictValidation(t *testing.T) {
	// Valid CNSA 2.0 strict combinations (Jan 1, 2027 NSS acquisition compliance)
	for _, hash := range []string{"SHA-384", "SHA-512", "sha-384", " sha-512 "} {
		if err := ValidateAlgorithmSuite(ProfileCNSA20Strict, "ML-KEM-1024", "ML-DSA-87", "AES-256-GCM", hash); err != nil {
			t.Fatalf("CNSA 2.0 strict rejected valid suite with hash %q: %v", hash, err)
		}
	}

	// Adversarial / downgraded / classical / non-CNSA suites MUST fail closed
	rejects := []struct {
		name      string
		kem       string
		sig       string
		symmetric string
		hash      string
	}{
		{"ML-KEM-768 downgrade", "ML-KEM-768", "ML-DSA-87", "AES-256-GCM", "SHA-384"},
		{"ML-KEM-512 downgrade", "ML-KEM-512", "ML-DSA-87", "AES-256-GCM", "SHA-384"},
		{"ML-DSA-65 downgrade", "ML-KEM-1024", "ML-DSA-65", "AES-256-GCM", "SHA-384"},
		{"ML-DSA-44 downgrade", "ML-KEM-1024", "ML-DSA-44", "AES-256-GCM", "SHA-384"},
		{"Classical RSA KEM", "RSA-4096", "ML-DSA-87", "AES-256-GCM", "SHA-384"},
		{"Classical X25519 KEM", "X25519", "ML-DSA-87", "AES-256-GCM", "SHA-384"},
		{"Classical Ed25519 sig", "ML-KEM-1024", "Ed25519", "AES-256-GCM", "SHA-384"},
		{"Classical RSA sig", "ML-KEM-1024", "RSA-PSS-2048", "AES-256-GCM", "SHA-384"},
		{"AES-128-GCM downgrade", "ML-KEM-1024", "ML-DSA-87", "AES-128-GCM", "SHA-384"},
		{"AES-128 downgrade", "ML-KEM-1024", "ML-DSA-87", "AES-128", "SHA-384"},
		{"ChaCha20 non-CNSA", "ML-KEM-1024", "ML-DSA-87", "ChaCha20-Poly1305", "SHA-384"},
		{"SHA-1 broken hash", "ML-KEM-1024", "ML-DSA-87", "AES-256-GCM", "SHA-1"},
		{"SHA-256 below CNSA 2.0", "ML-KEM-1024", "ML-DSA-87", "AES-256-GCM", "SHA-256"},
		{"SHA3-256 non-CNSA", "ML-KEM-1024", "ML-DSA-87", "AES-256-GCM", "SHA3-256"},
		{"HQC-256 non-CNSA", "HQC-256", "ML-DSA-87", "AES-256-GCM", "SHA-384"},
		{"Triple hybrid non-strict-CNSA", "X25519 + HQC-256 + ML-KEM-1024", "ML-DSA-87", "AES-256-GCM", "SHA-384"},
		{"Empty KEM", "", "ML-DSA-87", "AES-256-GCM", "SHA-384"},
		{"Empty Sig", "ML-KEM-1024", "", "AES-256-GCM", "SHA-384"},
	}
	for _, tc := range rejects {
		if err := ValidateAlgorithmSuite(ProfileCNSA20Strict, tc.kem, tc.sig, tc.symmetric, tc.hash); err == nil {
			t.Fatalf("FAIL-CLOSED violation (%s): CNSA 2.0 strict accepted (%q, %q, %q, %q)", tc.name, tc.kem, tc.sig, tc.symmetric, tc.hash)
		}
	}
}

func TestCryptoProfileZeroLatticeSPOFValidation(t *testing.T) {
	// Valid triple-family hybrid combinations (order-independent)
	validKems := []string{
		"X25519 + HQC-256 + ML-KEM-1024",
		"X25519+HQC-256+ML-KEM-1024",
		"ML-KEM-1024 + HQC-256 + X25519",
	}
	validSigs := []string{
		"Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87",
		"Ed25519+SLH-DSA-SHA2-128f+ML-DSA-87",
		"ML-DSA-87 + Ed25519 + SLH-DSA-SHA2-128f",
	}
	validHashes := []string{"SHA3-256", "BLAKE2b-256"}
	for _, kem := range validKems {
		for _, sig := range validSigs {
			for _, hash := range validHashes {
				if err := ValidateAlgorithmSuite(ProfileZeroLatticeSPOF, kem, sig, "AES-256-GCM", hash); err != nil {
					t.Fatalf("Zero-Lattice-SPOF rejected valid suite (%q, %q, AES-256-GCM, %q): %v", kem, sig, hash, err)
				}
			}
		}
	}

	// Reject lattice SPOF, missing families, duplicates, downgrades, weak hashes
	rejects := []struct {
		name      string
		kem       string
		sig       string
		symmetric string
		hash      string
	}{
		{"Lattice-only KEM", "ML-KEM-1024", "Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87", "AES-256-GCM", "SHA3-256"},
		{"Missing HQC-256 (lattice SPOF)", "X25519 + ML-KEM-1024", "Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87", "AES-256-GCM", "SHA3-256"},
		{"Duplicate KEM component", "X25519 + HQC-256 + HQC-256", "Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87", "AES-256-GCM", "SHA3-256"},
		{"Downgraded ML-KEM-768", "X25519 + HQC-256 + ML-KEM-768", "Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87", "AES-256-GCM", "SHA3-256"},
		{"Missing SLH-DSA (lattice SPOF sig)", "X25519 + HQC-256 + ML-KEM-1024", "Ed25519 + ML-DSA-87", "AES-256-GCM", "SHA3-256"},
		{"Downgraded ML-DSA-65", "X25519 + HQC-256 + ML-KEM-1024", "Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-65", "AES-256-GCM", "SHA3-256"},
		{"AES-128-GCM rejected", "X25519 + HQC-256 + ML-KEM-1024", "Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87", "AES-128-GCM", "SHA3-256"},
		{"SHA-1 rejected", "X25519 + HQC-256 + ML-KEM-1024", "Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87", "AES-256-GCM", "SHA-1"},
	}
	for _, tc := range rejects {
		if err := ValidateAlgorithmSuite(ProfileZeroLatticeSPOF, tc.kem, tc.sig, tc.symmetric, tc.hash); err == nil {
			t.Fatalf("FAIL-CLOSED violation (%s): Zero-Lattice-SPOF accepted (%q, %q, %q, %q)", tc.name, tc.kem, tc.sig, tc.symmetric, tc.hash)
		}
	}
}

func TestCryptoProfilePureNonLatticeValidation(t *testing.T) {
	if err := ValidateAlgorithmSuite(ProfilePureNonLattice, "HQC-256", "SLH-DSA-SHA2-128f", "AES-256-GCM", "SHA3-256"); err != nil {
		t.Fatalf("Pure-Non-Lattice rejected valid suite: %v", err)
	}

	rejects := []struct {
		name      string
		kem       string
		sig       string
		symmetric string
		hash      string
	}{
		{"Lattice KEM forbidden", "ML-KEM-1024", "SLH-DSA-SHA2-128f", "AES-256-GCM", "SHA3-256"},
		{"Hybrid KEM with lattice/ECC forbidden", "X25519 + HQC-256 + ML-KEM-1024", "SLH-DSA-SHA2-128f", "AES-256-GCM", "SHA3-256"},
		{"ECC KEM forbidden", "X25519", "SLH-DSA-SHA2-128f", "AES-256-GCM", "SHA3-256"},
		{"Lattice sig forbidden", "HQC-256", "ML-DSA-87", "AES-256-GCM", "SHA3-256"},
		{"ECC sig forbidden", "HQC-256", "Ed25519", "AES-256-GCM", "SHA3-256"},
		{"AES-128 forbidden", "HQC-256", "SLH-DSA-SHA2-128f", "AES-128-GCM", "SHA3-256"},
		{"SHA-1 forbidden", "HQC-256", "SLH-DSA-SHA2-128f", "AES-256-GCM", "SHA-1"},
		{"BLAKE2b-256 not allowed in pure-non-lattice", "HQC-256", "SLH-DSA-SHA2-128f", "AES-256-GCM", "BLAKE2b-256"},
	}
	for _, tc := range rejects {
		if err := ValidateAlgorithmSuite(ProfilePureNonLattice, tc.kem, tc.sig, tc.symmetric, tc.hash); err == nil {
			t.Fatalf("FAIL-CLOSED violation (%s): Pure-Non-Lattice accepted (%q, %q, %q, %q)", tc.name, tc.kem, tc.sig, tc.symmetric, tc.hash)
		}
	}

	// Unknown profile fails closed
	if err := ValidateAlgorithmSuite(CryptoProfile("unknown-profile"), "ML-KEM-1024", "ML-DSA-87", "AES-256-GCM", "SHA-384"); err == nil {
		t.Fatalf("FAIL-CLOSED violation: ValidateAlgorithmSuite accepted unknown profile")
	}
}

func TestCryptoProfileDescriptorJSONAndSelfConsistency(t *testing.T) {
	for _, profile := range SupportedCryptoProfiles() {
		raw, err := ProfileDescriptor(profile)
		if err != nil {
			t.Fatalf("ProfileDescriptor(%q) error: %v", profile, err)
		}
		var desc CryptoProfileDescriptor
		if err := json.Unmarshal(raw, &desc); err != nil {
			t.Fatalf("ProfileDescriptor(%q) invalid JSON: %v", profile, err)
		}
		if desc.Profile != string(profile) || !desc.FailClosed || desc.SchemaVersion != "qveil.crypto_profile.v1" {
			t.Fatalf("unexpected descriptor metadata for %q: %+v", profile, desc)
		}
		if len(desc.AttestationDigestSHA3) != 64 {
			t.Fatalf("ProfileDescriptor(%q) missing 64-hex SHA3-256 attestation digest: %q", profile, desc.AttestationDigestSHA3)
		}

		// Recompute digest offline to prove deterministic tamper-evident attestation
		savedDigest := desc.AttestationDigestSHA3
		desc.AttestationDigestSHA3 = ""
		canonical, err := json.Marshal(desc)
		if err != nil {
			t.Fatalf("marshal canonical descriptor: %v", err)
		}
		wantSum := sha3.Sum256(canonical)
		if hex.EncodeToString(wantSum[:]) != savedDigest {
			t.Fatalf("attestation digest mismatch for %q: got %s, want %x", profile, savedDigest, wantSum)
		}

		// Every advertised allowed tuple MUST pass ValidateAlgorithmSuite
		for _, kem := range desc.AllowedKEMs {
			for _, sig := range desc.AllowedSignatures {
				for _, sym := range desc.SymmetricCiphers {
					for _, hash := range desc.HashAlgorithms {
						if err := ValidateAlgorithmSuite(profile, kem, sig, sym, hash); err != nil {
							t.Fatalf("self-consistency failure for %q (%q, %q, %q, %q): %v", profile, kem, sig, sym, hash, err)
						}
					}
				}
			}
		}
	}

	// Unknown profile fails closed
	if _, err := ProfileDescriptor(CryptoProfile("invalid")); err == nil {
		t.Fatalf("FAIL-CLOSED violation: ProfileDescriptor accepted invalid profile")
	}
}

func TestCryptoProfileCombineSecretAndDomainSeparation(t *testing.T) {
	xSS := bytes.Repeat([]byte{0x11}, 32)
	mlSS := bytes.Repeat([]byte{0x22}, 32)
	hqcSS := bytes.Repeat([]byte{0x33}, 64)
	salt := []byte("wave136-transcript-salt")

	// Pure-non-lattice MUST match CombinePureNonLatticeSecret bit-for-bit and reject lattice/ECC inputs
	pnlProfileKey, err := CombineProfileSecret(ProfilePureNonLattice, nil, nil, hqcSS, salt)
	if err != nil {
		t.Fatalf("CombineProfileSecret(pure-non-lattice): %v", err)
	}
	directPNL, err := CombinePureNonLatticeSecret(hqcSS, salt)
	if err != nil {
		t.Fatalf("CombinePureNonLatticeSecret: %v", err)
	}
	if !bytes.Equal(pnlProfileKey, directPNL) {
		t.Fatalf("pure-non-lattice profile key does not match CombinePureNonLatticeSecret")
	}
	if _, err := CombineProfileSecret(ProfilePureNonLattice, xSS, nil, hqcSS, salt); err == nil {
		t.Fatalf("FAIL-CLOSED violation: pure-non-lattice accepted X25519 secret")
	}
	if _, err := CombineProfileSecret(ProfilePureNonLattice, nil, mlSS, hqcSS, salt); err == nil {
		t.Fatalf("FAIL-CLOSED violation: pure-non-lattice accepted ML-KEM-1024 secret")
	}

	// Zero-lattice-SPOF MUST match CombineTripleHybridSecrets bit-for-bit
	spofKey, err := CombineProfileSecret(ProfileZeroLatticeSPOF, xSS, mlSS, hqcSS, salt)
	if err != nil {
		t.Fatalf("CombineProfileSecret(zero-lattice-spof): %v", err)
	}
	directTriple, err := CombineTripleHybridSecrets(xSS, mlSS, hqcSS, salt)
	if err != nil {
		t.Fatalf("CombineTripleHybridSecrets: %v", err)
	}
	if !bytes.Equal(spofKey, directTriple) {
		t.Fatalf("zero-lattice-spof profile key does not match CombineTripleHybridSecrets")
	}

	// CNSA 2.0 strict MUST use only ML-KEM-1024 and reject X25519/HQC inputs
	cnsaKey, err := CombineProfileSecret(ProfileCNSA20Strict, nil, mlSS, nil, salt)
	if err != nil {
		t.Fatalf("CombineProfileSecret(cnsa-2.0-strict): %v", err)
	}
	if len(cnsaKey) != 32 {
		t.Fatalf("CNSA 2.0 strict derived key len=%d, want 32", len(cnsaKey))
	}
	if _, err := CombineProfileSecret(ProfileCNSA20Strict, xSS, mlSS, nil, salt); err == nil {
		t.Fatalf("FAIL-CLOSED violation: cnsa-2.0-strict accepted X25519 secret")
	}
	if _, err := CombineProfileSecret(ProfileCNSA20Strict, nil, mlSS, hqcSS, salt); err == nil {
		t.Fatalf("FAIL-CLOSED violation: cnsa-2.0-strict accepted HQC-256 secret")
	}
	if _, err := CombineProfileSecret(ProfileCNSA20Strict, nil, []byte("short"), nil, salt); err == nil {
		t.Fatalf("FAIL-CLOSED violation: cnsa-2.0-strict accepted short ML-KEM secret")
	}

	// All 3 profile keys MUST be domain-separated (mutually distinct)
	if bytes.Equal(pnlProfileKey, spofKey) || bytes.Equal(pnlProfileKey, cnsaKey) || bytes.Equal(spofKey, cnsaKey) {
		t.Fatalf("domain separation failure across crypto profiles")
	}

	// Session profile checks fail closed accurately
	if err := ValidateSessionProfile(nil, ProfileZeroLatticeSPOF); err == nil {
		t.Fatalf("nil session must fail closed")
	}
	if err := ValidateSessionProfile(&Session{PureNonLattice: false}, ProfileZeroLatticeSPOF); err != nil {
		t.Fatalf("triple-hybrid session should pass zero-lattice-spof: %v", err)
	}
	if err := ValidateSessionProfile(&Session{PureNonLattice: false}, ProfilePureNonLattice); err == nil {
		t.Fatalf("triple-hybrid session must fail pure-non-lattice")
	}
	if err := ValidateSessionProfile(&Session{PureNonLattice: true}, ProfilePureNonLattice); err != nil {
		t.Fatalf("pure-non-lattice session should pass pure-non-lattice: %v", err)
	}
	if err := ValidateSessionProfile(&Session{PureNonLattice: true}, ProfileZeroLatticeSPOF); err == nil {
		t.Fatalf("pure-non-lattice session must fail zero-lattice-spof")
	}
	if err := ValidateSessionProfile(&Session{PureNonLattice: false}, ProfileCNSA20Strict); err == nil {
		t.Fatalf("non-CNSA session must fail closed under cnsa-2.0-strict")
	}
}
