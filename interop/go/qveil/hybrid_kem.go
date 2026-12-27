package qveil

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
)

// TripleHybridDomain binds three mathematically independent hardness assumptions:
// 1. Classical ECDH (X25519 — Curve25519 discrete log)
// 2. Lattice-based PQ KEM (NIST FIPS-203 ML-KEM-1024 — Module-LWE)
// 3. Code-based PQ KEM (NIST HQC-256 — Quasi-Cyclic Syndrome Decoding, matching Moonlab src/crypto/pqc/hqc_spec.c)
//
// Security property (IND-CCA2 / PQ-Hybrid Combiner):
// As long as ANY ONE of (X25519, ML-KEM-1024, HQC-256) remains unbroken, the combined
// 32-byte key is indistinguishable from uniform random (assuming SHA3-256 / HKDF-SHA3-256 PRF).
const TripleHybridDomain = "QIP-01/TRIPLE-HYBRID-X25519-MLKEM1024-HQC256-V1"

// PureNonLatticeDomain derives a 32-byte master secret exclusively from Code-Based
// NIST IR 8545 HQC-256 with zero lattice and zero classical elliptic-curve assumptions.
const PureNonLatticeDomain = "QIP-01/PURE-NON-LATTICE-HQC256-SLHDSA-V1"

// CombinePureNonLatticeSecret derives a 32-byte master secret exclusively from HQC-256
// and the full handshake transcript hash (zero X25519, zero ML-KEM-1024).
func CombinePureNonLatticeSecret(hqc256SS, transcriptSalt []byte) ([]byte, error) {
	if len(hqc256SS) != 32 && len(hqc256SS) != 64 {
		return nil, errors.New("HQC-256 shared secret must be 32 or 64 bytes")
	}
	ikm := make([]byte, 0, 4+len(hqc256SS))
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(hqc256SS)))
	ikm = append(ikm, l[:]...)
	ikm = append(ikm, hqc256SS...)
	defer zeroBytes(ikm)

	h := sha3.New256()
	h.Write([]byte(PureNonLatticeDomain))
	h.Write(transcriptSalt)
	salt := h.Sum(nil)

	return hkdfSha3(ikm, salt, PureNonLatticeDomain, 32), nil
}

// CombineTripleHybridSecrets derives a 32-byte master secret from X25519, ML-KEM-1024, and HQC-256
// shared secrets plus their public transcripts (ciphertexts/pubkeys) to prevent key-substitution attacks.
func CombineTripleHybridSecrets(x25519SS, mlkemSS, hqc256SS, transcriptSalt []byte) ([]byte, error) {
	if len(x25519SS) != 32 {
		return nil, errors.New("x25519 shared secret must be 32 bytes")
	}
	if len(mlkemSS) != 32 {
		return nil, errors.New("ML-KEM-1024 shared secret must be 32 bytes")
	}
	if len(hqc256SS) != 32 && len(hqc256SS) != 64 {
		return nil, errors.New("HQC-256 shared secret must be 32 or 64 bytes")
	}

	// Length-prefixed concatenation prevents any canonicalization ambiguity
	ikm := make([]byte, 0, 12+len(x25519SS)+len(mlkemSS)+len(hqc256SS))
	appendLP := func(b []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		ikm = append(ikm, l[:]...)
		ikm = append(ikm, b...)
	}
	appendLP(x25519SS)
	appendLP(mlkemSS)
	appendLP(hqc256SS)
	defer zeroBytes(ikm)

	h := sha3.New256()
	h.Write([]byte(TripleHybridDomain))
	h.Write(transcriptSalt)
	salt := h.Sum(nil)

	return hkdfSha3(ikm, salt, TripleHybridDomain, 32), nil
}
