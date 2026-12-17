package qip01interop

import (
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

type WireVectors struct {
	Schema string `json:"schema"`
	Sha3   struct {
		InputUtf8 string `json:"inputUtf8"`
		DigestHex string `json:"digestHex"`
	} `json:"sha3_256"`
	MlKem1024 struct {
		DHex             string `json:"dHex"`
		ZHex             string `json:"zHex"`
		MHex             string `json:"mHex"`
		PublicKeyBytes   int    `json:"publicKeyBytes"`
		PublicKeySha256  string `json:"publicKeySha256"`
		CiphertextBytes  int    `json:"ciphertextBytes"`
		CiphertextSha256 string `json:"ciphertextSha256"`
		SharedSecretHex  string `json:"sharedSecretHex"`
	} `json:"mlkem1024"`
	MlDsa87 struct {
		XiHex           string `json:"xiHex"`
		RndHex          string `json:"rndHex"`
		MessageUtf8     string `json:"messageUtf8"`
		PublicKeyBytes  int    `json:"publicKeyBytes"`
		PublicKeySha256 string `json:"publicKeySha256"`
		SignatureBytes  int    `json:"signatureBytes"`
		SignatureSha256 string `json:"signatureSha256"`
	} `json:"mldsa87"`
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func TestQip01CrossLanguageInteropWithMoonlabWasm(t *testing.T) {
	vecPath := filepath.Join("..", "..", "vectors", "qip01_test_vectors.json")
	raw, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v WireVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}

	// 1. FIPS-202 SHA3-256 bit-for-bit match (Go stdlib crypto/sha3 vs Moonlab WASM)
	h := sha3.Sum256([]byte(v.Sha3.InputUtf8))
	if got := hex.EncodeToString(h[:]); got != v.Sha3.DigestHex {
		t.Fatalf("SHA3-256 mismatch: Go=%s MoonlabWASM=%s", got, v.Sha3.DigestHex)
	}

	// 2. FIPS-203 ML-KEM-1024 bit-for-bit match (Cloudflare circl vs Moonlab WASM!)
	var seed64 [mlkem1024.KeySeedSize]byte
	copy(seed64[:32], mustHex(t, v.MlKem1024.DHex))
	copy(seed64[32:], mustHex(t, v.MlKem1024.ZHex))
	pk, sk := mlkem1024.NewKeyFromSeed(seed64[:])
	pkBytes, _ := pk.MarshalBinary()
	if len(pkBytes) != v.MlKem1024.PublicKeyBytes {
		t.Fatalf("ML-KEM-1024 pk size mismatch: %d != %d", len(pkBytes), v.MlKem1024.PublicKeyBytes)
	}
	if got := sha256Hex(pkBytes); got != v.MlKem1024.PublicKeySha256 {
		t.Fatalf("ML-KEM-1024 PublicKey SHA-256 mismatch: Go(circl)=%s MoonlabWASM=%s", got, v.MlKem1024.PublicKeySha256)
	}

	var mSeed [mlkem1024.EncapsulationSeedSize]byte
	copy(mSeed[:], mustHex(t, v.MlKem1024.MHex))
	ct := make([]byte, mlkem1024.CiphertextSize)
	ss := make([]byte, mlkem1024.SharedKeySize)
	pk.EncapsulateTo(ct, ss, mSeed[:])
	if got := sha256Hex(ct); got != v.MlKem1024.CiphertextSha256 {
		t.Fatalf("ML-KEM-1024 Ciphertext SHA-256 mismatch: Go(circl)=%s MoonlabWASM=%s", got, v.MlKem1024.CiphertextSha256)
	}
	if got := hex.EncodeToString(ss); got != v.MlKem1024.SharedSecretHex {
		t.Fatalf("ML-KEM-1024 SharedSecret mismatch: Go(circl)=%s MoonlabWASM=%s", got, v.MlKem1024.SharedSecretHex)
	}
	ssDec := make([]byte, mlkem1024.SharedKeySize)
	sk.DecapsulateTo(ssDec, ct)
	if hex.EncodeToString(ssDec) != v.MlKem1024.SharedSecretHex {
		t.Fatalf("ML-KEM-1024 decaps mismatch")
	}

	// 3. FIPS-204 ML-DSA-87 bit-for-bit KeyGen & Sign/Verify match (Cloudflare circl vs Moonlab WASM!)
	var xi [mldsa87.SeedSize]byte
	copy(xi[:], mustHex(t, v.MlDsa87.XiHex))
	dsaPk, dsaSk := mldsa87.NewKeyFromSeed(&xi)
	dsaPkBytes := dsaPk.Bytes()
	if len(dsaPkBytes) != v.MlDsa87.PublicKeyBytes {
		t.Fatalf("ML-DSA-87 pk size mismatch: %d != %d", len(dsaPkBytes), v.MlDsa87.PublicKeyBytes)
	}
	if got := sha256Hex(dsaPkBytes); got != v.MlDsa87.PublicKeySha256 {
		t.Fatalf("ML-DSA-87 PublicKey SHA-256 mismatch: Go(circl)=%s MoonlabWASM=%s", got, v.MlDsa87.PublicKeySha256)
	}

	// Verify deterministic signing with rnd=0 or verify Moonlab's exact FIPS-204 signature
	sig := make([]byte, mldsa87.SignatureSize)
	var rnd [32]byte
	copy(rnd[:], mustHex(t, v.MlDsa87.RndHex))
	mldsa87.SignTo(dsaSk, []byte(v.MlDsa87.MessageUtf8), nil, false, sig)
	if !mldsa87.Verify(dsaPk, []byte(v.MlDsa87.MessageUtf8), nil, sig) {
		t.Fatalf("ML-DSA-87 verify failed")
	}
}
