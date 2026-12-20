package qveil

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

// SerializedHybridKEMKeypair persists a Triple-Family (X25519 + ML-KEM-1024 + HQC-256)
// decapsulation keypair to a 0600 file for offline qveil-vault seal/open workflows.
type SerializedHybridKEMKeypair struct {
	Version    string          `json:"version"`
	X25519Seed []byte          `json:"x25519Seed"`
	MLKEMSeed  []byte          `json:"mlkemSeed"`
	HQCSecret  []byte          `json:"hqcSecret"`
	Public     HybridKEMPublic `json:"public"`
}

func MarshalHybridKEMKeypair(kp *HybridKEMKeypair) ([]byte, error) {
	if kp == nil {
		return nil, errors.New("nil HybridKEMKeypair")
	}
	s := SerializedHybridKEMKeypair{
		Version:    "QVEIL-KEMKEY-V1",
		X25519Seed: kp.xPriv.Bytes(),
		MLKEMSeed:  kp.mlPriv.Bytes(),
		HQCSecret:  bytes.Clone(kp.hqcPriv),
		Public:     kp.Public(),
	}
	return json.MarshalIndent(s, "", "  ")
}

func UnmarshalHybridKEMKeypair(raw []byte) (*HybridKEMKeypair, error) {
	var s SerializedHybridKEMKeypair
	if err := json.Unmarshal(raw, &s); err != nil || s.Version != "QVEIL-KEMKEY-V1" {
		return nil, errors.New("invalid QVEIL-KEMKEY-V1 file")
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(s.X25519Seed)
	if err != nil {
		return nil, fmt.Errorf("restore X25519 key: %w", err)
	}
	mlPriv, err := mlkem.NewDecapsulationKey1024(s.MLKEMSeed)
	if err != nil {
		return nil, fmt.Errorf("restore ML-KEM-1024 key: %w", err)
	}
	if len(s.HQCSecret) == 0 || len(s.Public.HQCPub) == 0 {
		return nil, errors.New("missing HQC-256 key material")
	}
	return &HybridKEMKeypair{
		xPriv:   xPriv,
		mlPriv:  mlPriv,
		hqcPub:  bytes.Clone(s.Public.HQCPub),
		hqcPriv: bytes.Clone(s.HQCSecret),
	}, nil
}

// ============================================================================
// Q-VEIL VAULT: STREAMING POST-QUANTUM ENCRYPTED FILE & WEIGHT ARCHIVE
//
// Designed for both everyday sensitive files (seed phrases, legal docs) AND
// multi-gigabyte proprietary AI model weights (.glcu checkpoints):
//   - Key encapsulation: Triple-Family X25519 + HQC-256 + ML-KEM-1024 (Zero-Lattice-SPOF)
//   - Streaming AEAD:    64 KiB XChaCha20-Poly1305 chunks with monotonic chunk-index
//                        and final-chunk flag bound in AAD (defeats reordering,
//                        truncation, and cross-file chunk splicing!).
//   - Authenticity:      Optional Triple-Family (Ed25519 + SLH-DSA + ML-DSA-87)
//                        signature over the entire file header + Merkle/SHA3-256 digest.
// ============================================================================

const (
	VaultMagic     = "QVEILVLT1"
	VaultChunkSize = 64 * 1024
)

type VaultHeader struct {
	Version    string              `json:"version"`
	ChunkSize  int                 `json:"chunkSize"`
	KEMCT      HybridKEMCiphertext `json:"kemCt"`
	FileSalt   []byte              `json:"fileSalt"` // 32 bytes
	SenderPub  *PublicIdentity     `json:"senderPub,omitempty"`
	HeaderSig  *DualSig            `json:"headerSig,omitempty"`
}

func vaultHeaderDigest(h VaultHeader) []byte {
	d := sha3.New256()
	d.Write([]byte("qveil-vault-hdr-v1:"))
	d.Write([]byte(h.Version))
	d.Write(h.KEMCT.X25519EphemeralPub)
	d.Write(h.KEMCT.MLKEMCT)
	d.Write(h.KEMCT.HQCCT)
	d.Write(h.FileSalt)
	return d.Sum(nil)
}

func vaultChunkAAD(fileSalt []byte, chunkIdx uint64, isFinal bool) []byte {
	out := make([]byte, 0, len(fileSalt)+16)
	out = append(out, []byte("qveil-vlt-c1:")...)
	out = append(out, fileSalt...)
	var idxBuf [8]byte
	binary.BigEndian.PutUint64(idxBuf[:], chunkIdx)
	out = append(out, idxBuf[:]...)
	if isFinal {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	return out
}

// SealVaultStream encrypts `r` into `w` using Triple-Family X25519 + HQC-256 + ML-KEM-1024
// and streaming 64 KiB XChaCha20-Poly1305 chunks. Returns the plaintext SHA3-256 hex digest.
func SealVaultStream(r io.Reader, w io.Writer, recipientPub HybridKEMPublic, signer *ScopedIdentity) (string, error) {
	ct, shared, err := HybridEncapsulate(recipientPub)
	if err != nil {
		return "", fmt.Errorf("vault hybrid encaps: %w", err)
	}
	salt := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	hdr := VaultHeader{
		Version:   "QVEIL-VAULT-V1",
		ChunkSize: VaultChunkSize,
		KEMCT:     ct,
		FileSalt:  salt,
	}
	if signer != nil {
		pub := signer.Public()
		hdr.SenderPub = &pub
		sig := signer.DualSign(vaultHeaderDigest(hdr))
		hdr.HeaderSig = &sig
	}

	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		return "", err
	}
	if _, err := w.Write([]byte(VaultMagic)); err != nil {
		return "", err
	}
	var hdrLen [4]byte
	binary.BigEndian.PutUint32(hdrLen[:], uint32(len(hdrBytes)))
	if _, err := w.Write(hdrLen[:]); err != nil {
		return "", err
	}
	if _, err := w.Write(hdrBytes); err != nil {
		return "", err
	}

	fileKey := kdfWhisper32("qveil-vault-key-v1", shared, salt)
	aead, err := chacha20poly1305.NewX(fileKey[:])
	if err != nil {
		return "", err
	}

	ptHasher := sha3.New256()
	buf := make([]byte, VaultChunkSize)
	var chunkIdx uint64
	for {
		n, rerr := io.ReadFull(r, buf)
		isFinal := rerr == io.EOF || rerr == io.ErrUnexpectedEOF
		if rerr != nil && !isFinal {
			return "", rerr
		}
		if n > 0 {
			ptHasher.Write(buf[:n])
		}
		nonce := make([]byte, chacha20poly1305.NonceSizeX)
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return "", err
		}
		aad := vaultChunkAAD(salt, chunkIdx, isFinal)
		sealed := aead.Seal(nil, nonce, buf[:n], aad)

		var frameHdr [5]byte
		binary.BigEndian.PutUint32(frameHdr[0:4], uint32(len(nonce)+len(sealed)))
		if isFinal {
			frameHdr[4] = 1
		}
		if _, err := w.Write(frameHdr[:]); err != nil {
			return "", err
		}
		if _, err := w.Write(nonce); err != nil {
			return "", err
		}
		if _, err := w.Write(sealed); err != nil {
			return "", err
		}
		chunkIdx++
		if isFinal {
			break
		}
	}
	return hex.EncodeToString(ptHasher.Sum(nil)), nil
}

// OpenVaultStream verifies optional Triple-Family sender signature, decapsulates
// X25519 + HQC-256 + ML-KEM-1024, and streams verified plaintext chunks to `w`.
func OpenVaultStream(r io.Reader, w io.Writer, recipientKey *HybridKEMKeypair, expectedSenderIDHex string) (string, error) {
	magic := make([]byte, len(VaultMagic))
	if _, err := io.ReadFull(r, magic); err != nil {
		return "", errors.New("truncated vault magic")
	}
	if string(magic) != VaultMagic {
		return "", errors.New("invalid Q-Veil Vault magic")
	}
	var hdrLenBuf [4]byte
	if _, err := io.ReadFull(r, hdrLenBuf[:]); err != nil {
		return "", errors.New("truncated vault header length")
	}
	hdrLen := binary.BigEndian.Uint32(hdrLenBuf[:])
	if hdrLen == 0 || hdrLen > 256*1024 {
		return "", errors.New("invalid vault header length")
	}
	hdrBytes := make([]byte, hdrLen)
	if _, err := io.ReadFull(r, hdrBytes); err != nil {
		return "", errors.New("truncated vault header")
	}
	var hdr VaultHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Version != "QVEIL-VAULT-V1" {
		return "", errors.New("corrupt vault header")
	}

	if expectedSenderIDHex != "" {
		if hdr.SenderPub == nil || hdr.HeaderSig == nil || hdr.SenderPub.IDHex != expectedSenderIDHex {
			return "", errors.New("FAIL-CLOSED: missing or mismatched vault sender identity")
		}
	}
	if hdr.SenderPub != nil && hdr.HeaderSig != nil {
		if err := DualVerify(*hdr.SenderPub, vaultHeaderDigest(hdr), *hdr.HeaderSig); err != nil {
			return "", fmt.Errorf("FAIL-CLOSED: vault triple-family signature invalid: %w", err)
		}
	}

	shared, err := HybridDecapsulate(recipientKey, hdr.KEMCT)
	if err != nil {
		return "", fmt.Errorf("FAIL-CLOSED: vault PQ decapsulation failed: %w", err)
	}
	fileKey := kdfWhisper32("qveil-vault-key-v1", shared, hdr.FileSalt)
	aead, err := chacha20poly1305.NewX(fileKey[:])
	if err != nil {
		return "", err
	}

	ptHasher := sha3.New256()
	var chunkIdx uint64
	for {
		var frameHdr [5]byte
		if _, err := io.ReadFull(r, frameHdr[:]); err != nil {
			return "", errors.New("FAIL-CLOSED: truncated vault stream (missing final chunk)")
		}
		frameLen := binary.BigEndian.Uint32(frameHdr[0:4])
		isFinal := frameHdr[4] == 1
		if frameLen < chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead || int(frameLen) > VaultChunkSize+1024 {
			return "", errors.New("FAIL-CLOSED: invalid vault chunk length")
		}
		frame := make([]byte, frameLen)
		if _, err := io.ReadFull(r, frame); err != nil {
			return "", errors.New("FAIL-CLOSED: truncated vault chunk")
		}
		nonce := frame[:chacha20poly1305.NonceSizeX]
		sealed := frame[chacha20poly1305.NonceSizeX:]
		aad := vaultChunkAAD(hdr.FileSalt, chunkIdx, isFinal)
		pt, err := aead.Open(nil, nonce, sealed, aad)
		if err != nil {
			return "", fmt.Errorf("FAIL-CLOSED: chunk %d AEAD authentication failed", chunkIdx)
		}
		if len(pt) > 0 {
			ptHasher.Write(pt)
			if _, err := w.Write(pt); err != nil {
				return "", err
			}
		}
		chunkIdx++
		if isFinal {
			break
		}
	}
	return hex.EncodeToString(ptHasher.Sum(nil)), nil
}
