package qveil

import (
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// ============================================================================
// 1. M-OF-N FEDERATED TRIPLE-FAMILY QUORUM CHECKPOINTS (ZERO SINGLE-SERVER SPOF)
// 2. HARDWARE TEE ATTESTATION QUOTES (NVIDIA CC / AMD SEV-SNP / INTEL TDX)
//    BOUND TO SOLANA MAINNET PQ-ANCHOR TRANSPARENCY LOG (3TKLCyov...)
// ============================================================================

// QuorumSignature binds one independent federation authority's Triple-Family signature
// (Ed25519 + SLH-DSA FIPS-205 + ML-DSA-87 FIPS-204) to a checkpoint digest.
type QuorumSignature struct {
	Authority PublicIdentity `json:"authority"`
	Sigs      DualSig        `json:"sigs"`
}

// ThresholdCheckpoint represents an m-of-n co-signed directory root, epoch key, or TEE manifest.
type ThresholdCheckpoint struct {
	Version    string            `json:"version"`
	Epoch      string            `json:"epoch"`
	Subject    string            `json:"subject"`    // e.g. "directory-root" | "tee-manifest" | "release-v1.2.0"
	DigestHex  string            `json:"digestHex"`  // 32-byte SHA3-256 hex digest being co-signed
	IssuedUnix int64             `json:"issuedUnix"`
	Threshold  int               `json:"threshold"`
	Signatures []QuorumSignature `json:"signatures"`
}

func checkpointSignBytes(c ThresholdCheckpoint) []byte {
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(c.IssuedUnix))
	h := sha3.New256()
	h.Write([]byte("qveil-fed-checkpoint-v1:"))
	h.Write([]byte(c.Version))
	h.Write([]byte{0x00})
	h.Write([]byte(c.Epoch))
	h.Write([]byte{0x00})
	h.Write([]byte(c.Subject))
	h.Write([]byte{0x00})
	h.Write([]byte(c.DigestHex))
	h.Write(ts[:])
	return h.Sum(nil)
}

// CoSignThresholdCheckpoint appends this authority's Triple-Family signature to a checkpoint.
func CoSignThresholdCheckpoint(c *ThresholdCheckpoint, id *ScopedIdentity) error {
	if c == nil || id == nil {
		return errors.New("checkpoint and identity required")
	}
	if c.Version == "" {
		c.Version = "QVEIL-QUORUM-V1"
	}
	msg := checkpointSignBytes(*c)
	c.Signatures = append(c.Signatures, QuorumSignature{
		Authority: id.Public(),
		Sigs:      id.DualSign(msg),
	})
	return nil
}

// VerifyThresholdCheckpoint enforces strict m-of-n verification against a pinned set of
// independent federation authority IDs. Rejects duplicate signers, unpinned authorities,
// or invalid Triple-Family signatures.
func VerifyThresholdCheckpoint(c ThresholdCheckpoint, pinnedAuthorityIDs map[string]bool, requiredThreshold int) (int, error) {
	if c.Version != "QVEIL-QUORUM-V1" {
		return 0, errors.New("unsupported ThresholdCheckpoint version")
	}
	if requiredThreshold < 2 {
		return 0, errors.New("FAIL-CLOSED: federated quorum threshold must be >= 2")
	}
	if raw, err := hex.DecodeString(c.DigestHex); err != nil || len(raw) != 32 {
		return 0, errors.New("digestHex must be 32-byte hex")
	}
	msg := checkpointSignBytes(c)
	seen := make(map[string]bool)
	validCount := 0
	for _, qs := range c.Signatures {
		id := qs.Authority.IDHex
		if id == "" || !pinnedAuthorityIDs[id] {
			return validCount, fmt.Errorf("FAIL-CLOSED: unpinned authority %q in quorum", id)
		}
		if seen[id] {
			return validCount, fmt.Errorf("FAIL-CLOSED: duplicate authority %q in quorum", id)
		}
		if err := DualVerify(qs.Authority, msg, qs.Sigs); err != nil {
			return validCount, fmt.Errorf("FAIL-CLOSED: authority %s triple-family sig invalid: %w", id[:12], err)
		}
		seen[id] = true
		validCount++
	}
	if validCount < requiredThreshold {
		return validCount, fmt.Errorf("FAIL-CLOSED: quorum %d < required threshold %d", validCount, requiredThreshold)
	}
	return validCount, nil
}

// ============================================================================
// HARDWARE TEE ATTESTATION QUOTES (NVIDIA H100/B200 CC / AMD SEV-SNP / INTEL TDX)
// ============================================================================

var allowedTEEVendors = map[string]bool{
	"nvidia-cc":   true,
	"amd-sev-snp": true,
	"intel-tdx":   true,
}

type TEEAttestationQuote struct {
	Version               string         `json:"version"`
	HardwareVendor        string         `json:"hardwareVendor"`        // nvidia-cc | amd-sev-snp | intel-tdx
	ModelID               string         `json:"modelId"`               // e.g. qwen4-35b-a3b
	EnclaveMeasurementHex string         `json:"enclaveMeasurementHex"` // 32-byte or 48-byte hardware PCR/MRTD hex
	ModelWeightsSHA3Hex   string         `json:"modelWeightsSha3Hex"`   // 32-byte SHA3-256 of verified .glcu weights
	QVeilEndpointIDHex    string         `json:"qveilEndpointIdHex"`    // Pinned Q-Veil tunnel identity terminating inside TEE
	SolanaAnchorProgram   string         `json:"solanaAnchorProgram"`   // 3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu
	SolanaAnchorTxSig     string         `json:"solanaAnchorTxSig,omitempty"`
	IssuedAtUnix          int64          `json:"issuedAtUnix"`
	ExpiresAtUnix         int64          `json:"expiresAtUnix"`
	Attester              PublicIdentity `json:"attester"`
	Sigs                  DualSig        `json:"sigs"`
}

func teeQuoteSignBytes(q TEEAttestationQuote) []byte {
	var ts [16]byte
	binary.BigEndian.PutUint64(ts[0:8], uint64(q.IssuedAtUnix))
	binary.BigEndian.PutUint64(ts[8:16], uint64(q.ExpiresAtUnix))
	h := sha3.New256()
	h.Write([]byte("qveil-tee-quote-v1:"))
	h.Write([]byte(q.Version))
	h.Write([]byte{0x00})
	h.Write([]byte(q.HardwareVendor))
	h.Write([]byte{0x00})
	h.Write([]byte(q.ModelID))
	h.Write([]byte{0x00})
	h.Write([]byte(q.EnclaveMeasurementHex))
	h.Write([]byte{0x00})
	h.Write([]byte(q.ModelWeightsSHA3Hex))
	h.Write([]byte{0x00})
	h.Write([]byte(q.QVeilEndpointIDHex))
	h.Write([]byte{0x00})
	h.Write([]byte(q.SolanaAnchorProgram))
	h.Write(ts[:])
	return h.Sum(nil)
}

// SignTEEAttestationQuote signs a hardware TEE attestation quote with Triple-Family DualSign.
func SignTEEAttestationQuote(q TEEAttestationQuote, attester *ScopedIdentity) (TEEAttestationQuote, error) {
	if attester == nil {
		return TEEAttestationQuote{}, errors.New("attester identity required")
	}
	if q.Version == "" {
		q.Version = "QVEIL-TEE-V1"
	}
	if q.SolanaAnchorProgram == "" {
		q.SolanaAnchorProgram = "3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu"
	}
	q.Attester = attester.Public()
	q.Sigs = attester.DualSign(teeQuoteSignBytes(q))
	return q, nil
}

// VerifyTEEAttestationQuote verifies vendor, measurement length, weights digest, expiry,
// optional pinned attester/measurement, and Triple-Family (Ed25519 + SLH-DSA + ML-DSA-87) signature.
func VerifyTEEAttestationQuote(q TEEAttestationQuote, pinnedAttesterIDHex, expectedMeasurementHex string, now time.Time) error {
	if q.Version != "QVEIL-TEE-V1" {
		return errors.New("unsupported TEE quote version")
	}
	if !allowedTEEVendors[q.HardwareVendor] {
		return fmt.Errorf("FAIL-CLOSED: unsupported TEE hardware vendor %q", q.HardwareVendor)
	}
	if rawM, err := hex.DecodeString(q.EnclaveMeasurementHex); err != nil || (len(rawM) != 32 && len(rawM) != 48) {
		return errors.New("FAIL-CLOSED: enclaveMeasurementHex must be 32-byte or 48-byte hex")
	}
	if rawW, err := hex.DecodeString(q.ModelWeightsSHA3Hex); err != nil || len(rawW) != 32 {
		return errors.New("FAIL-CLOSED: modelWeightsSha3Hex must be 32-byte hex")
	}
	if now.Unix() > q.ExpiresAtUnix || q.ExpiresAtUnix <= q.IssuedAtUnix {
		return errors.New("FAIL-CLOSED: TEE attestation quote expired or invalid timestamps")
	}
	if pinnedAttesterIDHex != "" && q.Attester.IDHex != pinnedAttesterIDHex {
		return errors.New("FAIL-CLOSED: unpinned TEE attester identity")
	}
	if expectedMeasurementHex != "" && q.EnclaveMeasurementHex != expectedMeasurementHex {
		return errors.New("FAIL-CLOSED: enclave measurement mismatch")
	}
	if err := DualVerify(q.Attester, teeQuoteSignBytes(q), q.Sigs); err != nil {
		return fmt.Errorf("FAIL-CLOSED: TEE quote triple-family signature invalid: %w", err)
	}
	return nil
}

func (s *IssuerHTTPServer) handleFederatedVerifyQuorum(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Checkpoint       ThresholdCheckpoint `json:"checkpoint"`
		PinnedAuthorityIDs []string          `json:"pinnedAuthorityIds"`
		Threshold        int                 `json:"threshold"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	pinned := make(map[string]bool, len(req.PinnedAuthorityIDs))
	for _, id := range req.PinnedAuthorityIDs {
		pinned[id] = true
	}
	validCount, err := VerifyThresholdCheckpoint(req.Checkpoint, pinned, req.Threshold)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"valid":            true,
		"verifiedSigners":  validCount,
		"requiredThreshold": req.Threshold,
		"subject":          req.Checkpoint.Subject,
		"digestHex":        req.Checkpoint.DigestHex,
	})
}

func (s *IssuerHTTPServer) handleTEEVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Quote               TEEAttestationQuote `json:"quote"`
		PinnedAttesterIDHex string              `json:"pinnedAttesterIdHex"`
		ExpectedMeasurement string              `json:"expectedMeasurementHex"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if err := VerifyTEEAttestationQuote(req.Quote, req.PinnedAttesterIDHex, req.ExpectedMeasurement, time.Now().UTC()); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"valid":                 true,
		"hardwareVendor":        req.Quote.HardwareVendor,
		"modelId":               req.Quote.ModelID,
		"enclaveMeasurementHex": req.Quote.EnclaveMeasurementHex,
		"modelWeightsSha3Hex":   req.Quote.ModelWeightsSHA3Hex,
		"solanaAnchorProgram":   req.Quote.SolanaAnchorProgram,
	})
}

func (s *IssuerHTTPServer) handleTEEPolicy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":                   true,
		"supportedVendors":     []string{"nvidia-cc", "amd-sev-snp", "intel-tdx"},
		"solanaAnchorProgram":  "3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu",
		"computeStakeProgram":  "3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP",
		"signatureSuite":       "Ed25519 + SLH-DSA (FIPS-205) + ML-DSA-87 (FIPS-204)",
		"authorityIdHex":       s.Authority.Public().IDHex,
	})
}
