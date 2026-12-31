package qveil

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// 1. ZERO-RSA POST-QUANTUM ANONYMOUS VOUCHER ENDPOINTS
//    POST /v1/pq-vouchers/mint   (SHA3-256 Merkle Batch + SLH-DSA + ML-DSA-87)
//    POST /v1/pq-vouchers/verify (Merkle Inclusion + Triple-Family Sig + Nullifier)
//
// 2. SYBIL-RESISTANT DEPIN RELAY BOND GATE
//    POST /v1/relays/register    (Requires role==1 locked $TSOTCHKE Mainnet bond)
// ============================================================================

// SolanaRelayBondVerifier verifies a locked `role == 1` DePIN Relay Operator bond
// on `3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP`.
type SolanaRelayBondVerifier struct {
	RPCURL       string
	ProgramID    string
	Epoch        string
	MinBondUnits uint64 // Default: 10_000_000_000 (10,000 $TSOTCHKE at 6 decimals)
	HTTPClient   *http.Client
}

// VerifyRelayBond validates a signed `stake:<epoch>:<stakerHex>:<pda>:<ed25519SigHex>` receipt
// and asserts on-chain `role == 1` (DePIN Relay Bond), `staked_amount >= MinBondUnits`, and `unlock_ts > now`.
func (v *SolanaRelayBondVerifier) VerifyRelayBond(ctx context.Context, receipt string) (uint64, string, error) {
	if !strings.HasPrefix(receipt, "stake:") {
		return 0, "", errors.New("bondReceipt must start with stake:")
	}
	parts := strings.Split(receipt, ":")
	if len(parts) != 5 {
		return 0, "", errors.New("invalid bondReceipt format")
	}
	epoch, stakerHex, pdaAddr, sigHex := parts[1], parts[2], parts[3], parts[4]
	if v.Epoch != "" && epoch != v.Epoch {
		return 0, "", fmt.Errorf("bondReceipt epoch %q != active epoch %q", epoch, v.Epoch)
	}
	stakerPub, err := hex.DecodeString(stakerHex)
	if err != nil || len(stakerPub) != ed25519.PublicKeySize {
		return 0, "", errors.New("invalid operator Ed25519 pubkey hex")
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return 0, "", errors.New("invalid operator Ed25519 signature hex")
	}
	msg := []byte("qveil-compute-stake-v1:" + epoch + ":" + pdaAddr)
	if !ed25519.Verify(ed25519.PublicKey(stakerPub), msg, sig) {
		return 0, "", errors.New("FAIL-CLOSED: invalid Ed25519 signature on DePIN relay bond")
	}

	client := v.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	reqBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "getAccountInfo",
		"params":  []any{pdaAddr, map[string]any{"encoding": "base64", "commitment": "finalized"}},
	})
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, v.RPCURL, bytes.NewReader(reqBody))
	if err != nil {
		return 0, "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	if err != nil {
		return 0, "", fmt.Errorf("solana RPC error: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))

	var parsed struct {
		Result struct {
			Value *struct {
				Owner string   `json:"owner"`
				Data  []string `json:"data"`
			} `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.Result.Value == nil {
		return 0, "", errors.New("DePIN relay bond PDA not found on-chain")
	}
	if v.ProgramID != "" && parsed.Result.Value.Owner != v.ProgramID {
		return 0, "", fmt.Errorf("FAIL-CLOSED: bond PDA owner %s != pinned program %s", parsed.Result.Value.Owner, v.ProgramID)
	}
	if len(parsed.Result.Value.Data) < 1 {
		return 0, "", errors.New("empty bond PDA data")
	}
	acctData, err := base64.StdEncoding.DecodeString(parsed.Result.Value.Data[0])
	if err != nil || len(acctData) != 59 {
		return 0, "", errors.New("malformed ComputeStakeAccount data")
	}
	expectedDisc := []byte{65, 128, 49, 36, 94, 194, 225, 151}
	if !bytes.Equal(acctData[0:8], expectedDisc) {
		return 0, "", errors.New("FAIL-CLOSED: invalid ComputeStakeAccount discriminator")
	}
	if !bytes.Equal(acctData[8:40], stakerPub) {
		return 0, "", errors.New("FAIL-CLOSED: on-chain staker does not match operator signer")
	}
	stakedAmount := binary.LittleEndian.Uint64(acctData[40:48])
	unlockTs := int64(binary.LittleEndian.Uint64(acctData[48:56]))
	role := acctData[56]
	if role != 1 {
		return 0, "", errors.New("FAIL-CLOSED: stake role must be 1 (DePIN Relay Bond)")
	}
	if unlockTs <= time.Now().UTC().Unix() {
		return 0, "", errors.New("FAIL-CLOSED: DePIN relay bond lockup has expired")
	}
	minBond := v.MinBondUnits
	if minBond == 0 {
		minBond = 10_000_000_000 // 10,000 $TSOTCHKE
	}
	if stakedAmount < minBond {
		return 0, "", fmt.Errorf("FAIL-CLOSED: bonded %d below minimum %d base units", stakedAmount, minBond)
	}
	return stakedAmount, stakerHex, nil
}

func (s *IssuerHTTPServer) handlePQVoucherMint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PaymentReceipt string   `json:"paymentReceipt"`
		Commitments    []string `json:"commitments"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if len(req.Commitments) == 0 || len(req.Commitments) > 64 {
		http.Error(w, "commitments must contain 1..64 opaque SHA3-256 hex leaves", http.StatusBadRequest)
		return
	}
	leaves := make([][32]byte, len(req.Commitments))
	for i, cHex := range req.Commitments {
		raw, err := hex.DecodeString(strings.TrimSpace(cHex))
		if err != nil || len(raw) != 32 {
			http.Error(w, fmt.Sprintf("commitment[%d] must be 32-byte hex", i), http.StatusBadRequest)
			return
		}
		copy(leaves[i][:], raw)
	}

	quota, receiptID, err := s.Verifier.VerifyPayment(r.Context(), req.PaymentReceipt)
	if err != nil {
		http.Error(w, "payment verification failed: "+err.Error(), http.StatusPaymentRequired)
		return
	}
	if len(leaves) > quota {
		http.Error(w, fmt.Sprintf("requested %d PQ vouchers exceeds quota %d", len(leaves), quota), http.StatusBadRequest)
		return
	}

	// Canonical unified receipt key shared with RFC 9474 /v1/vouchers/blind-sign
	// and /v1/puc/shielded/deposit via the shared EntitlementLedger!
	recHash := sha3.Sum256([]byte(receiptID))
	recKey := hex.EncodeToString(recHash[:])

	s.mu.RLock()
	_, alreadyUsed := s.usedReceipt[recKey]
	epoch := s.Issuer.Epoch
	s.mu.RUnlock()
	if alreadyUsed {
		http.Error(w, "payment receipt already redeemed", http.StatusConflict)
		return
	}
	if s.entitlements != nil {
		// Reserve full receipt quota so a receipt partially claimed via RSA blind-sign
		// can NEVER also be redeemed via PQ mint (blocks cross-scheme mixing & over-mint).
		if _, _, rErr := s.entitlements.Reserve(recKey, quota, quota, ""); rErr != nil {
			http.Error(w, "payment receipt already partially or fully redeemed: "+rErr.Error(), http.StatusConflict)
			return
		}
	}

	batch, proofs, err := IssuePQVoucherBatch(epoch, s.Authority, leaves)
	if err != nil {
		if s.entitlements != nil {
			s.entitlements.Release(recKey, quota)
		}
		http.Error(w, "PQ voucher batch signing failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	fullyConsumed := true
	if s.entitlements != nil {
		var wErr error
		fullyConsumed, _, wErr = s.entitlements.CommitCount(recKey, "", quota, nil)
		if wErr != nil {
			http.Error(w, "entitlement WAL write failed", http.StatusInternalServerError)
			return
		}
	}
	if fullyConsumed {
		s.mu.Lock()
		if s.receiptStore != nil {
			_, _ = s.receiptStore.MarkSpent(recKey)
		}
		s.usedReceipt[recKey] = struct{}{}
		s.mu.Unlock()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"scheme": "SHA3-256+SLH-DSA+ML-DSA-87-ZeroRSA",
		"epoch":  epoch,
		"batch":  batch,
		"proofs": proofs,
	})
}

func (s *IssuerHTTPServer) handlePQVoucherVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var v PQAnonymousVoucher
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&v); err != nil {
		http.Error(w, "invalid PQAnonymousVoucher JSON", http.StatusBadRequest)
		return
	}
	s.mu.RLock()
	pv := s.PQVerifier
	s.mu.RUnlock()
	if pv == nil {
		http.Error(w, "PQ voucher verifier unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := pv.Redeem(&v); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	nh := sha3.Sum256(v.Nullifier[:])
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"valid":         true,
		"scheme":        "SHA3-256+SLH-DSA+ML-DSA-87-ZeroRSA",
		"epoch":         v.Epoch,
		"nullifierHash": hex.EncodeToString(nh[:]),
	})
}

func validateRelayMetaField(field, val string, required bool, maxLen int) error {
	if val == "" {
		if required {
			return fmt.Errorf("missing required relay %s", field)
		}
		return nil
	}
	if len(val) > maxLen {
		return fmt.Errorf("relay %s exceeds max length %d", field, maxLen)
	}
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("relay %s cannot be blank whitespace", field)
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		isAllowedPunct := c == '-' || c == ' ' || c == '.' || c == '/'
		if !isAlpha && !isDigit && !isAllowedPunct {
			return fmt.Errorf("relay %s contains disallowed character", field)
		}
	}
	return nil
}

func validateRelayHostPortField(field, addr string, required bool) error {
	if addr == "" {
		if required {
			return fmt.Errorf("missing required relay %s", field)
		}
		return nil
	}
	if len(addr) > 128 || strings.TrimSpace(addr) != addr || strings.ContainsAny(addr, "<>\"'` \t\r\n/\\") {
		return fmt.Errorf("invalid relay %s", field)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return fmt.Errorf("invalid relay %s host:port", field)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid relay %s port", field)
	}
	return nil
}

func (s *IssuerHTTPServer) handleRelayRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.RelayBondVerifier == nil {
		http.Error(w, "DePIN relay bond registration disabled", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		BondReceipt string `json:"bondReceipt"`
		Transport   string `json:"transport,omitempty"`
		Relay       struct {
			RelayDescriptor
			Transport string `json:"transport,omitempty"`
		} `json:"relay"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 128*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if req.Relay.Addr == "" || req.Relay.Jurisdiction == "" || req.Relay.Role == "" || req.Relay.Identity.IDHex == "" {
		http.Error(w, "relay must specify addr, jurisdiction, role, and identity.idHex", http.StatusBadRequest)
		return
	}
	if err := validateRelayMetaField("jurisdiction", req.Relay.Jurisdiction, true, 32); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := validateRelayMetaField("region", req.Relay.Region, false, 64); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := validateRelayMetaField("role", req.Relay.Role, true, 16); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	switch req.Relay.Role {
	case "guard", "exit", "middle":
	default:
		http.Error(w, "relay role must be one of guard, exit, middle", http.StatusBadRequest)
		return
	}
	if err := validateRelayMetaField("transport", req.Relay.Transport, false, 24); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := validateRelayMetaField("transport", req.Transport, false, 24); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := validateRelayHostPortField("addr", req.Relay.Addr, true); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := validateRelayHostPortField("quicAddr", req.Relay.QuicAddr, false); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := validateRelayHostPortField("realityAddr", req.Relay.RealityAddr, false); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := req.Relay.Identity.Validate(); err != nil {
		http.Error(w, "invalid relay identity: "+err.Error(), http.StatusBadRequest)
		return
	}
	relayDesc := req.Relay.RelayDescriptor
	bondedUnits, operatorHex, err := s.RelayBondVerifier.VerifyRelayBond(r.Context(), req.BondReceipt)
	if err != nil {
		http.Error(w, "relay bond verification failed: "+err.Error(), http.StatusForbidden)
		return
	}

	const maxRelaysPerOperator = 5
	s.regMu.Lock()
	defer s.regMu.Unlock()

	s.mu.Lock()
	if s.operatorRelays == nil {
		s.operatorRelays = make(map[string]map[string]struct{})
	}
	opSet := s.operatorRelays[operatorHex]
	if opSet == nil {
		opSet = make(map[string]struct{})
		s.operatorRelays[operatorHex] = opSet
	}
	if _, alreadyOwned := opSet[relayDesc.Identity.IDHex]; !alreadyOwned && len(opSet) >= maxRelaysPerOperator {
		s.mu.Unlock()
		http.Error(w, fmt.Sprintf("operator relay limit reached (%d max per bond)", maxRelaysPerOperator), http.StatusTooManyRequests)
		return
	}
	updated := false
	next := make([]RelayDescriptor, len(s.relays))
	copy(next, s.relays)
	for i := range next {
		if next[i].Identity.IDHex == relayDesc.Identity.IDHex {
			next[i] = relayDesc
			updated = true
			break
		}
	}
	if !updated {
		next = append(next, relayDesc)
	}
	opSet[relayDesc.Identity.IDHex] = struct{}{}
	s.mu.Unlock()

	if err := s.UpdateLiveRelays(next); err != nil {
		http.Error(w, "directory re-sign failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"registered":   true,
		"operator":     operatorHex,
		"bondedUnits":  bondedUnits,
		"totalRelays":  len(next),
		"relayIdHex":   relayDesc.Identity.IDHex,
		"jurisdiction": relayDesc.Jurisdiction,
	})
}
