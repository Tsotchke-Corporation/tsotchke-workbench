package qveil

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ============================================================================
// SOLANA $TSOTCHKE COMPUTE-STAKE VERIFIER (VENICE VVV-STYLE RECURRING ACCESS)
//
// Allows any wallet holding a live locked `ComputeStakeAccount` PDA on
// `3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu` to claim recurring monthly
// RFC 9474 blind vouchers for Zero-Knowledge Private AI + Q-Veil VPN!
//
// Receipt format:
//   "stake:<epoch>:<stakerPubkeyHex>:<pdaBase58>:<ed25519SigHex>"
// Where ed25519Sig signs `"qveil-compute-stake-v1:" + epoch + ":" + pdaBase58`.
//
// Receipt ID returned is `"stake:" + epoch + ":" + stakerPubkeyHex`, so each
// staker can claim their blind voucher quota EXACTLY ONCE per billing epoch!
// ============================================================================

type SolanaComputeStakeVerifier struct {
	RPCURL             string
	ProgramID          string // Pinned "3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu"
	Epoch              string // Active billing epoch (e.g. "2026-12")
	UnitsPerVoucher    uint64 // e.g. 100_000_000 (100 $TSOTCHKE at 6 decimals = 1 voucher/epoch)
	MaxVouchersPerClaim int   // Cap per epoch claim (default 32)
	HTTPClient         *http.Client
}

func (v *SolanaComputeStakeVerifier) VerifyPayment(ctx context.Context, receipt string) (int, string, error) {
	if !strings.HasPrefix(receipt, "stake:") {
		return 0, "", errors.New("not a compute-stake receipt")
	}
	parts := strings.Split(receipt, ":")
	if len(parts) != 5 {
		return 0, "", errors.New("invalid compute-stake receipt format")
	}
	epoch, stakerHex, pdaAddr, sigHex := parts[1], parts[2], parts[3], parts[4]
	if v.Epoch != "" && epoch != v.Epoch {
		return 0, "", fmt.Errorf("stake receipt epoch %q does not match active epoch %q", epoch, v.Epoch)
	}
	stakerPub, err := hex.DecodeString(stakerHex)
	if err != nil || len(stakerPub) != ed25519.PublicKeySize {
		return 0, "", errors.New("invalid staker Ed25519 public key hex")
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return 0, "", errors.New("invalid staker Ed25519 signature hex")
	}
	msg := []byte("qveil-compute-stake-v1:" + epoch + ":" + pdaAddr)
	if !ed25519.Verify(ed25519.PublicKey(stakerPub), msg, sig) {
		return 0, "", errors.New("FAIL-CLOSED: invalid staker Ed25519 signature on compute-stake claim")
	}

	// Fetch live ComputeStakeAccount PDA from Solana JSON-RPC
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
		return 0, "", errors.New("ComputeStakeAccount PDA not found on-chain")
	}
	if v.ProgramID != "" && parsed.Result.Value.Owner != v.ProgramID {
		return 0, "", fmt.Errorf("FAIL-CLOSED: stake PDA owner %s != pinned program %s", parsed.Result.Value.Owner, v.ProgramID)
	}
	if len(parsed.Result.Value.Data) < 1 {
		return 0, "", errors.New("empty stake PDA data")
	}
	acctData, err := base64.StdEncoding.DecodeString(parsed.Result.Value.Data[0])
	// Anchor layout: 8B discriminator + 32B staker + 8B staked_amount + 8B unlock_ts + 1B role + 1B bump + 1B vault_bump = 59 bytes
	if err != nil || len(acctData) != 59 {
		return 0, "", errors.New("malformed ComputeStakeAccount data")
	}
	// sha256("account:ComputeStakeAccount")[0..8]
	expectedDisc := []byte{65, 128, 49, 36, 94, 194, 225, 151}
	if !bytes.Equal(acctData[0:8], expectedDisc) {
		return 0, "", errors.New("FAIL-CLOSED: invalid ComputeStakeAccount discriminator")
	}
	if !bytes.Equal(acctData[8:40], stakerPub) {
		return 0, "", errors.New("FAIL-CLOSED: on-chain staker pubkey does not match signer")
	}
	stakedAmount := binary.LittleEndian.Uint64(acctData[40:48])
	unlockTs := int64(binary.LittleEndian.Uint64(acctData[48:56]))
	if unlockTs <= time.Now().UTC().Unix() {
		return 0, "", errors.New("FAIL-CLOSED: compute stake lockup has expired (re-lock >=7 days to claim epoch vouchers)")
	}

	unitsPer := v.UnitsPerVoucher
	if unitsPer == 0 {
		unitsPer = 100_000_000 // 100 $TSOTCHKE (6 decimals) per voucher
	}
	quota := int(stakedAmount / unitsPer)
	if quota < 1 {
		return 0, "", fmt.Errorf("staked amount %d below minimum %d base units", stakedAmount, unitsPer)
	}
	maxQ := v.MaxVouchersPerClaim
	if maxQ <= 0 || maxQ > 32 {
		maxQ = 32
	}
	if quota > maxQ {
		quota = maxQ
	}
	// Deterministic per-epoch receipt ID guarantees 1 claim per staker per billing epoch!
	return quota, "stake:" + epoch + ":" + stakerHex, nil
}
