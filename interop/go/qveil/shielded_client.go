package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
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
// WAVE 32: CLIENT-SIDE PUC POST-QUANTUM SHIELDED POOL SDK
//
// End-to-end client flow for Layer 4 on-chain privacy:
//   1. Generate local spendKey + ShieldedNote (zero secrets leave device on deposit).
//   2. POST /v1/puc/shielded/deposit with a paid receipt -> commitment enters Merkle tree.
//   3. Wait until pool CurrentSlot >= MatureAtSlot (default 12 slots).
//   4. GET  /v1/puc/shielded/proof/{leafIndex} -> O(log N) Merkle inclusion proof.
//   5. POST /v1/puc/shielded/spend with blinded RFC 9474 voucher requests ->
//      unblinded paid Q-Veil / ZK-Inference passes with zero deposit-to-spend link!
// ============================================================================

type ShieldedPoolClient struct {
	BaseURL    string
	HTTPClient *http.Client
}

func NewShieldedPoolClient(baseURL string, httpClient *http.Client) *ShieldedPoolClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &ShieldedPoolClient{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: httpClient,
	}
}

// ShieldedDepositReceipt holds the client-local secrets needed to spend a shielded note later.
type ShieldedDepositReceipt struct {
	SpendKey      [32]byte `json:"spendKey"`
	Rho           [32]byte `json:"rho"`
	CommitmentHex string   `json:"commitmentHex"`
	LeafIndex     int      `json:"leafIndex"`
	MerkleRootHex string   `json:"merkleRootHex"`
	DepositSlot   uint64   `json:"depositSlot"`
	MatureAtSlot  uint64   `json:"matureAtSlot"`
	Amount        uint64   `json:"amount"`
}

func (c *ShieldedPoolClient) Status(ctx context.Context) (*ShieldedPoolStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/puc/shielded/status", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("shielded status HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var st ShieldedPoolStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

// DepositPaidReceipt converts a paid receipt into a local shielded note deposited into the pool.
func (c *ShieldedPoolClient) DepositPaidReceipt(ctx context.Context, paymentReceipt string, amount uint64) (*ShieldedDepositReceipt, error) {
	if amount == 0 {
		return nil, errors.New("amount must be > 0")
	}
	var spendKey [32]byte
	if _, err := io.ReadFull(rand.Reader, spendKey[:]); err != nil {
		return nil, err
	}
	ownerHash := ComputeShieldedOwnerHash(spendKey)
	note, err := NewShieldedNote(amount, ownerHash)
	if err != nil {
		return nil, err
	}
	commitHex := hex.EncodeToString(note.Commitment[:])
	body, _ := json.Marshal(shieldedDepositReq{
		PaymentReceipt: paymentReceipt,
		CommitmentHex:  commitHex,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/puc/shielded/deposit", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("shielded deposit HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var dep shieldedDepositResp
	if err := json.Unmarshal(raw, &dep); err != nil {
		return nil, err
	}
	return &ShieldedDepositReceipt{
		SpendKey:      spendKey,
		Rho:           note.Rho,
		CommitmentHex: commitHex,
		LeafIndex:     dep.LeafIndex,
		MerkleRootHex: dep.MerkleRootHex,
		DepositSlot:   dep.DepositSlot,
		MatureAtSlot:  dep.MatureAtSlot,
		Amount:        uint64(dep.Quota),
	}, nil
}

// SpendAndMintVouchers waits (if requested) for maturity, fetches the Merkle inclusion proof,
// spends the shielded note, and returns unblinded RFC 9474 AccessVouchers.
func (c *ShieldedPoolClient) SpendAndMintVouchers(
	ctx context.Context,
	dep *ShieldedDepositReceipt,
	epoch string,
	issuerPK *rsa.PublicKey,
	count int,
	waitForMaturity bool,
) ([]*AccessVoucher, string, error) {
	if dep == nil || issuerPK == nil {
		return nil, "", errors.New("deposit receipt and issuer public key required")
	}
	if count < 1 || uint64(count) > dep.Amount {
		return nil, "", fmt.Errorf("count %d out of range 1..%d", count, dep.Amount)
	}
	if waitForMaturity {
		for {
			st, err := c.Status(ctx)
			if err != nil {
				return nil, "", err
			}
			if st.CurrentSlot >= dep.MatureAtSlot {
				break
			}
			select {
			case <-ctx.Done():
				return nil, "", ctx.Err()
			case <-time.After(1 * time.Second):
			}
		}
	}

	proofReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/v1/puc/shielded/proof/%d", c.BaseURL, dep.LeafIndex), nil)
	if err != nil {
		return nil, "", err
	}
	proofResp, err := c.HTTPClient.Do(proofReq)
	if err != nil {
		return nil, "", err
	}
	defer proofResp.Body.Close()
	if proofResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(proofResp.Body)
		return nil, "", fmt.Errorf("shielded proof HTTP %d: %s", proofResp.StatusCode, strings.TrimSpace(string(b)))
	}
	var pr shieldedProofResp
	if err := json.NewDecoder(proofResp.Body).Decode(&pr); err != nil {
		return nil, "", err
	}

	blindedB64 := make([]string, 0, count)
	pending := make([]*PendingVoucher, 0, count)
	for i := 0; i < count; i++ {
		b, p, err := NewBlindedVoucherRequest(epoch, issuerPK)
		if err != nil {
			return nil, "", err
		}
		blindedB64 = append(blindedB64, base64.StdEncoding.EncodeToString(b))
		pending = append(pending, p)
	}

	spendBody, _ := json.Marshal(shieldedSpendReq{
		Amount:          dep.Amount,
		RhoHex:          hex.EncodeToString(dep.Rho[:]),
		SpendKeyHex:     hex.EncodeToString(dep.SpendKey[:]),
		Proof:           pr.Proof,
		BlindedMessages: blindedB64,
	})
	spendReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/puc/shielded/spend", bytes.NewReader(spendBody))
	if err != nil {
		return nil, "", err
	}
	spendReq.Header.Set("Content-Type", "application/json")
	spendResp, err := c.HTTPClient.Do(spendReq)
	if err != nil {
		return nil, "", err
	}
	defer spendResp.Body.Close()
	rawSpend, _ := io.ReadAll(spendResp.Body)
	if spendResp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("shielded spend HTTP %d: %s", spendResp.StatusCode, strings.TrimSpace(string(rawSpend)))
	}
	var sr shieldedSpendResp
	if err := json.Unmarshal(rawSpend, &sr); err != nil {
		return nil, "", err
	}
	if len(sr.BlindSignatures) != len(pending) {
		return nil, "", fmt.Errorf("issuer returned %d signatures, expected %d", len(sr.BlindSignatures), len(pending))
	}
	vouchers := make([]*AccessVoucher, 0, len(pending))
	for i, p := range pending {
		sigRaw, err := base64.StdEncoding.DecodeString(sr.BlindSignatures[i])
		if err != nil {
			return nil, "", err
		}
		v, err := p.Finalize(sigRaw)
		if err != nil {
			return nil, "", err
		}
		vouchers = append(vouchers, v)
	}
	return vouchers, sr.NullifierHex, nil
}
