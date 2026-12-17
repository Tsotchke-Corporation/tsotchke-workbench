package qveil

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

// AccessVoucher is an RFC 9474 (RSABSSA-SHA384-PSS-Randomized) unlinkable VPN access voucher.
// The billing issuer signs a blinded message after fiat or $TSOTCHKE payment, and the RAM-only
// Q-Veil Guard/Exit verifies the unblinded voucher without ever learning who paid for it.
type AccessVoucher struct {
	Epoch           string `json:"epoch"`
	PreparedMessage []byte `json:"preparedMessage"`
	Signature       []byte `json:"signature"`
}

// VoucherIssuer runs on the commercial billing service (Stripe / $TSOTCHKE Squads treasury)
// and blind-signs vouchers for verified payments without learning the voucher's final nullifier.
type VoucherIssuer struct {
	Epoch  string
	sk     *rsa.PrivateKey
	signer blindrsa.Signer
}

// NewVoucherIssuer generates an RSA-2048 blind-signing authority for the given billing epoch.
func NewVoucherIssuer(epoch string, bits int) (*VoucherIssuer, error) {
	if bits < 2048 {
		bits = 2048
	}
	sk, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, fmt.Errorf("generate blind-rsa key: %w", err)
	}
	return &VoucherIssuer{
		Epoch:  epoch,
		sk:     sk,
		signer: blindrsa.NewSigner(sk),
	}, nil
}

func (vi *VoucherIssuer) PublicKey() *rsa.PublicKey {
	return &vi.sk.PublicKey
}

// BlindSign issues a blind signature over a client-blinded token request.
func (vi *VoucherIssuer) BlindSign(blindedMsg []byte) ([]byte, error) {
	return vi.signer.BlindSign(blindedMsg)
}

// PendingVoucher holds client-side blinding state while awaiting the issuer's blind signature.
type PendingVoucher struct {
	epoch           string
	client          blindrsa.Client
	preparedMessage []byte
	state           blindrsa.State
}

// NewBlindedVoucherRequest creates a fresh random 32-byte nullifier and blinds it under the issuer's public key.
func NewBlindedVoucherRequest(epoch string, issuerPK *rsa.PublicKey) (blindedMsg []byte, pending *PendingVoucher, err error) {
	c, err := blindrsa.NewClient(blindrsa.SHA384PSSRandomized, issuerPK)
	if err != nil {
		return nil, nil, err
	}
	rawNullifier := make([]byte, 32)
	if _, err := rand.Read(rawNullifier); err != nil {
		return nil, nil, err
	}
	prepared, err := c.Prepare(rand.Reader, rawNullifier)
	if err != nil {
		return nil, nil, err
	}
	blinded, state, err := c.Blind(rand.Reader, prepared)
	if err != nil {
		return nil, nil, err
	}
	return blinded, &PendingVoucher{
		epoch:           epoch,
		client:          c,
		preparedMessage: prepared,
		state:           state,
	}, nil
}

// Finalize unblinds the issuer's blind signature into a standalone, unlinkable AccessVoucher.
func (p *PendingVoucher) Finalize(blindedSig []byte) (*AccessVoucher, error) {
	sig, err := p.client.Finalize(p.state, blindedSig)
	if err != nil {
		return nil, fmt.Errorf("finalize blind voucher: %w", err)
	}
	return &AccessVoucher{
		Epoch:           p.epoch,
		PreparedMessage: p.preparedMessage,
		Signature:       sig,
	}, nil
}

// VoucherVerifier runs in RAM on Q-Veil Guard/Exit relays to enforce admission and prevent double-spending
// with zero user identity linkage and zero persistent disk logs.
type VoucherVerifier struct {
	Epoch    string
	verifier blindrsa.Verifier

	mu    sync.Mutex
	spent map[string]struct{}
}

func NewVoucherVerifier(epoch string, issuerPK *rsa.PublicKey) (*VoucherVerifier, error) {
	v, err := blindrsa.NewVerifier(blindrsa.SHA384PSSRandomized, issuerPK)
	if err != nil {
		return nil, err
	}
	return &VoucherVerifier{
		Epoch:    epoch,
		verifier: v,
		spent:    make(map[string]struct{}),
	}, nil
}

// Redeem verifies the RFC 9474 blind signature and marks the voucher's SHA3-256 nullifier as spent in RAM.
func (vv *VoucherVerifier) Redeem(v *AccessVoucher) error {
	if v == nil {
		return errors.New("missing access voucher")
	}
	if v.Epoch != vv.Epoch {
		return fmt.Errorf("voucher epoch mismatch: got %q want %q", v.Epoch, vv.Epoch)
	}
	if err := vv.verifier.Verify(v.PreparedMessage, v.Signature); err != nil {
		return fmt.Errorf("invalid RFC 9474 blind voucher signature: %w", err)
	}
	h := sha3.Sum256(v.PreparedMessage)
	key := hex.EncodeToString(h[:])

	vv.mu.Lock()
	defer vv.mu.Unlock()
	if _, exists := vv.spent[key]; exists {
		return errors.New("voucher already redeemed (double-spend rejected)")
	}
	vv.spent[key] = struct{}{}
	return nil
}
