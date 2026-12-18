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

// ============================================================================
// M-OF-N FEDERATED BLIND-VOUCHER ISSUANCE (ZERO SINGLE-ISSUER TRUST)
//
// Eliminates any single billing issuer as a single point of compromise or coercion:
// - A federation consists of N independent issuers (distinct operators/jurisdictions)
//   with a required quorum threshold M (e.g., 2-of-3 or 3-of-5).
// - The client blinds the SAME 64-byte PreparedMessage independently under M distinct
//   issuers' public keys (with fresh independent blinding factors per issuer!).
// - No single issuer can forge a valid FederatedVoucher alone, AND no coalition of
//   issuers can link the spent voucher back to the client's payment!
// ============================================================================

// IssuerSignatureShare pairs a single federation member's ID with its unblinded RFC 9474 signature.
type IssuerSignatureShare struct {
	IssuerID  string `json:"issuerId"`
	Signature []byte `json:"signature"`
}

// FederatedVoucher is an unlinkable m-of-n quorum-signed blind access voucher.
type FederatedVoucher struct {
	Epoch           string                 `json:"epoch"`
	PreparedMessage []byte                 `json:"preparedMessage"`
	Shares          []IssuerSignatureShare `json:"shares"`
}

// FederatedVoucherVerifier enforces strict m-of-n threshold verification and atomic nullifier burn.
type FederatedVoucherVerifier struct {
	Epoch     string
	Threshold int
	issuers   map[string]blindrsa.Verifier
	mu        sync.Mutex
	spent     map[string]struct{}
	store     NullifierStore
}

// NewFederatedVoucherVerifier creates an m-of-n threshold blind-voucher verifier over pinned issuer public keys.
func NewFederatedVoucherVerifier(epoch string, threshold int, issuerPubKeys map[string]*rsa.PublicKey) (*FederatedVoucherVerifier, error) {
	if epoch == "" {
		return nil, errors.New("epoch is required")
	}
	if threshold < 2 {
		return nil, errors.New("federated threshold M must be >= 2 (eliminates single-issuer trust)")
	}
	if len(issuerPubKeys) < threshold {
		return nil, fmt.Errorf("need at least %d pinned issuers, got %d", threshold, len(issuerPubKeys))
	}
	verifiers := make(map[string]blindrsa.Verifier, len(issuerPubKeys))
	for id, pk := range issuerPubKeys {
		if id == "" || pk == nil {
			return nil, errors.New("invalid issuer ID or nil public key")
		}
		v, err := blindrsa.NewVerifier(blindrsa.SHA384PSSRandomized, pk)
		if err != nil {
			return nil, fmt.Errorf("init verifier for issuer %s: %w", id, err)
		}
		verifiers[id] = v
	}
	return &FederatedVoucherVerifier{
		Epoch:     epoch,
		Threshold: threshold,
		issuers:   verifiers,
		spent:     make(map[string]struct{}),
	}, nil
}

// AttachNullifierStore binds a durable or shared SQL NullifierStore for cross-replica double-spend protection.
func (fv *FederatedVoucherVerifier) AttachNullifierStore(store NullifierStore) {
	fv.mu.Lock()
	fv.store = store
	fv.mu.Unlock()
}

// MintFederatedVoucherLocally blinds a single fresh 64-byte PreparedMessage independently across M distinct
// issuers and unblinds each returned signature into a single m-of-n FederatedVoucher.
func MintFederatedVoucherLocally(epoch string, issuers map[string]*VoucherIssuer) (*FederatedVoucher, error) {
	if len(issuers) < 2 {
		return nil, errors.New("at least 2 issuers required for federated minting")
	}
	// Prepare a single random 64-byte message (32B prefix || 32B nullifier) shared across all M blind requests
	rawNullifier := make([]byte, 32)
	if _, err := rand.Read(rawNullifier); err != nil {
		return nil, err
	}
	var prepared []byte
	shares := make([]IssuerSignatureShare, 0, len(issuers))

	for id, iss := range issuers {
		c, err := blindrsa.NewClient(blindrsa.SHA384PSSRandomized, iss.PublicKey())
		if err != nil {
			return nil, err
		}
		if prepared == nil {
			prepared, err = c.Prepare(rand.Reader, rawNullifier)
			if err != nil {
				return nil, err
			}
		}
		blinded, st, err := c.Blind(rand.Reader, prepared)
		if err != nil {
			return nil, err
		}
		blindSig, err := iss.BlindSign(blinded)
		if err != nil {
			return nil, err
		}
		sig, err := c.Finalize(st, blindSig)
		if err != nil {
			return nil, err
		}
		shares = append(shares, IssuerSignatureShare{
			IssuerID:  id,
			Signature: sig,
		})
	}
	return &FederatedVoucher{
		Epoch:           epoch,
		PreparedMessage: prepared,
		Shares:          shares,
	}, nil
}

// Redeem verifies at least M distinct pinned federation issuers signed v.PreparedMessage
// and atomically burns the SHA3-256 nullifier to prevent double-spending.
func (fv *FederatedVoucherVerifier) Redeem(v *FederatedVoucher) error {
	if v == nil || v.Epoch != fv.Epoch {
		return errors.New("federated voucher epoch mismatch")
	}
	if len(v.PreparedMessage) < 32 {
		return errors.New("malformed federated voucher preparedMessage")
	}
	if len(v.Shares) < fv.Threshold {
		return fmt.Errorf("FAIL-CLOSED: federated voucher has %d shares, quorum requires %d", len(v.Shares), fv.Threshold)
	}

	seenIssuer := make(map[string]struct{}, len(v.Shares))
	validCount := 0
	for _, sh := range v.Shares {
		if _, dup := seenIssuer[sh.IssuerID]; dup {
			return fmt.Errorf("FAIL-CLOSED: duplicate issuer share %q rejected", sh.IssuerID)
		}
		seenIssuer[sh.IssuerID] = struct{}{}

		ver, ok := fv.issuers[sh.IssuerID]
		if !ok {
			return fmt.Errorf("FAIL-CLOSED: unknown unpinned issuer %q", sh.IssuerID)
		}
		if err := ver.Verify(v.PreparedMessage, sh.Signature); err != nil {
			return fmt.Errorf("FAIL-CLOSED: invalid RFC 9474 signature from issuer %q: %w", sh.IssuerID, err)
		}
		validCount++
	}
	if validCount < fv.Threshold {
		return fmt.Errorf("FAIL-CLOSED: only %d valid shares, quorum requires %d", validCount, fv.Threshold)
	}

	h := sha3.Sum256(v.PreparedMessage)
	key := hex.EncodeToString(h[:])

	fv.mu.Lock()
	defer fv.mu.Unlock()
	if _, used := fv.spent[key]; used {
		return errors.New("federated voucher already spent (double-spend blocked)")
	}
	if fv.store != nil {
		ok, err := fv.store.MarkSpent(key)
		if err != nil {
			return fmt.Errorf("federated nullifier store error: %w", err)
		}
		if !ok {
			fv.spent[key] = struct{}{}
			return errors.New("federated voucher already spent (multi-replica double-spend blocked)")
		}
	}
	fv.spent[key] = struct{}{}
	return nil
}
