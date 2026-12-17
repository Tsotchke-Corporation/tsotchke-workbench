package qveil

import (
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha3"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/cloudflare/circl/blindsign/blindrsa"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// persistedAuthority stores the Directory Authority's triple-family keys (Ed25519 + SLH-DSA + ML-DSA-87)
// on disk (0600 permissions) so pinned AuthorityIDHex survives qveil-issuer restarts without breaking clients.
type persistedAuthority struct {
	Role    string `json:"role"`
	EdPriv  []byte `json:"edPriv"`
	SlhPriv []byte `json:"slhPriv"`
	DsaPriv []byte `json:"dsaPriv"`
}

// SaveAuthorityKey persists a ScopedIdentity to path with strict 0600 permissions.
func SaveAuthorityKey(path string, id *ScopedIdentity) error {
	slhBytes, err := id.SlhPriv.MarshalBinary()
	if err != nil {
		return err
	}
	dsaBytes, err := id.DsaPriv.MarshalBinary()
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(persistedAuthority{
		Role:    id.Role,
		EdPriv:  id.EdPriv,
		SlhPriv: slhBytes,
		DsaPriv: dsaBytes,
	}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0600)
}

// LoadOrCreateAuthorityKey loads a persisted Directory Authority identity or creates & saves a new one.
func LoadOrCreateAuthorityKey(path, role string) (*ScopedIdentity, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		id, err := GenerateScopedIdentity(role)
		if err != nil {
			return nil, err
		}
		if err := SaveAuthorityKey(path, id); err != nil {
			return nil, err
		}
		return id, nil
	}
	if err != nil {
		return nil, err
	}
	var p persistedAuthority
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("parse authority key %s: %w", path, err)
	}
	if len(p.EdPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("corrupt Ed25519 private key")
	}
	edPriv := ed25519.PrivateKey(p.EdPriv)
	edPub := edPriv.Public().(ed25519.PublicKey)

	slhPriv := slhdsa.PrivateKey{ID: slhdsa.SHA2_128f}
	if err := slhPriv.UnmarshalBinary(p.SlhPriv); err != nil {
		return nil, fmt.Errorf("corrupt SLH-DSA private key: %w", err)
	}
	slhPub := slhPriv.PublicKey()
	slhPubBytes, err := slhPub.MarshalBinary()
	if err != nil {
		return nil, err
	}

	var dsaPriv mldsa87.PrivateKey
	if err := dsaPriv.UnmarshalBinary(p.DsaPriv); err != nil {
		return nil, fmt.Errorf("corrupt ML-DSA-87 private key: %w", err)
	}
	dsaPub := dsaPriv.Public().(*mldsa87.PublicKey)

	h := sha3.New256()
	h.Write([]byte("qveil-id:" + p.Role + ":"))
	h.Write(edPub)
	h.Write(slhPubBytes)
	h.Write(dsaPub.Bytes())
	idHex := fmt.Sprintf("%x", h.Sum(nil))

	return &ScopedIdentity{
		Role:    p.Role,
		IDHex:   idHex,
		EdPub:   edPub,
		EdPriv:  edPriv,
		SlhPub:  slhPub,
		SlhPriv: slhPriv,
		DsaPub:  dsaPub,
		DsaPriv: &dsaPriv,
	}, nil
}

// LoadOrCreateIssuerRSAKey loads a PKCS#1 PEM RSA blind-signing key from path or generates & saves one (0600).
// Ensures customer blind vouchers remain valid across qveil-issuer restarts!
func LoadOrCreateIssuerRSAKey(path, epoch string, bits int) (*VoucherIssuer, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		vi, err := NewVoucherIssuer(epoch, bits)
		if err != nil {
			return nil, err
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(vi.sk),
		})
		if err := os.WriteFile(path, pemBytes, 0600); err != nil {
			return nil, err
		}
		return vi, nil
	}
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, fmt.Errorf("invalid PEM in %s", path)
	}
	sk, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse RSA key %s: %w", path, err)
	}
	return &VoucherIssuer{
		Epoch:  epoch,
		sk:     sk,
		signer: blindrsa.NewSigner(sk),
	}, nil
}

// MultiEpochVoucherVerifier supports seamless month-end epoch rollovers (e.g. accepting both 2026-12 and 2027-01
// during a grace window) while preventing double-spending across all active epochs via RAM + optional NullifierStore.
type MultiEpochVoucherVerifier struct {
	mu        sync.RWMutex
	verifiers map[string]*VoucherVerifier
	store     NullifierStore
}

func NewMultiEpochVoucherVerifier() *MultiEpochVoucherVerifier {
	return &MultiEpochVoucherVerifier{
		verifiers: make(map[string]*VoucherVerifier),
	}
}

func (m *MultiEpochVoucherVerifier) AttachNullifierStore(store NullifierStore) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.store = store
	for _, vv := range m.verifiers {
		vv.AttachNullifierStore(store)
	}
}

func (m *MultiEpochVoucherVerifier) AddEpoch(epoch string, issuerPK *rsa.PublicKey) error {
	vv, err := NewVoucherVerifier(epoch, issuerPK)
	if err != nil {
		return err
	}
	m.mu.Lock()
	if m.store != nil {
		vv.AttachNullifierStore(m.store)
	}
	m.verifiers[epoch] = vv
	m.mu.Unlock()
	return nil
}

func (m *MultiEpochVoucherVerifier) RemoveEpoch(epoch string) {
	m.mu.Lock()
	delete(m.verifiers, epoch)
	m.mu.Unlock()
}

func (m *MultiEpochVoucherVerifier) Redeem(v *AccessVoucher) error {
	if v == nil {
		return errors.New("missing access voucher")
	}
	m.mu.RLock()
	vv := m.verifiers[v.Epoch]
	m.mu.RUnlock()
	if vv == nil {
		return fmt.Errorf("unsupported or expired voucher epoch %q", v.Epoch)
	}
	return vv.Redeem(v)
}
