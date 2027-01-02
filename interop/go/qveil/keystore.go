package qveil

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha3"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/cloudflare/circl/blindsign/blindrsa"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

const encKeyEnvelopePrefix = "QVEIL-ENC-KEY-V1:"

func deriveKeystoreAEADKey(passphrase string, salt []byte) []byte {
	// Iterative SHA3-256 KDF (65,536 rounds, zero extra external dependencies)
	h := sha3.New256()
	h.Write([]byte("qveil-keystore-kdf-v1:"))
	h.Write(salt)
	h.Write([]byte(passphrase))
	key := h.Sum(nil)
	for i := 0; i < 65536; i++ {
		h.Reset()
		h.Write(key)
		h.Write(salt)
		key = h.Sum(key[:0])
	}
	return key
}

func encryptKeystoreBlob(plain []byte, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return plain, nil
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	key := deriveKeystoreAEADKey(passphrase, salt)
	defer zeroBytes(key)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	ct := aead.Seal(nil, nonce, plain, []byte(encKeyEnvelopePrefix))
	out := make([]byte, 0, len(encKeyEnvelopePrefix)+len(salt)+len(nonce)+len(ct))
	out = append(out, encKeyEnvelopePrefix...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

func decryptKeystoreBlob(raw []byte, passphrase string) ([]byte, error) {
	if len(raw) < len(encKeyEnvelopePrefix) || string(raw[:len(encKeyEnvelopePrefix)]) != encKeyEnvelopePrefix {
		return raw, nil // Legacy cleartext JSON
	}
	if passphrase == "" {
		return nil, errors.New("encrypted keystore requires QVEIL_KEYSTORE_PASSPHRASE")
	}
	body := raw[len(encKeyEnvelopePrefix):]
	if len(body) < 16+12+16 {
		return nil, errors.New("corrupt encrypted keystore envelope")
	}
	salt := body[:16]
	nonce := body[16:28]
	ct := body[28:]
	key := deriveKeystoreAEADKey(passphrase, salt)
	defer zeroBytes(key)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ct, []byte(encKeyEnvelopePrefix))
}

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
	defer zeroBytes(raw)
	out, err := encryptKeystoreBlob(raw, os.Getenv("QVEIL_KEYSTORE_PASSPHRASE"))
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0600)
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
	plain, err := decryptKeystoreBlob(raw, os.Getenv("QVEIL_KEYSTORE_PASSPHRASE"))
	if err != nil {
		return nil, fmt.Errorf("decrypt authority key %s: %w", path, err)
	}
	defer zeroBytes(plain)
	var p persistedAuthority
	if err := json.Unmarshal(plain, &p); err != nil {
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
		store:     NewMemoryNullifierStore(),
	}
}

func (m *MultiEpochVoucherVerifier) AttachNullifierStore(store NullifierStore) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if store == nil {
		if m.store == nil {
			m.store = NewMemoryNullifierStore()
		}
		return
	}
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
	if m.store == nil {
		m.store = NewMemoryNullifierStore()
	}
	vv.AttachNullifierStore(m.store)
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

// LoadRollingEpochVerifiers persists the active epoch's RSA public key into <stateDir>/epochs/<epoch>.pub.pem
// and loads up to the newest `maxEpochs` (e.g. 12 months) into a MultiEpochVoucherVerifier so
// 30-day and 1-year packs remain valid across month-end/year-end epoch rollovers (e.g. 2026-12 -> 2027-01).
func LoadRollingEpochVerifiers(stateDir, activeEpoch string, activePK *rsa.PublicKey, maxEpochs int) (*MultiEpochVoucherVerifier, error) {
	if maxEpochs <= 0 {
		maxEpochs = 12
	}
	mev := NewMultiEpochVoucherVerifier()
	if activeEpoch != "" && activePK != nil {
		if err := mev.AddEpoch(activeEpoch, activePK); err != nil {
			return nil, err
		}
	}
	if stateDir == "" {
		return mev, nil
	}
	epDir := filepath.Join(stateDir, "epochs")
	if err := os.MkdirAll(epDir, 0o700); err != nil {
		return mev, nil
	}
	if activeEpoch != "" && activePK != nil {
		pubDER := x509.MarshalPKCS1PublicKey(activePK)
		pubPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: pubDER})
		_ = os.WriteFile(filepath.Join(epDir, activeEpoch+".pub.pem"), pubPEM, 0o600)
	}
	entries, err := os.ReadDir(epDir)
	if err != nil {
		return mev, nil
	}
	var epochs []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".pub.pem") {
			epochs = append(epochs, strings.TrimSuffix(e.Name(), ".pub.pem"))
		}
	}
	sort.Strings(epochs)
	if len(epochs) > maxEpochs {
		epochs = epochs[len(epochs)-maxEpochs:]
	}
	for _, ep := range epochs {
		if ep == activeEpoch {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(epDir, ep+".pub.pem"))
		if err != nil {
			continue
		}
		blk, _ := pem.Decode(raw)
		if blk == nil {
			continue
		}
		pk, err := x509.ParsePKCS1PublicKey(blk.Bytes)
		if err != nil {
			continue
		}
		_ = mev.AddEpoch(ep, pk)
	}
	return mev, nil
}
