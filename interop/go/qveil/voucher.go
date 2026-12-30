package qveil

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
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
// Rejects degenerate RSA inputs (0, 1, N-1, >= N, or wrong modulus byte length) before touching the private key.
func (vi *VoucherIssuer) BlindSign(blindedMsg []byte) ([]byte, error) {
	k := vi.sk.Size()
	if len(blindedMsg) != k {
		return nil, fmt.Errorf("invalid blinded message length: got %d want %d", len(blindedMsg), k)
	}
	m := new(big.Int).SetBytes(blindedMsg)
	one := big.NewInt(1)
	nMinusOne := new(big.Int).Sub(vi.sk.N, one)
	if m.Cmp(one) <= 0 || m.Cmp(nMinusOne) >= 0 {
		return nil, errors.New("degenerate blinded message rejected (must satisfy 1 < m < N-1)")
	}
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

// NullifierStore is a pluggable atomic double-spend barrier storing ONLY 64-hex-char SHA3-256 hashes
// (implemented by crash-safe NullifierJournal WAL, shared MemoryNullifierStore, or distributed Redis/Postgres CAS).
type NullifierStore interface {
	MarkSpent(hexKey string) (bool, error)
}

// MemoryNullifierStore is a thread-safe in-memory NullifierStore usable across multiple in-process relays/proxies.
type MemoryNullifierStore struct {
	mu   sync.Mutex
	seen map[string]struct{}
}

func NewMemoryNullifierStore() *MemoryNullifierStore {
	return &MemoryNullifierStore{seen: make(map[string]struct{})}
}

func (m *MemoryNullifierStore) MarkSpent(hexKey string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.seen[hexKey]; exists {
		return false, nil
	}
	m.seen[hexKey] = struct{}{}
	return true, nil
}

// NullifierJournal is a crash-safe, append-only WAL storing ONLY 64-hex-char SHA3-256 hashes of
// spent voucher nullifiers or spent payment receipt IDs (zero IPs, zero user identities).
// Survives SIGKILL / power-loss restarts and safely ignores any truncated partial trailing line.
type NullifierJournal struct {
	mu   sync.Mutex
	path string
	seen map[string]struct{}
}

func OpenNullifierJournal(path string) (*NullifierJournal, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			// Only accept complete 64-char hex SHA3-256 lines; silently discard partial crash tails.
			if len(line) == 64 {
				if _, decErr := hex.DecodeString(line); decErr == nil {
					seen[line] = struct{}{}
				}
			}
		}
		scanErr := sc.Err()
		_ = f.Close()
		if scanErr != nil {
			return nil, fmt.Errorf("nullifier journal scan failed: %w", scanErr)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return &NullifierJournal{path: path, seen: seen}, nil
}

// MarkSpent atomically checks and durably appends a 64-hex-char SHA3-256 key to the WAL.
// Returns false if the key was already present (double-spend).
func (j *NullifierJournal) MarkSpent(hexKey string) (bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, exists := j.seen[hexKey]; exists {
		return false, nil
	}
	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|os.O_SYNC, 0600)
	if err != nil {
		return false, err
	}
	if _, err := f.WriteString(hexKey + "\n"); err != nil {
		_ = f.Close()
		return false, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return false, err
	}
	_ = f.Close()
	j.seen[hexKey] = struct{}{}
	return true, nil
}

// VoucherVerifier runs in RAM on Q-Veil Guard/Exit relays (and optionally backed by a pluggable
// atomic NullifierStore such as NullifierJournal WAL or Redis/Postgres CAS) to enforce admission
// and prevent double-spending across concurrency, multi-replica fleets, and SIGKILL restarts.
type VoucherVerifier struct {
	Epoch         string
	verifier      blindrsa.Verifier
	graceEpoch    string
	graceVerifier blindrsa.Verifier
	store         NullifierStore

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

// AttachNullifierStore binds any pluggable atomic NullifierStore (e.g. NullifierJournal, Redis SETNX, Postgres CAS).
func (vv *VoucherVerifier) AttachNullifierStore(store NullifierStore) {
	vv.mu.Lock()
	defer vv.mu.Unlock()
	vv.store = store
	if j, ok := store.(*NullifierJournal); ok && j != nil {
		j.mu.Lock()
		for k := range j.seen {
			vv.spent[k] = struct{}{}
		}
		j.mu.Unlock()
	}
}

// AttachNullifierJournal binds a crash-safe SHA3-256 nullifier WAL to survive SIGKILL restarts.
func (vv *VoucherVerifier) AttachNullifierJournal(j *NullifierJournal) {
	vv.AttachNullifierStore(j)
}

// SetActiveAndGraceEpochs atomically updates the active epoch and optional previous-month grace epoch
// so running Guard relays seamlessly survive monthly epoch rollovers (e.g. 2026-12 -> 2027-01)
// without invalidating paid vouchers bought near month-end.
func (vv *VoucherVerifier) SetActiveAndGraceEpochs(activeEpoch string, activePK *rsa.PublicKey, graceEpoch string, gracePK *rsa.PublicKey) error {
	if activeEpoch == "" || activePK == nil {
		return errors.New("activeEpoch and activePK are required")
	}
	av, err := blindrsa.NewVerifier(blindrsa.SHA384PSSRandomized, activePK)
	if err != nil {
		return err
	}
	var gv blindrsa.Verifier
	if graceEpoch != "" && graceEpoch != activeEpoch && gracePK != nil {
		gv, err = blindrsa.NewVerifier(blindrsa.SHA384PSSRandomized, gracePK)
		if err != nil {
			return err
		}
	} else {
		graceEpoch = ""
	}
	vv.mu.Lock()
	vv.Epoch = activeEpoch
	vv.verifier = av
	vv.graceEpoch = graceEpoch
	vv.graceVerifier = gv
	vv.mu.Unlock()
	return nil
}

func (vv *VoucherVerifier) selectVerifier(epoch string) (blindrsa.Verifier, string, error) {
	vv.mu.Lock()
	activeEpoch := vv.Epoch
	av := vv.verifier
	graceEpoch := vv.graceEpoch
	gv := vv.graceVerifier
	vv.mu.Unlock()
	if epoch == activeEpoch {
		return av, activeEpoch, nil
	}
	if graceEpoch != "" && epoch == graceEpoch {
		return gv, graceEpoch, nil
	}
	if graceEpoch != "" {
		return blindrsa.Verifier{}, "", fmt.Errorf("voucher epoch mismatch: got %q want %q (or grace %q)", epoch, activeEpoch, graceEpoch)
	}
	return blindrsa.Verifier{}, "", fmt.Errorf("voucher epoch mismatch: got %q want %q", epoch, activeEpoch)
}

// VerifySignatureOnly verifies the RFC 9474 blind signature and epoch without spending the nullifier.
// Used by voucher-gated bridge distribution (POST /v1/bridges/claim) so claiming bridges does not consume a tunnel voucher.
func (vv *VoucherVerifier) VerifySignatureOnly(v *AccessVoucher) (string, error) {
	if v == nil {
		return "", errors.New("missing access voucher")
	}
	ver, _, err := vv.selectVerifier(v.Epoch)
	if err != nil {
		return "", err
	}
	if err := ver.Verify(v.PreparedMessage, v.Signature); err != nil {
		return "", fmt.Errorf("invalid RFC 9474 blind voucher signature: %w", err)
	}
	h := sha3.Sum256(v.PreparedMessage)
	return hex.EncodeToString(h[:]), nil
}

// Redeem verifies the RFC 9474 blind signature and marks the voucher's SHA3-256 nullifier as spent.
func (vv *VoucherVerifier) Redeem(v *AccessVoucher) error {
	if v == nil {
		return errors.New("missing access voucher")
	}
	ver, _, err := vv.selectVerifier(v.Epoch)
	if err != nil {
		return err
	}
	if err := ver.Verify(v.PreparedMessage, v.Signature); err != nil {
		return fmt.Errorf("invalid RFC 9474 blind voucher signature: %w", err)
	}
	h := sha3.Sum256(v.PreparedMessage)
	key := hex.EncodeToString(h[:])

	vv.mu.Lock()
	defer vv.mu.Unlock()
	if _, exists := vv.spent[key]; exists {
		return errors.New("voucher already redeemed (double-spend rejected)")
	}
	if vv.store != nil {
		ok, err := vv.store.MarkSpent(key)
		if err != nil {
			return fmt.Errorf("nullifier store write failed: %w", err)
		}
		if !ok {
			vv.spent[key] = struct{}{}
			return errors.New("voucher already redeemed (double-spend rejected)")
		}
	}
	vv.spent[key] = struct{}{}
	return nil
}
