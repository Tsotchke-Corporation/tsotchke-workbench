package qveil

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"sort"
	"sync"

	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	pqMLSEpochDomain      = "QVEIL-PQMLS-EPOCH-V1"
	pqMLSShareDomain      = "QVEIL-PQMLS-SHARE-V1"
	pqMLSCommitSigDomain  = "QVEIL-PQMLS-COMMIT-V2"
	pqMLSWelcomeSigDomain = "QVEIL-PQMLS-WELCOME-V2"
	pqMLSSFrameSecretCtx  = "SFrame 1.0 Secret"
	pqMLSSFrameKeyCtx     = "SFrame 1.0 Key"
	pqMLSSFrameSaltCtx    = "SFrame 1.0 Salt"

	// MaxRetainedEpochs is the default forward-secret grace window for retained epoch secrets
	// (current epoch plus 1 prior transition epoch). Older epochs are zeroized and evicted.
	MaxRetainedEpochs = 2

	// SFrameReplayWindowSize is the 1024-bit sliding anti-replay window width for SFrame.
	SFrameReplayWindowSize = 1024
)

var (
	// ErrSFrameReplay is returned when an SFrame packet counter is a duplicate or falls outside
	// the 1024-bit sliding anti-replay window (counter + 1024 <= maxCounter).
	ErrSFrameReplay = errors.New("sframe: replay or out-of-window counter rejected")

	// ErrInvalidCommitSignature is returned when a PQMLSCommit fails hybrid Ed25519 + ML-DSA-87 verification.
	ErrInvalidCommitSignature = errors.New("pq-mls: invalid commit hybrid signature")

	// ErrInvalidWelcomeSignature is returned when a PQMLSWelcome fails hybrid Ed25519 + ML-DSA-87 verification.
	ErrInvalidWelcomeSignature = errors.New("pq-mls: invalid welcome hybrid signature")

	// ErrUnauthorizedCommitSigner is returned when a commit signer is not an authorized active member
	// or presents identity public keys that do not match the group's pinned member record.
	ErrUnauthorizedCommitSigner = errors.New("pq-mls: unauthorized or unknown commit signer")

	// ErrMemberRevoked is returned when the local member has been removed/revoked from the PQ-MLS group.
	ErrMemberRevoked = errors.New("pq-mls: member has been revoked from group")

	// ErrEpochEvicted is returned when a requested epoch secret is unavailable or was evicted for forward secrecy.
	ErrEpochEvicted = errors.New("pq-mls: epoch secret unavailable or evicted")

	// ErrEpochRotated is returned when the group epoch rotates during a strict single-epoch operation.
	ErrEpochRotated = errors.New("pq-mls: group epoch rotated mid-operation")
)

// PQMLSLeafPublic is the public ratchet-tree leaf key material for a group member:
//   - Hybrid KEM: Classical X25519 + NIST FIPS-203 ML-KEM-1024
//   - Hybrid Identity Signing: Classical Ed25519 + NIST FIPS-204 ML-DSA-87
type PQMLSLeafPublic struct {
	MemberID   string
	X25519Pub  []byte // 32 bytes
	MLKEMPub   []byte // mlkem1024.PublicKeySize bytes
	Ed25519Pub []byte // ed25519.PublicKeySize (32 bytes)
	MLDSAPub   []byte // mldsa87.PublicKeySize (2592 bytes)
}

// PQMLSLeafKeyPair holds a member's private & public leaf KEM and identity signing keys for PQ-MLS TreeKEM.
type PQMLSLeafKeyPair struct {
	MemberID    string
	X25519Priv  *ecdh.PrivateKey
	MLKEMPriv   *mlkem1024.PrivateKey
	Ed25519Priv ed25519.PrivateKey
	MLDSAPriv   *mldsa87.PrivateKey
	Public      PQMLSLeafPublic
}

// PQMLSHybridSignature authenticates a PQMLSCommit or PQMLSWelcome with BOTH
// classical Ed25519 and post-quantum NIST FIPS-204 ML-DSA-87 signatures.
type PQMLSHybridSignature struct {
	SignerID   string
	Ed25519Pub []byte // 32 bytes
	MLDSAPub   []byte // mldsa87.PublicKeySize bytes
	Ed25519Sig []byte // ed25519.SignatureSize (64 bytes)
	MLDSASig   []byte // mldsa87.SignatureSize (4627 bytes)
}

// GeneratePQMLSLeafKeyPair generates a fresh hybrid X25519 + ML-KEM-1024 leaf KEM keypair
// alongside a hybrid Ed25519 + ML-DSA-87 identity signing keypair.
func GeneratePQMLSLeafKeyPair(memberID string) (*PQMLSLeafKeyPair, error) {
	if memberID == "" {
		return nil, errors.New("pq-mls: memberID must not be empty")
	}
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pq-mls: generate x25519 leaf key: %w", err)
	}
	var seed [mlkem1024.KeySeedSize]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		return nil, fmt.Errorf("pq-mls: generate ml-kem-1024 seed: %w", err)
	}
	kemPub, kemPriv := mlkem1024.NewKeyFromSeed(seed[:])
	zeroBytes(seed[:])

	kemPubBytes := make([]byte, mlkem1024.PublicKeySize)
	kemPub.Pack(kemPubBytes)

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pq-mls: generate ed25519 signing key: %w", err)
	}
	var dsaSeed [mldsa87.SeedSize]byte
	if _, err := io.ReadFull(rand.Reader, dsaSeed[:]); err != nil {
		return nil, fmt.Errorf("pq-mls: generate ml-dsa-87 seed: %w", err)
	}
	dsaPub, dsaPriv := mldsa87.NewKeyFromSeed(&dsaSeed)
	zeroBytes(dsaSeed[:])

	dsaPubBytes := append([]byte(nil), dsaPub.Bytes()...)

	return &PQMLSLeafKeyPair{
		MemberID:    memberID,
		X25519Priv:  xPriv,
		MLKEMPriv:   kemPriv,
		Ed25519Priv: edPriv,
		MLDSAPriv:   dsaPriv,
		Public: PQMLSLeafPublic{
			MemberID:   memberID,
			X25519Pub:  append([]byte(nil), xPriv.PublicKey().Bytes()...),
			MLKEMPub:   kemPubBytes,
			Ed25519Pub: append([]byte(nil), edPub...),
			MLDSAPub:   dsaPubBytes,
		},
	}, nil
}

// rotateLeafKEMPair generates fresh X25519 + ML-KEM-1024 leaf keys while preserving the
// member's long-term hybrid Ed25519 + ML-DSA-87 identity signing keys.
func rotateLeafKEMPair(prev *PQMLSLeafKeyPair) (*PQMLSLeafKeyPair, error) {
	if prev == nil {
		return nil, errors.New("pq-mls: nil leaf keypair")
	}
	if len(prev.Ed25519Priv) != ed25519.PrivateKeySize || prev.MLDSAPriv == nil {
		return nil, errors.New("pq-mls: leaf keypair missing hybrid signing keys")
	}
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pq-mls: rotate x25519 leaf key: %w", err)
	}
	var seed [mlkem1024.KeySeedSize]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		return nil, fmt.Errorf("pq-mls: rotate ml-kem-1024 seed: %w", err)
	}
	kemPub, kemPriv := mlkem1024.NewKeyFromSeed(seed[:])
	zeroBytes(seed[:])

	kemPubBytes := make([]byte, mlkem1024.PublicKeySize)
	kemPub.Pack(kemPubBytes)

	return &PQMLSLeafKeyPair{
		MemberID:    prev.MemberID,
		X25519Priv:  xPriv,
		MLKEMPriv:   kemPriv,
		Ed25519Priv: prev.Ed25519Priv,
		MLDSAPriv:   prev.MLDSAPriv,
		Public: PQMLSLeafPublic{
			MemberID:   prev.MemberID,
			X25519Pub:  append([]byte(nil), xPriv.PublicKey().Bytes()...),
			MLKEMPub:   kemPubBytes,
			Ed25519Pub: append([]byte(nil), prev.Public.Ed25519Pub...),
			MLDSAPub:   append([]byte(nil), prev.Public.MLDSAPub...),
		},
	}, nil
}

func validateLeafPublic(memberID string, leaf PQMLSLeafPublic) error {
	if memberID == "" {
		return errors.New("pq-mls: memberID must not be empty")
	}
	if leaf.MemberID != "" && leaf.MemberID != memberID {
		return fmt.Errorf("pq-mls: leaf MemberID %q does not match %q", leaf.MemberID, memberID)
	}
	if len(leaf.X25519Pub) != 32 {
		return fmt.Errorf("pq-mls: invalid X25519 public key length: got %d, want 32", len(leaf.X25519Pub))
	}
	if len(leaf.MLKEMPub) != mlkem1024.PublicKeySize {
		return fmt.Errorf("pq-mls: invalid ML-KEM-1024 public key length: got %d, want %d", len(leaf.MLKEMPub), mlkem1024.PublicKeySize)
	}
	if _, err := ecdh.X25519().NewPublicKey(leaf.X25519Pub); err != nil {
		return fmt.Errorf("pq-mls: invalid X25519 public key: %w", err)
	}
	var pk mlkem1024.PublicKey
	if err := pk.Unpack(leaf.MLKEMPub); err != nil {
		return fmt.Errorf("pq-mls: invalid ML-KEM-1024 public key: %w", err)
	}
	if len(leaf.Ed25519Pub) != ed25519.PublicKeySize {
		return fmt.Errorf("pq-mls: invalid Ed25519 public key length: got %d, want %d", len(leaf.Ed25519Pub), ed25519.PublicKeySize)
	}
	if len(leaf.MLDSAPub) != mldsa87.PublicKeySize {
		return fmt.Errorf("pq-mls: invalid ML-DSA-87 public key length: got %d, want %d", len(leaf.MLDSAPub), mldsa87.PublicKeySize)
	}
	var dsaPk mldsa87.PublicKey
	if err := dsaPk.UnmarshalBinary(leaf.MLDSAPub); err != nil {
		return fmt.Errorf("pq-mls: invalid ML-DSA-87 public key: %w", err)
	}
	return nil
}

func cloneLeafPublic(memberID string, leaf PQMLSLeafPublic) PQMLSLeafPublic {
	return PQMLSLeafPublic{
		MemberID:   memberID,
		X25519Pub:  append([]byte(nil), leaf.X25519Pub...),
		MLKEMPub:   append([]byte(nil), leaf.MLKEMPub...),
		Ed25519Pub: append([]byte(nil), leaf.Ed25519Pub...),
		MLDSAPub:   append([]byte(nil), leaf.MLDSAPub...),
	}
}

func leafIdentityMatches(a, b PQMLSLeafPublic) bool {
	return len(a.Ed25519Pub) == ed25519.PublicKeySize &&
		len(b.Ed25519Pub) == ed25519.PublicKeySize &&
		len(a.MLDSAPub) == mldsa87.PublicKeySize &&
		len(b.MLDSAPub) == mldsa87.PublicKeySize &&
		subtle.ConstantTimeCompare(a.Ed25519Pub, b.Ed25519Pub) == 1 &&
		subtle.ConstantTimeCompare(a.MLDSAPub, b.MLDSAPub) == 1
}

func leafPublicMatches(a, b PQMLSLeafPublic) bool {
	return leafIdentityMatches(a, b) &&
		len(a.X25519Pub) == 32 &&
		len(b.X25519Pub) == 32 &&
		len(a.MLKEMPub) == mlkem1024.PublicKeySize &&
		len(b.MLKEMPub) == mlkem1024.PublicKeySize &&
		subtle.ConstantTimeCompare(a.X25519Pub, b.X25519Pub) == 1 &&
		subtle.ConstantTimeCompare(a.MLKEMPub, b.MLKEMPub) == 1
}

// PQMLSEncryptedShare is a hybrid X25519 + ML-KEM-1024 encapsulated secret for a single member.
type PQMLSEncryptedShare struct {
	MemberID   string
	EphX25519  []byte // 32 bytes
	MLKEMCt    []byte // mlkem1024.CiphertextSize bytes
	Nonce      []byte // 12 bytes
	Ciphertext []byte // AES-256-GCM ciphertext + 16-byte tag
}

// PQMLSCommit represents a hybrid Ed25519 + ML-DSA-87 signed epoch state transition (Add, Remove, or Update).
type PQMLSCommit struct {
	GroupID         string
	Epoch           uint64
	Action          string // "add", "remove", or "update"
	ActorID         string
	TargetMemberID  string
	TargetLeaf      *PQMLSLeafPublic // non-nil for "add" and "update"
	ActiveMembers   []string
	TreeHash        [32]byte
	TranscriptHash  [32]byte
	EncryptedShares map[string]PQMLSEncryptedShare
	Signature       PQMLSHybridSignature
}

// PQMLSWelcome onboard-encrypts the current group state and epoch secret to a newly added member,
// authenticated by the inviting member's hybrid Ed25519 + ML-DSA-87 signature.
type PQMLSWelcome struct {
	GroupID        string
	Epoch          uint64
	SenderID       string
	MemberID       string
	ActiveMembers  []string
	MemberLeaves   map[string]PQMLSLeafPublic
	TreeHash       [32]byte
	TranscriptHash [32]byte
	EncryptedShare PQMLSEncryptedShare
	Signature      PQMLSHybridSignature
}

// PQMLSGroup implements a Post-Quantum MLS (RFC 9420) TreeKEM group key schedule
// with hybrid Ed25519 + ML-DSA-87 commit/welcome authentication, forward-secret
// bounded epoch-secret eviction & zeroization, Post-Compromise Security (PCS) on
// member removal or leaf key Update(), and RFC 9605 SFrame key export + 1024-bit
// anti-replay protection.
type PQMLSGroup struct {
	mu                sync.RWMutex
	GroupID           string
	SelfID            string
	Epoch             uint64
	SelfLeaf          *PQMLSLeafKeyPair
	Members           map[string]PQMLSLeafPublic
	epochSecrets      map[uint64]*[32]byte
	maxRetainedEpochs int
	revoked           bool
	treeHash          [32]byte
	transcriptHash    [32]byte
	replay            *SFrameDecryptor
}

// NewPQMLSGroup initializes a new PQ-MLS group at epoch 0 with the creator's fresh hybrid leaf keypair.
func NewPQMLSGroup(groupID string, creatorID string) (*PQMLSGroup, error) {
	if groupID == "" {
		return nil, errors.New("pq-mls: groupID must not be empty")
	}
	if creatorID == "" {
		return nil, errors.New("pq-mls: creatorID must not be empty")
	}
	leaf, err := GeneratePQMLSLeafKeyPair(creatorID)
	if err != nil {
		return nil, err
	}
	members := map[string]PQMLSLeafPublic{
		creatorID: cloneLeafPublic(creatorID, leaf.Public),
	}

	var initEntropy [32]byte
	if _, err := io.ReadFull(rand.Reader, initEntropy[:]); err != nil {
		return nil, fmt.Errorf("pq-mls: init entropy: %w", err)
	}
	defer zeroBytes(initEntropy[:])

	treeHash := computeMLSTreeHash(groupID, members)
	var zeroTranscript [32]byte
	transcriptHash := advanceMLSTranscript(zeroTranscript, groupID, 0, "create", creatorID, creatorID, treeHash)
	epochSecret := deriveMLSEpochSecret(groupID, 0, nil, initEntropy[:], treeHash, transcriptHash)
	secretBuf := new([32]byte)
	*secretBuf = epochSecret
	zeroBytes(epochSecret[:])

	return &PQMLSGroup{
		GroupID:  groupID,
		SelfID:   creatorID,
		Epoch:    0,
		SelfLeaf: leaf,
		Members:  members,
		epochSecrets: map[uint64]*[32]byte{
			0: secretBuf,
		},
		maxRetainedEpochs: MaxRetainedEpochs,
		treeHash:          treeHash,
		transcriptHash:    transcriptHash,
		replay:            NewSFrameDecryptor(),
	}, nil
}

// JoinPQMLSGroup verifies a PQMLSWelcome's hybrid Ed25519 + ML-DSA-87 signature and tree binding,
// decrypts the welcome share using the joining member's private leaf keypair, and initializes
// their local PQMLSGroup state at welcome.Epoch.
func JoinPQMLSGroup(welcome *PQMLSWelcome, leaf *PQMLSLeafKeyPair) (*PQMLSGroup, error) {
	return ProcessWelcome(welcome, leaf, nil)
}

// ProcessWelcome verifies a PQMLSWelcome (optionally pinning expectedSender's identity public keys
// against MITM substitution), checks both Ed25519 and ML-DSA-87 signatures BEFORE decrypting or
// constructing any group state, and initializes the joining member's PQMLSGroup at welcome.Epoch.
func ProcessWelcome(welcome *PQMLSWelcome, leaf *PQMLSLeafKeyPair, expectedSender *PQMLSLeafPublic) (*PQMLSGroup, error) {
	if welcome == nil || leaf == nil {
		return nil, errors.New("pq-mls: welcome and leaf keypair are required")
	}
	if welcome.GroupID == "" {
		return nil, errors.New("pq-mls: welcome groupID must not be empty")
	}
	if welcome.MemberID != leaf.MemberID {
		return nil, fmt.Errorf("pq-mls: welcome is for %q, not %q", welcome.MemberID, leaf.MemberID)
	}
	if welcome.SenderID == "" {
		return nil, fmt.Errorf("%w: welcome missing SenderID", ErrInvalidWelcomeSignature)
	}
	if welcome.SenderID == welcome.MemberID {
		return nil, fmt.Errorf("%w: welcome sender cannot be the joining member %q", ErrUnauthorizedCommitSigner, welcome.SenderID)
	}

	// Validate all member leaves and tree hash BEFORE signature verification and decryption.
	members := make(map[string]PQMLSLeafPublic, len(welcome.MemberLeaves))
	for id, pub := range welcome.MemberLeaves {
		if err := validateLeafPublic(id, pub); err != nil {
			return nil, fmt.Errorf("pq-mls: invalid welcome member leaf %q: %w", id, err)
		}
		members[id] = cloneLeafPublic(id, pub)
	}
	senderLeaf, senderPresent := members[welcome.SenderID]
	if !senderPresent {
		return nil, fmt.Errorf("%w: welcome sender %q not in group member list", ErrUnauthorizedCommitSigner, welcome.SenderID)
	}
	selfInWelcome, selfPresent := members[welcome.MemberID]
	if !selfPresent || !leafPublicMatches(selfInWelcome, leaf.Public) {
		return nil, errors.New("pq-mls: welcome member leaf does not match local leaf keypair")
	}
	if !equalStringSlices(welcome.ActiveMembers, sortedMemberIDs(members)) {
		return nil, errors.New("pq-mls: welcome active member list mismatch")
	}
	expectedTreeHash := computeMLSTreeHash(welcome.GroupID, members)
	if expectedTreeHash != welcome.TreeHash {
		return nil, errors.New("pq-mls: welcome tree hash mismatch")
	}

	// Pin expected sender identity keys when supplied by caller.
	if expectedSender != nil {
		if err := validateLeafPublic(welcome.SenderID, *expectedSender); err != nil {
			return nil, fmt.Errorf("%w: invalid expected sender key: %v", ErrUnauthorizedCommitSigner, err)
		}
		if !leafIdentityMatches(senderLeaf, *expectedSender) {
			return nil, fmt.Errorf("%w: welcome sender %q identity key mismatch", ErrUnauthorizedCommitSigner, welcome.SenderID)
		}
	}

	// Verify BOTH Ed25519 AND ML-DSA-87 signatures over the canonical Welcome transcript BEFORE decrypting!
	if err := VerifyWelcomeSignature(welcome, senderLeaf); err != nil {
		return nil, err
	}

	aad := buildMLSShareAAD(welcome.GroupID, welcome.Epoch, welcome.MemberID, "welcome", welcome.TreeHash, welcome.TranscriptHash)
	secretBytes, err := openPQMLSShare(leaf, welcome.EncryptedShare, aad)
	if err != nil {
		return nil, fmt.Errorf("pq-mls: open welcome share: %w", err)
	}
	defer zeroBytes(secretBytes)
	if len(secretBytes) != 32 {
		return nil, fmt.Errorf("pq-mls: unexpected welcome secret length %d", len(secretBytes))
	}

	secretBuf := new([32]byte)
	copy(secretBuf[:], secretBytes)

	return &PQMLSGroup{
		GroupID:  welcome.GroupID,
		SelfID:   leaf.MemberID,
		Epoch:    welcome.Epoch,
		SelfLeaf: leaf,
		Members:  members,
		epochSecrets: map[uint64]*[32]byte{
			welcome.Epoch: secretBuf,
		},
		maxRetainedEpochs: MaxRetainedEpochs,
		treeHash:          welcome.TreeHash,
		transcriptHash:    welcome.TranscriptHash,
		replay:            NewSFrameDecryptor(),
	}, nil
}

// AddMember adds a new member to the PQ-MLS group, advances Epoch++, encapsulates fresh PQ
// commit randomness to all existing active members, and returns a hybrid-signed PQMLSCommit
// plus a hybrid-signed PQMLSWelcome encrypted to the new member's hybrid leaf public key.
func (g *PQMLSGroup) AddMember(memberID string, leafPub PQMLSLeafPublic) (*PQMLSCommit, *PQMLSWelcome, error) {
	if err := validateLeafPublic(memberID, leafPub); err != nil {
		return nil, nil, err
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if err := g.ensureActiveSelfLocked(); err != nil {
		return nil, nil, err
	}
	if _, exists := g.Members[memberID]; exists {
		return nil, nil, fmt.Errorf("pq-mls: member %q is already in group %q", memberID, g.GroupID)
	}
	prevSecret, ok := g.epochSecrets[g.Epoch]
	if !ok || prevSecret == nil {
		return nil, nil, fmt.Errorf("pq-mls: missing secret for current epoch %d", g.Epoch)
	}

	var commitSecret [32]byte
	if _, err := io.ReadFull(rand.Reader, commitSecret[:]); err != nil {
		return nil, nil, fmt.Errorf("pq-mls: commit entropy: %w", err)
	}
	defer zeroBytes(commitSecret[:])

	newEpoch := g.Epoch + 1
	nextMembers := make(map[string]PQMLSLeafPublic, len(g.Members)+1)
	for id, pub := range g.Members {
		nextMembers[id] = cloneLeafPublic(id, pub)
	}
	addedLeaf := cloneLeafPublic(memberID, leafPub)
	nextMembers[memberID] = addedLeaf

	newTreeHash := computeMLSTreeHash(g.GroupID, nextMembers)
	newTranscriptHash := advanceMLSTranscript(g.transcriptHash, g.GroupID, newEpoch, "add", g.SelfID, memberID, newTreeHash)
	newEpochSecret := deriveMLSEpochSecret(g.GroupID, newEpoch, prevSecret[:], commitSecret[:], newTreeHash, newTranscriptHash)
	defer zeroBytes(newEpochSecret[:])

	activeIDs := sortedMemberIDs(nextMembers)
	shares := make(map[string]PQMLSEncryptedShare, len(g.Members))
	for id, pub := range g.Members {
		aad := buildMLSShareAAD(g.GroupID, newEpoch, id, "commit-add", newTreeHash, newTranscriptHash)
		share, err := sealPQMLSShare(pub, commitSecret[:], aad)
		if err != nil {
			return nil, nil, fmt.Errorf("pq-mls: seal commit share for %q: %w", id, err)
		}
		shares[id] = share
	}

	welcomeAAD := buildMLSShareAAD(g.GroupID, newEpoch, memberID, "welcome", newTreeHash, newTranscriptHash)
	welcomeShare, err := sealPQMLSShare(addedLeaf, newEpochSecret[:], welcomeAAD)
	if err != nil {
		return nil, nil, fmt.Errorf("pq-mls: seal welcome share for %q: %w", memberID, err)
	}

	welcomeLeaves := make(map[string]PQMLSLeafPublic, len(nextMembers))
	for id, pub := range nextMembers {
		welcomeLeaves[id] = cloneLeafPublic(id, pub)
	}
	targetLeafCopy := cloneLeafPublic(memberID, addedLeaf)

	commit := &PQMLSCommit{
		GroupID:         g.GroupID,
		Epoch:           newEpoch,
		Action:          "add",
		ActorID:         g.SelfID,
		TargetMemberID:  memberID,
		TargetLeaf:      &targetLeafCopy,
		ActiveMembers:   activeIDs,
		TreeHash:        newTreeHash,
		TranscriptHash:  newTranscriptHash,
		EncryptedShares: shares,
	}
	if err := signCommit(commit, g.SelfLeaf); err != nil {
		return nil, nil, err
	}

	welcome := &PQMLSWelcome{
		GroupID:        g.GroupID,
		Epoch:          newEpoch,
		SenderID:       g.SelfID,
		MemberID:       memberID,
		ActiveMembers:  append([]string(nil), activeIDs...),
		MemberLeaves:   welcomeLeaves,
		TreeHash:       newTreeHash,
		TranscriptHash: newTranscriptHash,
		EncryptedShare: welcomeShare,
	}
	if err := signWelcome(welcome, g.SelfLeaf); err != nil {
		return nil, nil, err
	}

	// Commit state locally ONLY after sealing and hybrid signing both succeed.
	g.Epoch = newEpoch
	g.Members = nextMembers
	g.treeHash = newTreeHash
	g.transcriptHash = newTranscriptHash
	g.storeEpochSecretLocked(newEpoch, newEpochSecret)

	return commit, welcome, nil
}

// RemoveMember removes a member from the group, generates fresh PQ randomness, signs the
// Commit with hybrid Ed25519 + ML-DSA-87, and advances Epoch++ with Post-Compromise Security (PCS)
// so the removed member cannot derive the new epoch's keys.
func (g *PQMLSGroup) RemoveMember(memberID string) (*PQMLSCommit, error) {
	if memberID == "" {
		return nil, errors.New("pq-mls: memberID must not be empty")
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if err := g.ensureActiveSelfLocked(); err != nil {
		return nil, err
	}
	if _, exists := g.Members[memberID]; !exists {
		return nil, fmt.Errorf("pq-mls: member %q is not in group %q", memberID, g.GroupID)
	}
	if memberID == g.SelfID {
		return nil, errors.New("pq-mls: actor cannot remove itself via RemoveMember")
	}
	prevSecret, ok := g.epochSecrets[g.Epoch]
	if !ok || prevSecret == nil {
		return nil, fmt.Errorf("pq-mls: missing secret for current epoch %d", g.Epoch)
	}

	var pcsSecret [32]byte
	if _, err := io.ReadFull(rand.Reader, pcsSecret[:]); err != nil {
		return nil, fmt.Errorf("pq-mls: PCS entropy: %w", err)
	}
	defer zeroBytes(pcsSecret[:])

	newEpoch := g.Epoch + 1
	nextMembers := make(map[string]PQMLSLeafPublic, len(g.Members)-1)
	for id, pub := range g.Members {
		if id == memberID {
			continue
		}
		nextMembers[id] = cloneLeafPublic(id, pub)
	}

	newTreeHash := computeMLSTreeHash(g.GroupID, nextMembers)
	newTranscriptHash := advanceMLSTranscript(g.transcriptHash, g.GroupID, newEpoch, "remove", g.SelfID, memberID, newTreeHash)
	newEpochSecret := deriveMLSEpochSecret(g.GroupID, newEpoch, prevSecret[:], pcsSecret[:], newTreeHash, newTranscriptHash)
	defer zeroBytes(newEpochSecret[:])

	activeIDs := sortedMemberIDs(nextMembers)
	shares := make(map[string]PQMLSEncryptedShare, len(nextMembers))
	for id, pub := range nextMembers {
		aad := buildMLSShareAAD(g.GroupID, newEpoch, id, "commit-remove", newTreeHash, newTranscriptHash)
		share, err := sealPQMLSShare(pub, pcsSecret[:], aad)
		if err != nil {
			return nil, fmt.Errorf("pq-mls: seal PCS commit share for %q: %w", id, err)
		}
		shares[id] = share
	}

	commit := &PQMLSCommit{
		GroupID:         g.GroupID,
		Epoch:           newEpoch,
		Action:          "remove",
		ActorID:         g.SelfID,
		TargetMemberID:  memberID,
		ActiveMembers:   activeIDs,
		TreeHash:        newTreeHash,
		TranscriptHash:  newTranscriptHash,
		EncryptedShares: shares,
	}
	if err := signCommit(commit, g.SelfLeaf); err != nil {
		return nil, err
	}

	// Commit state locally ONLY after sealing and hybrid signing succeed.
	g.Epoch = newEpoch
	g.Members = nextMembers
	g.treeHash = newTreeHash
	g.transcriptHash = newTranscriptHash
	g.storeEpochSecretLocked(newEpoch, newEpochSecret)

	return commit, nil
}

// Update rotates the local member's hybrid X25519 + ML-KEM-1024 leaf keypair, generates fresh
// PQ randomness, signs an "update" Commit with hybrid Ed25519 + ML-DSA-87, and advances Epoch++
// to provide Post-Compromise Security (PCS).
func (g *PQMLSGroup) Update() (*PQMLSCommit, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if err := g.ensureActiveSelfLocked(); err != nil {
		return nil, err
	}
	prevSecret, ok := g.epochSecrets[g.Epoch]
	if !ok || prevSecret == nil {
		return nil, fmt.Errorf("pq-mls: missing secret for current epoch %d", g.Epoch)
	}

	newLeafPair, err := rotateLeafKEMPair(g.SelfLeaf)
	if err != nil {
		return nil, err
	}

	var updateSecret [32]byte
	if _, err := io.ReadFull(rand.Reader, updateSecret[:]); err != nil {
		return nil, fmt.Errorf("pq-mls: update entropy: %w", err)
	}
	defer zeroBytes(updateSecret[:])

	newEpoch := g.Epoch + 1
	nextMembers := make(map[string]PQMLSLeafPublic, len(g.Members))
	for id, pub := range g.Members {
		nextMembers[id] = cloneLeafPublic(id, pub)
	}
	rotatedPub := cloneLeafPublic(g.SelfID, newLeafPair.Public)
	nextMembers[g.SelfID] = rotatedPub

	newTreeHash := computeMLSTreeHash(g.GroupID, nextMembers)
	newTranscriptHash := advanceMLSTranscript(g.transcriptHash, g.GroupID, newEpoch, "update", g.SelfID, g.SelfID, newTreeHash)
	newEpochSecret := deriveMLSEpochSecret(g.GroupID, newEpoch, prevSecret[:], updateSecret[:], newTreeHash, newTranscriptHash)
	defer zeroBytes(newEpochSecret[:])

	activeIDs := sortedMemberIDs(nextMembers)
	shares := make(map[string]PQMLSEncryptedShare, len(nextMembers))
	for id, pub := range nextMembers {
		aad := buildMLSShareAAD(g.GroupID, newEpoch, id, "commit-update", newTreeHash, newTranscriptHash)
		share, err := sealPQMLSShare(pub, updateSecret[:], aad)
		if err != nil {
			return nil, fmt.Errorf("pq-mls: seal update commit share for %q: %w", id, err)
		}
		shares[id] = share
	}

	targetLeafCopy := cloneLeafPublic(g.SelfID, rotatedPub)
	commit := &PQMLSCommit{
		GroupID:         g.GroupID,
		Epoch:           newEpoch,
		Action:          "update",
		ActorID:         g.SelfID,
		TargetMemberID:  g.SelfID,
		TargetLeaf:      &targetLeafCopy,
		ActiveMembers:   activeIDs,
		TreeHash:        newTreeHash,
		TranscriptHash:  newTranscriptHash,
		EncryptedShares: shares,
	}
	if err := signCommit(commit, newLeafPair); err != nil {
		return nil, err
	}

	// Commit state locally ONLY after sealing and hybrid signing succeed.
	g.SelfLeaf = newLeafPair
	g.Epoch = newEpoch
	g.Members = nextMembers
	g.treeHash = newTreeHash
	g.transcriptHash = newTranscriptHash
	g.storeEpochSecretLocked(newEpoch, newEpochSecret)

	return commit, nil
}

// ApplyCommit is an alias for ProcessCommit.
func (g *PQMLSGroup) ApplyCommit(commit *PQMLSCommit) error {
	return g.ProcessCommit(commit)
}

// ProcessCommit authenticates and applies an incoming PQMLSCommit to an existing member's group state.
// BOTH Ed25519 and ML-DSA-87 signatures, authorized signer identity pinning, epoch ordering, tree hash,
// and transcript hash are verified BEFORE mutating ANY group state.
// A removed member has no encrypted share and cannot derive the new epoch secret (PCS).
func (g *PQMLSGroup) ProcessCommit(commit *PQMLSCommit) error {
	if commit == nil {
		return errors.New("pq-mls: nil commit")
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.revoked {
		return ErrMemberRevoked
	}
	if commit.GroupID != g.GroupID {
		return fmt.Errorf("pq-mls: commit group %q != %q", commit.GroupID, g.GroupID)
	}
	if commit.Epoch != g.Epoch+1 {
		return fmt.Errorf("pq-mls: unexpected commit epoch %d (current %d)", commit.Epoch, g.Epoch)
	}
	if commit.ActorID == "" {
		return fmt.Errorf("%w: commit missing ActorID", ErrUnauthorizedCommitSigner)
	}

	// 1. Verify signer is an authorized existing member matching our pinned identity keys.
	actorLeaf, actorExists := g.Members[commit.ActorID]
	if !actorExists {
		return fmt.Errorf("%w: signer %q is not an active member of group %q", ErrUnauthorizedCommitSigner, commit.ActorID, g.GroupID)
	}

	// 2. Verify BOTH Ed25519 AND ML-DSA-87 hybrid signatures BEFORE mutating ANY state!
	if err := VerifyCommitSignature(commit, actorLeaf); err != nil {
		return err
	}

	prevSecret, ok := g.epochSecrets[g.Epoch]
	if !ok || prevSecret == nil {
		return fmt.Errorf("pq-mls: missing secret for epoch %d", g.Epoch)
	}

	// 3. Validate commit operation and compute prospective next member tree without mutating g.
	nextMembers := make(map[string]PQMLSLeafPublic, len(g.Members)+1)
	for id, pub := range g.Members {
		nextMembers[id] = cloneLeafPublic(id, pub)
	}

	var purpose string
	switch commit.Action {
	case "add":
		if commit.TargetMemberID == "" {
			return errors.New("pq-mls: add commit missing target member ID")
		}
		if _, exists := g.Members[commit.TargetMemberID]; exists {
			return fmt.Errorf("pq-mls: member %q is already in group %q", commit.TargetMemberID, g.GroupID)
		}
		if commit.TargetLeaf == nil {
			return errors.New("pq-mls: add commit missing target leaf")
		}
		if err := validateLeafPublic(commit.TargetMemberID, *commit.TargetLeaf); err != nil {
			return err
		}
		nextMembers[commit.TargetMemberID] = cloneLeafPublic(commit.TargetMemberID, *commit.TargetLeaf)
		purpose = "commit-add"
	case "remove":
		if commit.TargetMemberID == "" {
			return errors.New("pq-mls: remove commit missing target member ID")
		}
		if _, exists := g.Members[commit.TargetMemberID]; !exists {
			return fmt.Errorf("pq-mls: remove target %q is not in group %q", commit.TargetMemberID, g.GroupID)
		}
		if commit.TargetMemberID == commit.ActorID {
			return errors.New("pq-mls: actor cannot remove itself via remove commit")
		}
		if _, leaked := commit.EncryptedShares[commit.TargetMemberID]; leaked {
			return errors.New("pq-mls: remove commit must not include encrypted share for removed member")
		}
		delete(nextMembers, commit.TargetMemberID)
		purpose = "commit-remove"
	case "update":
		if commit.TargetMemberID != commit.ActorID {
			return fmt.Errorf("%w: update commit actor %q cannot rotate leaf for %q", ErrUnauthorizedCommitSigner, commit.ActorID, commit.TargetMemberID)
		}
		if commit.TargetLeaf == nil {
			return errors.New("pq-mls: update commit missing rotated target leaf")
		}
		if err := validateLeafPublic(commit.TargetMemberID, *commit.TargetLeaf); err != nil {
			return err
		}
		// Update rotates KEM keys ONLY — long-term identity signing keys MUST remain unchanged.
		if !leafIdentityMatches(actorLeaf, *commit.TargetLeaf) {
			return fmt.Errorf("%w: update commit attempted to alter identity keys for %q", ErrUnauthorizedCommitSigner, commit.ActorID)
		}
		if bytes.Equal(actorLeaf.X25519Pub, commit.TargetLeaf.X25519Pub) || bytes.Equal(actorLeaf.MLKEMPub, commit.TargetLeaf.MLKEMPub) {
			return errors.New("pq-mls: update commit did not rotate hybrid KEM leaf keys")
		}
		nextMembers[commit.ActorID] = cloneLeafPublic(commit.ActorID, *commit.TargetLeaf)
		purpose = "commit-update"
	default:
		return fmt.Errorf("pq-mls: unsupported commit action %q", commit.Action)
	}

	if !equalStringSlices(commit.ActiveMembers, sortedMemberIDs(nextMembers)) {
		return errors.New("pq-mls: commit active member list mismatch")
	}

	expectedTreeHash := computeMLSTreeHash(g.GroupID, nextMembers)
	if expectedTreeHash != commit.TreeHash {
		return errors.New("pq-mls: commit tree hash mismatch")
	}
	expectedTranscript := advanceMLSTranscript(g.transcriptHash, g.GroupID, commit.Epoch, commit.Action, commit.ActorID, commit.TargetMemberID, expectedTreeHash)
	if expectedTranscript != commit.TranscriptHash {
		return errors.New("pq-mls: commit transcript hash mismatch")
	}

	// 4. If this authenticated removal commit targets us, record local revocation and fail closed.
	if commit.Action == "remove" && commit.TargetMemberID == g.SelfID {
		g.revoked = true
		delete(g.Members, g.SelfID)
		return fmt.Errorf("%w: member %q excluded from epoch %d commit (revoked/PCS)", ErrMemberRevoked, g.SelfID, commit.Epoch)
	}

	share, ok := commit.EncryptedShares[g.SelfID]
	if !ok {
		return fmt.Errorf("%w: member %q excluded from epoch %d commit (revoked/PCS)", ErrMemberRevoked, g.SelfID, commit.Epoch)
	}

	aad := buildMLSShareAAD(g.GroupID, commit.Epoch, g.SelfID, purpose, commit.TreeHash, commit.TranscriptHash)
	commitSecret, err := openPQMLSShare(g.SelfLeaf, share, aad)
	if err != nil {
		return fmt.Errorf("pq-mls: decrypt commit share: %w", err)
	}
	defer zeroBytes(commitSecret)
	if len(commitSecret) != 32 {
		return fmt.Errorf("pq-mls: unexpected commit secret length %d", len(commitSecret))
	}

	newEpochSecret := deriveMLSEpochSecret(g.GroupID, commit.Epoch, prevSecret[:], commitSecret, commit.TreeHash, commit.TranscriptHash)
	defer zeroBytes(newEpochSecret[:])

	// 5. Commit verified state transition atomically and evict/zeroize epochs beyond the grace window.
	g.Epoch = commit.Epoch
	g.Members = nextMembers
	g.treeHash = commit.TreeHash
	g.transcriptHash = commit.TranscriptHash
	g.storeEpochSecretLocked(commit.Epoch, newEpochSecret)
	return nil
}

// VerifyCommitSignature verifies that commit carries valid hybrid Ed25519 + ML-DSA-87
// signatures from signerLeaf over the canonical domain-separated QVEIL-PQMLS-COMMIT-V2 transcript.
func VerifyCommitSignature(commit *PQMLSCommit, signerLeaf PQMLSLeafPublic) error {
	if commit == nil {
		return fmt.Errorf("%w: nil commit", ErrInvalidCommitSignature)
	}
	if err := validateLeafPublic(commit.ActorID, signerLeaf); err != nil {
		return fmt.Errorf("%w: %v", ErrUnauthorizedCommitSigner, err)
	}
	sig := commit.Signature
	if sig.SignerID != commit.ActorID {
		return fmt.Errorf("%w: signature signer %q != commit actor %q", ErrUnauthorizedCommitSigner, sig.SignerID, commit.ActorID)
	}
	if len(sig.Ed25519Pub) != ed25519.PublicKeySize || subtle.ConstantTimeCompare(sig.Ed25519Pub, signerLeaf.Ed25519Pub) != 1 {
		return fmt.Errorf("%w: commit Ed25519 public key does not match pinned member %q", ErrUnauthorizedCommitSigner, commit.ActorID)
	}
	if len(sig.MLDSAPub) != mldsa87.PublicKeySize || subtle.ConstantTimeCompare(sig.MLDSAPub, signerLeaf.MLDSAPub) != 1 {
		return fmt.Errorf("%w: commit ML-DSA-87 public key does not match pinned member %q", ErrUnauthorizedCommitSigner, commit.ActorID)
	}
	digest := commitSigningDigest(commit)
	if err := verifyHybridPQMLS(signerLeaf, digest[:], pqMLSCommitSigDomain, sig); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidCommitSignature, err)
	}
	return nil
}

// VerifyWelcomeSignature verifies that welcome carries valid hybrid Ed25519 + ML-DSA-87
// signatures from signerLeaf over the canonical domain-separated QVEIL-PQMLS-WELCOME-V2 transcript.
func VerifyWelcomeSignature(welcome *PQMLSWelcome, signerLeaf PQMLSLeafPublic) error {
	if welcome == nil {
		return fmt.Errorf("%w: nil welcome", ErrInvalidWelcomeSignature)
	}
	if err := validateLeafPublic(welcome.SenderID, signerLeaf); err != nil {
		return fmt.Errorf("%w: %v", ErrUnauthorizedCommitSigner, err)
	}
	sig := welcome.Signature
	if sig.SignerID != welcome.SenderID {
		return fmt.Errorf("%w: signature signer %q != welcome sender %q", ErrUnauthorizedCommitSigner, sig.SignerID, welcome.SenderID)
	}
	if len(sig.Ed25519Pub) != ed25519.PublicKeySize || subtle.ConstantTimeCompare(sig.Ed25519Pub, signerLeaf.Ed25519Pub) != 1 {
		return fmt.Errorf("%w: welcome Ed25519 public key does not match sender %q", ErrUnauthorizedCommitSigner, welcome.SenderID)
	}
	if len(sig.MLDSAPub) != mldsa87.PublicKeySize || subtle.ConstantTimeCompare(sig.MLDSAPub, signerLeaf.MLDSAPub) != 1 {
		return fmt.Errorf("%w: welcome ML-DSA-87 public key does not match sender %q", ErrUnauthorizedCommitSigner, welcome.SenderID)
	}
	digest := welcomeSigningDigest(welcome)
	if err := verifyHybridPQMLS(signerLeaf, digest[:], pqMLSWelcomeSigDomain, sig); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidWelcomeSignature, err)
	}
	return nil
}

func signCommit(commit *PQMLSCommit, leaf *PQMLSLeafKeyPair) error {
	if commit == nil || leaf == nil {
		return errors.New("pq-mls: commit and leaf keypair are required for signing")
	}
	commit.Signature = PQMLSHybridSignature{
		SignerID:   leaf.MemberID,
		Ed25519Pub: append([]byte(nil), leaf.Public.Ed25519Pub...),
		MLDSAPub:   append([]byte(nil), leaf.Public.MLDSAPub...),
	}
	digest := commitSigningDigest(commit)
	edSig, dsaSig, err := signHybridPQMLS(leaf, digest[:], pqMLSCommitSigDomain)
	if err != nil {
		return err
	}
	commit.Signature.Ed25519Sig = edSig
	commit.Signature.MLDSASig = dsaSig
	return nil
}

func signWelcome(welcome *PQMLSWelcome, leaf *PQMLSLeafKeyPair) error {
	if welcome == nil || leaf == nil {
		return errors.New("pq-mls: welcome and leaf keypair are required for signing")
	}
	welcome.Signature = PQMLSHybridSignature{
		SignerID:   leaf.MemberID,
		Ed25519Pub: append([]byte(nil), leaf.Public.Ed25519Pub...),
		MLDSAPub:   append([]byte(nil), leaf.Public.MLDSAPub...),
	}
	digest := welcomeSigningDigest(welcome)
	edSig, dsaSig, err := signHybridPQMLS(leaf, digest[:], pqMLSWelcomeSigDomain)
	if err != nil {
		return err
	}
	welcome.Signature.Ed25519Sig = edSig
	welcome.Signature.MLDSASig = dsaSig
	return nil
}

func signHybridPQMLS(leaf *PQMLSLeafKeyPair, digest []byte, domain string) (edSig []byte, dsaSig []byte, err error) {
	if leaf == nil || len(leaf.Ed25519Priv) != ed25519.PrivateKeySize || leaf.MLDSAPriv == nil {
		return nil, nil, errors.New("pq-mls: leaf missing hybrid Ed25519/ML-DSA-87 signing keys")
	}
	edSig = ed25519.Sign(leaf.Ed25519Priv, digest)
	dsaSig = make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(leaf.MLDSAPriv, digest, []byte(domain), false, dsaSig); err != nil {
		return nil, nil, fmt.Errorf("pq-mls: ml-dsa-87 sign: %w", err)
	}
	return edSig, dsaSig, nil
}

func verifyHybridPQMLS(signerLeaf PQMLSLeafPublic, digest []byte, domain string, sig PQMLSHybridSignature) error {
	if len(sig.Ed25519Sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid Ed25519 signature length %d", len(sig.Ed25519Sig))
	}
	if !ed25519.Verify(ed25519.PublicKey(signerLeaf.Ed25519Pub), digest, sig.Ed25519Sig) {
		return errors.New("Ed25519 signature verification failed")
	}
	if len(sig.MLDSASig) != mldsa87.SignatureSize {
		return fmt.Errorf("invalid ML-DSA-87 signature length %d", len(sig.MLDSASig))
	}
	var dsaPk mldsa87.PublicKey
	if err := dsaPk.UnmarshalBinary(signerLeaf.MLDSAPub); err != nil {
		return fmt.Errorf("invalid ML-DSA-87 public key: %w", err)
	}
	if !mldsa87.Verify(&dsaPk, digest, []byte(domain), sig.MLDSASig) {
		return errors.New("ML-DSA-87 signature verification failed")
	}
	return nil
}

func writeHashLP(h hash.Hash, data []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
	h.Write(lenBuf[:])
	h.Write(data)
}

func writeHashStr(h hash.Hash, s string) {
	writeHashLP(h, []byte(s))
}

func writeHashU64(h hash.Hash, v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	h.Write(buf[:])
}

func writeHashLeaf(h hash.Hash, leaf PQMLSLeafPublic) {
	writeHashStr(h, leaf.MemberID)
	writeHashLP(h, leaf.X25519Pub)
	writeHashLP(h, leaf.MLKEMPub)
	writeHashLP(h, leaf.Ed25519Pub)
	writeHashLP(h, leaf.MLDSAPub)
}

func writeHashShare(h hash.Hash, sh PQMLSEncryptedShare) {
	writeHashStr(h, sh.MemberID)
	writeHashLP(h, sh.EphX25519)
	writeHashLP(h, sh.MLKEMCt)
	writeHashLP(h, sh.Nonce)
	writeHashLP(h, sh.Ciphertext)
}

func commitSigningDigest(c *PQMLSCommit) [32]byte {
	h := sha3.New256()
	writeHashStr(h, pqMLSCommitSigDomain)
	writeHashStr(h, c.GroupID)
	writeHashU64(h, c.Epoch)
	writeHashStr(h, c.Action)
	writeHashStr(h, c.ActorID)
	writeHashStr(h, c.TargetMemberID)
	if c.TargetLeaf != nil {
		h.Write([]byte{1})
		writeHashLeaf(h, *c.TargetLeaf)
	} else {
		h.Write([]byte{0})
	}
	var countBuf [4]byte
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(c.ActiveMembers)))
	h.Write(countBuf[:])
	for _, id := range c.ActiveMembers {
		writeHashStr(h, id)
	}
	h.Write(c.TreeHash[:])
	h.Write(c.TranscriptHash[:])

	shareKeys := make([]string, 0, len(c.EncryptedShares))
	for id := range c.EncryptedShares {
		shareKeys = append(shareKeys, id)
	}
	sort.Strings(shareKeys)
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(shareKeys)))
	h.Write(countBuf[:])
	for _, id := range shareKeys {
		writeHashStr(h, id)
		writeHashShare(h, c.EncryptedShares[id])
	}

	writeHashStr(h, c.Signature.SignerID)
	writeHashLP(h, c.Signature.Ed25519Pub)
	writeHashLP(h, c.Signature.MLDSAPub)

	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func welcomeSigningDigest(w *PQMLSWelcome) [32]byte {
	h := sha3.New256()
	writeHashStr(h, pqMLSWelcomeSigDomain)
	writeHashStr(h, w.GroupID)
	writeHashU64(h, w.Epoch)
	writeHashStr(h, "welcome")
	writeHashStr(h, w.SenderID)
	writeHashStr(h, w.MemberID)

	var countBuf [4]byte
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(w.ActiveMembers)))
	h.Write(countBuf[:])
	for _, id := range w.ActiveMembers {
		writeHashStr(h, id)
	}

	memberIDs := sortedMemberIDs(w.MemberLeaves)
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(memberIDs)))
	h.Write(countBuf[:])
	for _, id := range memberIDs {
		writeHashStr(h, id)
		writeHashLeaf(h, w.MemberLeaves[id])
	}

	h.Write(w.TreeHash[:])
	h.Write(w.TranscriptHash[:])
	writeHashShare(h, w.EncryptedShare)

	writeHashStr(h, w.Signature.SignerID)
	writeHashLP(h, w.Signature.Ed25519Pub)
	writeHashLP(h, w.Signature.MLDSAPub)

	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (g *PQMLSGroup) ensureActiveSelfLocked() error {
	if g.revoked {
		return ErrMemberRevoked
	}
	if _, ok := g.Members[g.SelfID]; !ok {
		return ErrMemberRevoked
	}
	return nil
}

func (g *PQMLSGroup) storeEpochSecretLocked(epoch uint64, secret [32]byte) {
	if g.epochSecrets == nil {
		g.epochSecrets = make(map[uint64]*[32]byte)
	}
	if prev, exists := g.epochSecrets[epoch]; exists && prev != nil {
		for i := range prev {
			prev[i] = 0
		}
	}
	buf := new([32]byte)
	*buf = secret
	g.epochSecrets[epoch] = buf
	g.evictOldEpochsLocked()
}

func (g *PQMLSGroup) evictOldEpochsLocked() {
	limit := g.maxRetainedEpochs
	if limit <= 0 {
		limit = MaxRetainedEpochs
	}
	var minRetained uint64
	if g.Epoch >= uint64(limit-1) {
		minRetained = g.Epoch - uint64(limit-1)
	}
	for ep, s := range g.epochSecrets {
		if ep < minRetained {
			if s != nil {
				for i := range s {
					s[i] = 0
				}
			}
			delete(g.epochSecrets, ep)
		}
	}
	if g.replay != nil && minRetained > 0 {
		g.replay.PruneEpochsBelow(minRetained)
	}
}

// SetMaxRetainedEpochs configures the forward-secret grace window (clamped to >= 1)
// and immediately zeroizes and evicts any stored epoch secrets older than the window.
func (g *PQMLSGroup) SetMaxRetainedEpochs(n int) {
	if n < 1 {
		n = 1
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.maxRetainedEpochs = n
	g.evictOldEpochsLocked()
}

// MaxRetainedEpochs returns the group's configured epoch-secret retention window.
func (g *PQMLSGroup) MaxRetainedEpochs() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.maxRetainedEpochs <= 0 {
		return MaxRetainedEpochs
	}
	return g.maxRetainedEpochs
}

// RetainedEpochCount returns how many epoch secrets are currently retained in memory.
func (g *PQMLSGroup) RetainedEpochCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.epochSecrets)
}

// Zeroize explicitly overwrites and deletes all retained epoch secrets in memory.
func (g *PQMLSGroup) Zeroize() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for ep, s := range g.epochSecrets {
		if s != nil {
			for i := range s {
				s[i] = 0
			}
		}
		delete(g.epochSecrets, ep)
	}
}

// CurrentEpoch returns the group's current epoch safely under lock.
func (g *PQMLSGroup) CurrentEpoch() uint64 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.Epoch
}

// MemberCount returns the current number of active members.
func (g *PQMLSGroup) MemberCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.Members)
}

// HasMember reports whether memberID is currently an active member of the group.
func (g *PQMLSGroup) HasMember(memberID string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	_, ok := g.Members[memberID]
	return ok
}

// IsActiveSelf reports whether this local member is still an active, non-revoked group member.
func (g *PQMLSGroup) IsActiveSelf() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.revoked {
		return false
	}
	_, ok := g.Members[g.SelfID]
	return ok
}

// LiveEpochIfActive atomically returns the group's current epoch and whether the local
// member is still active (not revoked).
func (g *PQMLSGroup) LiveEpochIfActive() (uint64, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.revoked {
		return g.Epoch, false
	}
	_, ok := g.Members[g.SelfID]
	return g.Epoch, ok
}

// MarkRevoked marks the local group handle as revoked (e.g. upon out-of-band eviction notice).
func (g *PQMLSGroup) MarkRevoked() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.revoked = true
	delete(g.Members, g.SelfID)
}

// ActiveEpochSFrameKey atomically verifies that the local member is still active and exports
// the RFC 9605 SFrame key & salt for the group's live current epoch.
func (g *PQMLSGroup) ActiveEpochSFrameKey(senderID string) (epoch uint64, key [32]byte, salt [12]byte, err error) {
	if senderID == "" {
		return 0, key, salt, errors.New("sframe: senderID must not be empty")
	}

	g.mu.RLock()
	if g.revoked {
		g.mu.RUnlock()
		return 0, key, salt, ErrMemberRevoked
	}
	if _, ok := g.Members[g.SelfID]; !ok {
		g.mu.RUnlock()
		return 0, key, salt, ErrMemberRevoked
	}
	epoch = g.Epoch
	secretPtr, ok := g.epochSecrets[epoch]
	groupID := g.GroupID
	var epochSecret [32]byte
	if ok && secretPtr != nil {
		epochSecret = *secretPtr
	}
	g.mu.RUnlock()

	if !ok || secretPtr == nil {
		return epoch, key, salt, fmt.Errorf("%w: sframe: no PQ-MLS epoch secret available for epoch %d", ErrEpochEvicted, epoch)
	}
	defer zeroBytes(epochSecret[:])

	key, salt = deriveSFrameKeySalt(epochSecret[:], groupID, epoch, senderID)
	return epoch, key, salt, nil
}

// ExportSFrameKey derives an RFC 9605 SFrame 32-byte AES-256-GCM key and 12-byte base salt
// bound cryptographically to (groupID, epoch, senderID).
func (g *PQMLSGroup) ExportSFrameKey(senderID string, epoch uint64) (key [32]byte, salt [12]byte, err error) {
	if senderID == "" {
		return key, salt, errors.New("sframe: senderID must not be empty")
	}

	g.mu.RLock()
	secretPtr, ok := g.epochSecrets[epoch]
	groupID := g.GroupID
	var epochSecret [32]byte
	if ok && secretPtr != nil {
		epochSecret = *secretPtr
	}
	g.mu.RUnlock()

	if !ok || secretPtr == nil {
		return key, salt, fmt.Errorf("%w: sframe: no PQ-MLS epoch secret available for epoch %d", ErrEpochEvicted, epoch)
	}
	defer zeroBytes(epochSecret[:])

	key, salt = deriveSFrameKeySalt(epochSecret[:], groupID, epoch, senderID)
	return key, salt, nil
}

func deriveSFrameKeySalt(epochSecret []byte, groupID string, epoch uint64, senderID string) (key [32]byte, salt [12]byte) {
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], epoch)

	saltHash := sha3.New256()
	saltHash.Write([]byte(pqMLSSFrameSecretCtx))
	saltHash.Write([]byte(groupID))
	saltHash.Write(epBuf[:])
	saltHash.Write([]byte(senderID))
	hkdfSalt := saltHash.Sum(nil)

	ctxInfo := fmt.Sprintf("%s|%s|%d|%s", pqMLSSFrameSecretCtx, groupID, epoch, senderID)
	sframeBase := hkdfSha3(epochSecret, hkdfSalt, ctxInfo, 32)
	defer zeroBytes(sframeBase)

	keyBytes := hkdfSha3(sframeBase, hkdfSalt, pqMLSSFrameKeyCtx+"|"+groupID+"|"+senderID, 32)
	saltBytes := hkdfSha3(sframeBase, hkdfSalt, pqMLSSFrameSaltCtx+"|"+groupID+"|"+senderID, 12)
	copy(key[:], keyBytes)
	copy(salt[:], saltBytes)
	zeroBytes(keyBytes)
	zeroBytes(saltBytes)
	return key, salt
}

// DecryptSFrame exports the epoch SFrame key and decrypts ciphertext with the group's
// thread-safe 1024-bit sliding anti-replay window keyed per (epoch, kid).
// Order enforced: replay window Check -> AEAD verify -> replay window Mark (only on auth success).
func (g *PQMLSGroup) DecryptSFrame(senderID string, epoch uint64, kid uint64, ctr uint64, metadata []byte, ciphertext []byte) ([]byte, error) {
	key, salt, err := g.ExportSFrameKey(senderID, epoch)
	if err != nil {
		return nil, err
	}
	defer func() {
		zeroBytes(key[:])
		zeroBytes(salt[:])
	}()

	g.mu.Lock()
	if g.replay == nil {
		g.replay = NewSFrameDecryptor()
	}
	dec := g.replay
	g.mu.Unlock()

	return dec.Decrypt(epoch, key, salt, kid, ctr, metadata, ciphertext)
}

// ============================================================================
// 1024-BIT SLIDING ANTI-REPLAY WINDOW FOR RFC 9605 SFRAME
// ============================================================================

// SFrameReplayWindow implements a thread-safe 1024-bit sliding anti-replay window
// ([16]uint64 bitmap + maxCounter + initialized).
// Bit position d (0 <= d < 1024) tracks counter (maxCounter - d).
type SFrameReplayWindow struct {
	mu          sync.Mutex
	bitmap      [16]uint64
	maxCounter  uint64
	initialized bool
}

// Check verifies whether counter is fresh (not already seen and not older than maxCounter - 1023)
// WITHOUT mutating window state. Call Check BEFORE AEAD verification so forged packets cannot
// advance maxCounter or poison the window.
func (w *SFrameReplayWindow) Check(counter uint64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.checkLocked(counter)
}

func (w *SFrameReplayWindow) checkLocked(counter uint64) error {
	if !w.initialized {
		return nil
	}
	if counter > w.maxCounter {
		return nil
	}
	delta := w.maxCounter - counter
	if delta >= SFrameReplayWindowSize {
		return ErrSFrameReplay
	}
	word := delta >> 6
	bit := delta & 63
	if (w.bitmap[word] & (uint64(1) << bit)) != 0 {
		return ErrSFrameReplay
	}
	return nil
}

// Mark records an authenticated counter in the 1024-bit sliding window.
// Call Mark ONLY AFTER AEAD decryption/authentication has succeeded.
// Re-checks freshness atomically under lock so concurrent duplicate deliveries fail closed.
func (w *SFrameReplayWindow) Mark(counter uint64) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.initialized {
		w.initialized = true
		w.maxCounter = counter
		for i := range w.bitmap {
			w.bitmap[i] = 0
		}
		w.bitmap[0] = 1
		return nil
	}

	if counter > w.maxCounter {
		shift := counter - w.maxCounter
		if shift >= SFrameReplayWindowSize {
			for i := range w.bitmap {
				w.bitmap[i] = 0
			}
		} else {
			wordShift := int(shift >> 6)
			bitShift := uint(shift & 63)
			for i := len(w.bitmap) - 1; i >= 0; i-- {
				if i < wordShift {
					w.bitmap[i] = 0
				} else if bitShift == 0 {
					w.bitmap[i] = w.bitmap[i-wordShift]
				} else {
					hi := w.bitmap[i-wordShift] << bitShift
					var lo uint64
					if i-wordShift-1 >= 0 {
						lo = w.bitmap[i-wordShift-1] >> (64 - bitShift)
					}
					w.bitmap[i] = hi | lo
				}
			}
		}
		w.maxCounter = counter
		w.bitmap[0] |= 1
		return nil
	}

	delta := w.maxCounter - counter
	if delta >= SFrameReplayWindowSize {
		return ErrSFrameReplay
	}
	word := delta >> 6
	bit := delta & 63
	mask := uint64(1) << bit
	if (w.bitmap[word] & mask) != 0 {
		return ErrSFrameReplay
	}
	w.bitmap[word] |= mask
	return nil
}

// State returns the current maxCounter and whether any counter has been authenticated.
func (w *SFrameReplayWindow) State() (maxCounter uint64, initialized bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.maxCounter, w.initialized
}

type sframeReplayKey struct {
	epoch uint64
	kid   uint64
}

// SFrameDecryptor maintains per-(epoch, senderKID) 1024-bit sliding anti-replay windows
// and enforces strict Check -> AEAD -> Mark decryption ordering.
type SFrameDecryptor struct {
	mu      sync.Mutex
	windows map[sframeReplayKey]*SFrameReplayWindow
}

// NewSFrameDecryptor allocates a thread-safe SFrame decryptor with 1024-bit sliding anti-replay.
func NewSFrameDecryptor() *SFrameDecryptor {
	return &SFrameDecryptor{
		windows: make(map[sframeReplayKey]*SFrameReplayWindow),
	}
}

// Check verifies freshness for (epoch, kid, ctr) WITHOUT allocating or mutating state.
func (d *SFrameDecryptor) Check(epoch, kid, ctr uint64) error {
	d.mu.Lock()
	win := d.windows[sframeReplayKey{epoch: epoch, kid: kid}]
	d.mu.Unlock()
	if win == nil {
		return nil
	}
	return win.Check(ctr)
}

const maxSFrameReplayWindows = 4096

// Mark records an authenticated counter for (epoch, kid, ctr), lazily creating the window.
func (d *SFrameDecryptor) Mark(epoch, kid, ctr uint64) error {
	k := sframeReplayKey{epoch: epoch, kid: kid}
	d.mu.Lock()
	if d.windows == nil {
		d.windows = make(map[sframeReplayKey]*SFrameReplayWindow)
	}
	win := d.windows[k]
	if win == nil {
		if len(d.windows) >= maxSFrameReplayWindows {
			// Evict strictly older epochs first; refuse unbounded new KIDs on the same epoch.
			evicted := false
			for ek := range d.windows {
				if ek.epoch < epoch {
					delete(d.windows, ek)
					evicted = true
					break
				}
			}
			if !evicted {
				d.mu.Unlock()
				return errors.New("sframe: replay window capacity exceeded for active epoch")
			}
		}
		win = &SFrameReplayWindow{}
		d.windows[k] = win
	}
	d.mu.Unlock()
	return win.Mark(ctr)
}

// Decrypt enforces:
//  1. Replay window Check BEFORE AEAD (rejects duplicates and counter + 1024 <= maxCounter).
//  2. SFrame AES-256-GCM AEAD authentication + decryption.
//  3. Replay window Mark ONLY AFTER AEAD authentication succeeds.
func (d *SFrameDecryptor) Decrypt(epoch uint64, key [32]byte, salt [12]byte, kid uint64, ctr uint64, metadata []byte, ciphertext []byte) ([]byte, error) {
	if err := d.Check(epoch, kid, ctr); err != nil {
		return nil, err
	}
	plain, err := SFrameDecrypt(key, salt, kid, ctr, metadata, ciphertext)
	if err != nil {
		return nil, err
	}
	if err := d.Mark(epoch, kid, ctr); err != nil {
		zeroBytes(plain)
		return nil, err
	}
	return plain, nil
}

// WindowState inspects the replay window state for (epoch, kid) without creating it.
func (d *SFrameDecryptor) WindowState(epoch, kid uint64) (maxCounter uint64, initialized bool) {
	d.mu.Lock()
	win := d.windows[sframeReplayKey{epoch: epoch, kid: kid}]
	d.mu.Unlock()
	if win == nil {
		return 0, false
	}
	return win.State()
}

// PruneEpochsBelow removes replay windows for epochs strictly older than minEpoch.
func (d *SFrameDecryptor) PruneEpochsBelow(minEpoch uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k := range d.windows {
		if k.epoch < minEpoch {
			delete(d.windows, k)
		}
	}
}

// SFrameEncrypt encrypts plaintext using RFC 9605 SFrame AES-256-GCM with:
//   - nonce = salt XOR bigEndian12(ctr)
//   - AAD = header(bigEndian64(kid) || bigEndian64(ctr)) || metadata
func SFrameEncrypt(key [32]byte, salt [12]byte, kid uint64, ctr uint64, metadata []byte, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("sframe: aes init: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("sframe: gcm init: %w", err)
	}
	nonce := sframeNonce(salt, ctr)
	aad := sframeAAD(kid, ctr, metadata)
	return aead.Seal(nil, nonce[:], plaintext, aad), nil
}

// SFrameDecrypt decrypts and authenticates an RFC 9605 SFrame AES-256-GCM ciphertext.
func SFrameDecrypt(key [32]byte, salt [12]byte, kid uint64, ctr uint64, metadata []byte, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("sframe: aes init: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("sframe: gcm init: %w", err)
	}
	if len(ciphertext) < aead.Overhead() {
		return nil, errors.New("sframe: ciphertext shorter than GCM tag")
	}
	nonce := sframeNonce(salt, ctr)
	aad := sframeAAD(kid, ctr, metadata)
	plain, err := aead.Open(nil, nonce[:], ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("sframe: authentication failed: %w", err)
	}
	return plain, nil
}

func sframeNonce(salt [12]byte, ctr uint64) [12]byte {
	var nonce [12]byte
	copy(nonce[:], salt[:])
	var ctrBytes [8]byte
	binary.BigEndian.PutUint64(ctrBytes[:], ctr)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= ctrBytes[i]
	}
	return nonce
}

func sframeAAD(kid uint64, ctr uint64, metadata []byte) []byte {
	aad := make([]byte, 16+len(metadata))
	binary.BigEndian.PutUint64(aad[0:8], kid)
	binary.BigEndian.PutUint64(aad[8:16], ctr)
	copy(aad[16:], metadata)
	return aad
}

func sortedMemberIDs(members map[string]PQMLSLeafPublic) []string {
	ids := make([]string, 0, len(members))
	for id := range members {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func computeMLSTreeHash(groupID string, members map[string]PQMLSLeafPublic) [32]byte {
	h := sha3.New256()
	h.Write([]byte("QVEIL-PQMLS-TREE-V2:"))
	writeHashStr(h, groupID)
	for _, id := range sortedMemberIDs(members) {
		pub := members[id]
		writeHashStr(h, id)
		writeHashLP(h, pub.X25519Pub)
		writeHashLP(h, pub.MLKEMPub)
		writeHashLP(h, pub.Ed25519Pub)
		writeHashLP(h, pub.MLDSAPub)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func advanceMLSTranscript(prev [32]byte, groupID string, epoch uint64, action, actorID, targetID string, treeHash [32]byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte("QVEIL-PQMLS-TRANSCRIPT-V1:"))
	h.Write(prev[:])
	h.Write([]byte(groupID))
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], epoch)
	h.Write(epBuf[:])
	h.Write([]byte(action))
	h.Write([]byte{0})
	h.Write([]byte(actorID))
	h.Write([]byte{0})
	h.Write([]byte(targetID))
	h.Write([]byte{0})
	h.Write(treeHash[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func deriveMLSEpochSecret(groupID string, epoch uint64, prevEpochSecret, commitSecret []byte, treeHash, transcriptHash [32]byte) [32]byte {
	ikm := make([]byte, 0, len(prevEpochSecret)+len(commitSecret))
	ikm = append(ikm, prevEpochSecret...)
	ikm = append(ikm, commitSecret...)
	defer zeroBytes(ikm)

	saltHash := sha3.New256()
	saltHash.Write([]byte(pqMLSEpochDomain))
	saltHash.Write(treeHash[:])
	saltHash.Write(transcriptHash[:])
	salt := saltHash.Sum(nil)

	info := fmt.Sprintf("%s|%s|%d", pqMLSEpochDomain, groupID, epoch)
	derived := hkdfSha3(ikm, salt, info, 32)
	var out [32]byte
	copy(out[:], derived)
	zeroBytes(derived)
	return out
}

func buildMLSShareAAD(groupID string, epoch uint64, memberID, purpose string, treeHash, transcriptHash [32]byte) []byte {
	h := sha3.New256()
	h.Write([]byte(pqMLSShareDomain))
	h.Write([]byte(purpose))
	h.Write([]byte{0})
	h.Write([]byte(groupID))
	h.Write([]byte{0})
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], epoch)
	h.Write(epBuf[:])
	h.Write([]byte(memberID))
	h.Write(treeHash[:])
	h.Write(transcriptHash[:])
	return h.Sum(nil)
}

func sealPQMLSShare(recipient PQMLSLeafPublic, secret []byte, aad []byte) (PQMLSEncryptedShare, error) {
	recipXPub, err := ecdh.X25519().NewPublicKey(recipient.X25519Pub)
	if err != nil {
		return PQMLSEncryptedShare{}, err
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return PQMLSEncryptedShare{}, err
	}
	xShared, err := ephPriv.ECDH(recipXPub)
	if err != nil {
		return PQMLSEncryptedShare{}, err
	}
	defer zeroBytes(xShared)

	var kemPub mlkem1024.PublicKey
	if err := kemPub.Unpack(recipient.MLKEMPub); err != nil {
		return PQMLSEncryptedShare{}, err
	}
	var encSeed [mlkem1024.EncapsulationSeedSize]byte
	if _, err := io.ReadFull(rand.Reader, encSeed[:]); err != nil {
		return PQMLSEncryptedShare{}, err
	}
	kemCt := make([]byte, mlkem1024.CiphertextSize)
	kemShared := make([]byte, mlkem1024.SharedKeySize)
	kemPub.EncapsulateTo(kemCt, kemShared, encSeed[:])
	zeroBytes(encSeed[:])
	defer zeroBytes(kemShared)

	ephPubBytes := append([]byte(nil), ephPriv.PublicKey().Bytes()...)
	wrapKey := deriveMLSShareWrapKey(xShared, kemShared, ephPubBytes, kemCt, aad)
	defer zeroBytes(wrapKey)

	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		return PQMLSEncryptedShare{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return PQMLSEncryptedShare{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return PQMLSEncryptedShare{}, err
	}
	ct := aead.Seal(nil, nonce, secret, aad)
	return PQMLSEncryptedShare{
		MemberID:   recipient.MemberID,
		EphX25519:  ephPubBytes,
		MLKEMCt:    kemCt,
		Nonce:      nonce,
		Ciphertext: ct,
	}, nil
}

func openPQMLSShare(recipient *PQMLSLeafKeyPair, share PQMLSEncryptedShare, aad []byte) ([]byte, error) {
	if len(share.EphX25519) != 32 {
		return nil, errors.New("pq-mls: invalid ephemeral X25519 length")
	}
	if len(share.MLKEMCt) != mlkem1024.CiphertextSize {
		return nil, errors.New("pq-mls: invalid ML-KEM-1024 ciphertext length")
	}
	ephPub, err := ecdh.X25519().NewPublicKey(share.EphX25519)
	if err != nil {
		return nil, err
	}
	xShared, err := recipient.X25519Priv.ECDH(ephPub)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(xShared)

	kemShared := make([]byte, mlkem1024.SharedKeySize)
	recipient.MLKEMPriv.DecapsulateTo(kemShared, share.MLKEMCt)
	defer zeroBytes(kemShared)

	wrapKey := deriveMLSShareWrapKey(xShared, kemShared, share.EphX25519, share.MLKEMCt, aad)
	defer zeroBytes(wrapKey)

	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(share.Nonce) != aead.NonceSize() {
		return nil, errors.New("pq-mls: invalid share nonce length")
	}
	return aead.Open(nil, share.Nonce, share.Ciphertext, aad)
}

func deriveMLSShareWrapKey(xShared, kemShared, ephPub, kemCt, aad []byte) []byte {
	ikm := make([]byte, 0, len(xShared)+len(kemShared))
	ikm = append(ikm, xShared...)
	ikm = append(ikm, kemShared...)
	defer zeroBytes(ikm)

	h := sha3.New256()
	h.Write([]byte(pqMLSShareDomain))
	h.Write(ephPub)
	h.Write(kemCt)
	h.Write(aad)
	salt := h.Sum(nil)

	return hkdfSha3(ikm, salt, pqMLSShareDomain+"|wrap", 32)
}
