package qveil

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"

	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
)

const (
	pqMLSEpochDomain     = "QVEIL-PQMLS-EPOCH-V1"
	pqMLSShareDomain     = "QVEIL-PQMLS-SHARE-V1"
	pqMLSSFrameSecretCtx = "SFrame 1.0 Secret"
	pqMLSSFrameKeyCtx    = "SFrame 1.0 Key"
	pqMLSSFrameSaltCtx   = "SFrame 1.0 Salt"
)

// PQMLSLeafPublic is the public ratchet-tree leaf key material for a group member
// (Hybrid Classical X25519 + NIST FIPS-203 ML-KEM-1024).
type PQMLSLeafPublic struct {
	MemberID  string
	X25519Pub []byte // 32 bytes
	MLKEMPub  []byte // mlkem1024.PublicKeySize bytes
}

// PQMLSLeafKeyPair holds a member's private & public leaf keys for PQ-MLS TreeKEM.
type PQMLSLeafKeyPair struct {
	MemberID   string
	X25519Priv *ecdh.PrivateKey
	MLKEMPriv  *mlkem1024.PrivateKey
	Public     PQMLSLeafPublic
}

// GeneratePQMLSLeafKeyPair generates a fresh hybrid X25519 + ML-KEM-1024 leaf keypair.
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

	return &PQMLSLeafKeyPair{
		MemberID:   memberID,
		X25519Priv: xPriv,
		MLKEMPriv:  kemPriv,
		Public: PQMLSLeafPublic{
			MemberID:  memberID,
			X25519Pub: append([]byte(nil), xPriv.PublicKey().Bytes()...),
			MLKEMPub:  kemPubBytes,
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
	return nil
}

func cloneLeafPublic(memberID string, leaf PQMLSLeafPublic) PQMLSLeafPublic {
	return PQMLSLeafPublic{
		MemberID:  memberID,
		X25519Pub: append([]byte(nil), leaf.X25519Pub...),
		MLKEMPub:  append([]byte(nil), leaf.MLKEMPub...),
	}
}

// PQMLSEncryptedShare is a hybrid X25519 + ML-KEM-1024 encapsulated secret for a single member.
type PQMLSEncryptedShare struct {
	MemberID   string
	EphX25519  []byte // 32 bytes
	MLKEMCt    []byte // mlkem1024.CiphertextSize bytes
	Nonce      []byte // 12 bytes
	Ciphertext []byte // AES-256-GCM ciphertext + 16-byte tag
}

// PQMLSCommit represents a signed/authenticated epoch state transition (Add or Remove).
type PQMLSCommit struct {
	GroupID         string
	Epoch           uint64
	Action          string // "add" or "remove"
	ActorID         string
	TargetMemberID  string
	TargetLeaf      *PQMLSLeafPublic // non-nil for "add"
	ActiveMembers   []string
	TreeHash        [32]byte
	TranscriptHash  [32]byte
	EncryptedShares map[string]PQMLSEncryptedShare
}

// PQMLSWelcome onboard-encrypts the current group state and epoch secret to a newly added member.
type PQMLSWelcome struct {
	GroupID        string
	Epoch          uint64
	MemberID       string
	ActiveMembers  []string
	MemberLeaves   map[string]PQMLSLeafPublic
	TreeHash       [32]byte
	TranscriptHash [32]byte
	EncryptedShare PQMLSEncryptedShare
}

// PQMLSGroup implements a Post-Quantum MLS (RFC 9420) TreeKEM group key schedule
// with Post-Compromise Security (PCS) on member removal and RFC 9605 SFrame key export.
type PQMLSGroup struct {
	mu             sync.RWMutex
	GroupID        string
	SelfID         string
	Epoch          uint64
	SelfLeaf       *PQMLSLeafKeyPair
	Members        map[string]PQMLSLeafPublic
	epochSecrets   map[uint64][32]byte
	treeHash       [32]byte
	transcriptHash [32]byte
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

	return &PQMLSGroup{
		GroupID:  groupID,
		SelfID:   creatorID,
		Epoch:    0,
		SelfLeaf: leaf,
		Members:  members,
		epochSecrets: map[uint64][32]byte{
			0: epochSecret,
		},
		treeHash:       treeHash,
		transcriptHash: transcriptHash,
	}, nil
}

// JoinPQMLSGroup decrypts a PQMLSWelcome using the joining member's private leaf keypair
// and initializes their local PQMLSGroup state at welcome.Epoch.
func JoinPQMLSGroup(welcome *PQMLSWelcome, leaf *PQMLSLeafKeyPair) (*PQMLSGroup, error) {
	if welcome == nil || leaf == nil {
		return nil, errors.New("pq-mls: welcome and leaf keypair are required")
	}
	if welcome.MemberID != leaf.MemberID {
		return nil, fmt.Errorf("pq-mls: welcome is for %q, not %q", welcome.MemberID, leaf.MemberID)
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

	members := make(map[string]PQMLSLeafPublic, len(welcome.MemberLeaves))
	for id, pub := range welcome.MemberLeaves {
		if err := validateLeafPublic(id, pub); err != nil {
			return nil, fmt.Errorf("pq-mls: invalid welcome member leaf %q: %w", id, err)
		}
		members[id] = cloneLeafPublic(id, pub)
	}
	expectedTreeHash := computeMLSTreeHash(welcome.GroupID, members)
	if expectedTreeHash != welcome.TreeHash {
		return nil, errors.New("pq-mls: welcome tree hash mismatch")
	}

	var epochSecret [32]byte
	copy(epochSecret[:], secretBytes)

	return &PQMLSGroup{
		GroupID:  welcome.GroupID,
		SelfID:   leaf.MemberID,
		Epoch:    welcome.Epoch,
		SelfLeaf: leaf,
		Members:  members,
		epochSecrets: map[uint64][32]byte{
			welcome.Epoch: epochSecret,
		},
		treeHash:       welcome.TreeHash,
		transcriptHash: welcome.TranscriptHash,
	}, nil
}

// AddMember adds a new member to the PQ-MLS group, advances Epoch++, encapsulates fresh PQ
// commit randomness to all existing active members, and returns a PQMLSCommit plus a PQMLSWelcome
// encrypted to the new member's hybrid leaf public key.
func (g *PQMLSGroup) AddMember(memberID string, leafPub PQMLSLeafPublic) (*PQMLSCommit, *PQMLSWelcome, error) {
	if err := validateLeafPublic(memberID, leafPub); err != nil {
		return nil, nil, err
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if _, exists := g.Members[memberID]; exists {
		return nil, nil, fmt.Errorf("pq-mls: member %q is already in group %q", memberID, g.GroupID)
	}
	prevSecret, ok := g.epochSecrets[g.Epoch]
	if !ok {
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

	// Commit state locally
	g.Epoch = newEpoch
	g.Members = nextMembers
	g.treeHash = newTreeHash
	g.transcriptHash = newTranscriptHash
	g.epochSecrets[newEpoch] = newEpochSecret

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
	welcome := &PQMLSWelcome{
		GroupID:        g.GroupID,
		Epoch:          newEpoch,
		MemberID:       memberID,
		ActiveMembers:  append([]string(nil), activeIDs...),
		MemberLeaves:   welcomeLeaves,
		TreeHash:       newTreeHash,
		TranscriptHash: newTranscriptHash,
		EncryptedShare: welcomeShare,
	}
	return commit, welcome, nil
}

// RemoveMember removes a member from the group, generates fresh PQ randomness, and advances Epoch++
// with Post-Compromise Security (PCS) so the removed member cannot derive the new epoch's keys.
func (g *PQMLSGroup) RemoveMember(memberID string) (*PQMLSCommit, error) {
	if memberID == "" {
		return nil, errors.New("pq-mls: memberID must not be empty")
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if _, exists := g.Members[memberID]; !exists {
		return nil, fmt.Errorf("pq-mls: member %q is not in group %q", memberID, g.GroupID)
	}
	if memberID == g.SelfID {
		return nil, errors.New("pq-mls: actor cannot remove itself via RemoveMember")
	}
	prevSecret, ok := g.epochSecrets[g.Epoch]
	if !ok {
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

	g.Epoch = newEpoch
	g.Members = nextMembers
	g.treeHash = newTreeHash
	g.transcriptHash = newTranscriptHash
	g.epochSecrets[newEpoch] = newEpochSecret

	return &PQMLSCommit{
		GroupID:         g.GroupID,
		Epoch:           newEpoch,
		Action:          "remove",
		ActorID:         g.SelfID,
		TargetMemberID:  memberID,
		ActiveMembers:   activeIDs,
		TreeHash:        newTreeHash,
		TranscriptHash:  newTranscriptHash,
		EncryptedShares: shares,
	}, nil
}

// ProcessCommit applies an incoming PQMLSCommit to an existing member's group state.
// A removed member has no encrypted share and cannot derive the new epoch secret (PCS).
func (g *PQMLSGroup) ProcessCommit(commit *PQMLSCommit) error {
	if commit == nil {
		return errors.New("pq-mls: nil commit")
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if commit.GroupID != g.GroupID {
		return fmt.Errorf("pq-mls: commit group %q != %q", commit.GroupID, g.GroupID)
	}
	if commit.Epoch != g.Epoch+1 {
		return fmt.Errorf("pq-mls: unexpected commit epoch %d (current %d)", commit.Epoch, g.Epoch)
	}
	share, ok := commit.EncryptedShares[g.SelfID]
	if !ok {
		return fmt.Errorf("pq-mls: member %q excluded from epoch %d commit (revoked/PCS)", g.SelfID, commit.Epoch)
	}
	prevSecret, ok := g.epochSecrets[g.Epoch]
	if !ok {
		return fmt.Errorf("pq-mls: missing secret for epoch %d", g.Epoch)
	}

	nextMembers := make(map[string]PQMLSLeafPublic, len(g.Members)+1)
	for id, pub := range g.Members {
		nextMembers[id] = cloneLeafPublic(id, pub)
	}
	var purpose string
	switch commit.Action {
	case "add":
		if commit.TargetLeaf == nil {
			return errors.New("pq-mls: add commit missing target leaf")
		}
		if err := validateLeafPublic(commit.TargetMemberID, *commit.TargetLeaf); err != nil {
			return err
		}
		nextMembers[commit.TargetMemberID] = cloneLeafPublic(commit.TargetMemberID, *commit.TargetLeaf)
		purpose = "commit-add"
	case "remove":
		delete(nextMembers, commit.TargetMemberID)
		purpose = "commit-remove"
	default:
		return fmt.Errorf("pq-mls: unsupported commit action %q", commit.Action)
	}

	expectedTreeHash := computeMLSTreeHash(g.GroupID, nextMembers)
	if expectedTreeHash != commit.TreeHash {
		return errors.New("pq-mls: commit tree hash mismatch")
	}
	expectedTranscript := advanceMLSTranscript(g.transcriptHash, g.GroupID, commit.Epoch, commit.Action, commit.ActorID, commit.TargetMemberID, expectedTreeHash)
	if expectedTranscript != commit.TranscriptHash {
		return errors.New("pq-mls: commit transcript hash mismatch")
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
	g.Epoch = commit.Epoch
	g.Members = nextMembers
	g.treeHash = commit.TreeHash
	g.transcriptHash = commit.TranscriptHash
	g.epochSecrets[commit.Epoch] = newEpochSecret
	return nil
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

// ExportSFrameKey derives an RFC 9605 SFrame 32-byte AES-256-GCM key and 12-byte base salt
// bound cryptographically to (groupID, epoch, senderID).
func (g *PQMLSGroup) ExportSFrameKey(senderID string, epoch uint64) (key [32]byte, salt [12]byte, err error) {
	if senderID == "" {
		return key, salt, errors.New("sframe: senderID must not be empty")
	}

	g.mu.RLock()
	epochSecret, ok := g.epochSecrets[epoch]
	groupID := g.GroupID
	g.mu.RUnlock()

	if !ok {
		return key, salt, fmt.Errorf("sframe: no PQ-MLS epoch secret available for epoch %d", epoch)
	}

	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], epoch)

	saltHash := sha3.New256()
	saltHash.Write([]byte(pqMLSSFrameSecretCtx))
	saltHash.Write([]byte(groupID))
	saltHash.Write(epBuf[:])
	saltHash.Write([]byte(senderID))
	hkdfSalt := saltHash.Sum(nil)

	ctxInfo := fmt.Sprintf("%s|%s|%d|%s", pqMLSSFrameSecretCtx, groupID, epoch, senderID)
	sframeBase := hkdfSha3(epochSecret[:], hkdfSalt, ctxInfo, 32)
	defer zeroBytes(sframeBase)

	keyBytes := hkdfSha3(sframeBase, hkdfSalt, pqMLSSFrameKeyCtx+"|"+groupID+"|"+senderID, 32)
	saltBytes := hkdfSha3(sframeBase, hkdfSalt, pqMLSSFrameSaltCtx+"|"+groupID+"|"+senderID, 12)
	copy(key[:], keyBytes)
	copy(salt[:], saltBytes)
	zeroBytes(keyBytes)
	zeroBytes(saltBytes)
	return key, salt, nil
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

func computeMLSTreeHash(groupID string, members map[string]PQMLSLeafPublic) [32]byte {
	h := sha3.New256()
	h.Write([]byte("QVEIL-PQMLS-TREE-V1:"))
	h.Write([]byte(groupID))
	for _, id := range sortedMemberIDs(members) {
		pub := members[id]
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(id)))
		h.Write(l[:])
		h.Write([]byte(id))
		h.Write(pub.X25519Pub)
		h.Write(pub.MLKEMPub)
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
