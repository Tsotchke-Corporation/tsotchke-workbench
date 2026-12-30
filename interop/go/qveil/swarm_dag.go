package qveil

import (
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// ============================================================================
// PHASE 1 (TRACK C): Q-VEIL SWARM VERIFIED-STREAMING MERKLE DAG & MANIFESTS
//
// Content-addresses quantized AI weights, MoE experts, LoRA adapters, and
// public KV-packs in 16 KiB chunks using domain-separated BLAKE2b-256
// (CVE-2012-2459 hardened: 0x00 leaf, 0x01 internal pair, 0x02 odd-promote).
// Model manifests are authenticated with Triple-Family DualSign
// (Ed25519 + FIPS-205 SLH-DSA-SHA2-128f + FIPS-204 ML-DSA-87).
// ============================================================================

const (
	// SwarmChunkSize is the fixed verified-streaming leaf payload size (16 KiB).
	SwarmChunkSize = 16 * 1024

	ShardKindExpert       = "expert"
	ShardKindAttention    = "attention"
	ShardKindLoRA         = "lora"
	ShardKindPublicKVPack = "public_kv_pack"
)

// SwarmChunkProofStep is one sibling step along a domain-separated BLAKE2b-256 Merkle path.
type SwarmChunkProofStep struct {
	SiblingHex string `json:"sibling,omitempty"`
	IsLeft     bool   `json:"isLeft,omitempty"`
	OddAlone   bool   `json:"oddAlone,omitempty"`
}

// ChunkProof authenticates a single 16 KiB (or final shorter) chunk against a shard root.
type ChunkProof struct {
	ChunkIndex int                   `json:"chunkIndex"`
	ChunkCount int                   `json:"chunkCount"`
	ByteLength int64                 `json:"byteLength"`
	LeafHash   string                `json:"leafHash"`
	Steps      []SwarmChunkProofStep `json:"steps"`
}

// SwarmDAG holds the content-addressed BLAKE2b-256 binary Merkle tree for one shard.
type SwarmDAG struct {
	RootHex    string
	Root       [32]byte
	ByteLength int64
	ChunkSize  int
	ChunkCount int
	Leaves     [][32]byte
	levels     [][][32]byte
}

func hashSwarmLeaf(chunk []byte) [32]byte {
	h, err := blake2b.New256(nil)
	if err != nil {
		panic("blake2b.New256 failed: " + err.Error())
	}
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(chunk)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hashSwarmNode(left, right [32]byte) [32]byte {
	var buf [65]byte
	buf[0] = 0x01
	copy(buf[1:33], left[:])
	copy(buf[33:65], right[:])
	return blake2b.Sum256(buf[:])
}

func hashSwarmOdd(only [32]byte) [32]byte {
	var buf [33]byte
	buf[0] = 0x02
	copy(buf[1:33], only[:])
	return blake2b.Sum256(buf[:])
}

func decodeHex32(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != 64 {
		return out, fmt.Errorf("expected 64-hex digest, got length %d", len(s))
	}
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return out, errors.New("invalid 64-hex digest")
	}
	copy(out[:], raw)
	return out, nil
}

func expectedChunkCount(byteLength int64) (int, error) {
	if byteLength <= 0 {
		return 0, errors.New("shard byteLength must be positive")
	}
	chunks := (byteLength + int64(SwarmChunkSize) - 1) / int64(SwarmChunkSize)
	if chunks <= 0 || chunks > int64(int(^uint(0)>>1)) {
		return 0, errors.New("shard chunkCount overflow")
	}
	return int(chunks), nil
}

// BuildSwarmDAG chunks data into 16 KiB leaves and builds a CVE-2012-2459-hardened BLAKE2b-256 Merkle DAG.
func BuildSwarmDAG(data []byte) (*SwarmDAG, error) {
	if len(data) == 0 {
		return nil, errors.New("swarm DAG requires non-empty data")
	}
	chunkCount, err := expectedChunkCount(int64(len(data)))
	if err != nil {
		return nil, err
	}
	leaves := make([][32]byte, chunkCount)
	for i := 0; i < chunkCount; i++ {
		start := i * SwarmChunkSize
		end := start + SwarmChunkSize
		if end > len(data) {
			end = len(data)
		}
		leaves[i] = hashSwarmLeaf(data[start:end])
	}

	levels := [][][32]byte{leaves}
	cur := leaves
	for len(cur) > 1 {
		next := make([][32]byte, (len(cur)+1)/2)
		for i := 0; i < len(cur); i += 2 {
			if i+1 < len(cur) {
				next[i/2] = hashSwarmNode(cur[i], cur[i+1])
			} else {
				next[i/2] = hashSwarmOdd(cur[i])
			}
		}
		levels = append(levels, next)
		cur = next
	}

	root := cur[0]
	return &SwarmDAG{
		RootHex:    hex.EncodeToString(root[:]),
		Root:       root,
		ByteLength: int64(len(data)),
		ChunkSize:  SwarmChunkSize,
		ChunkCount: chunkCount,
		Leaves:     leaves,
		levels:     levels,
	}, nil
}

// ProveChunk returns the Merkle inclusion proof for chunk `index`.
func (d *SwarmDAG) ProveChunk(index int) (*ChunkProof, error) {
	if d == nil || len(d.levels) == 0 || d.ChunkCount == 0 {
		return nil, errors.New("empty swarm DAG")
	}
	if index < 0 || index >= d.ChunkCount {
		return nil, fmt.Errorf("chunk index %d out of range [0, %d)", index, d.ChunkCount)
	}
	steps := make([]SwarmChunkProofStep, 0, len(d.levels)-1)
	idx := index
	for lvl := 0; lvl < len(d.levels)-1; lvl++ {
		nodes := d.levels[lvl]
		if idx%2 == 0 {
			if idx+1 < len(nodes) {
				steps = append(steps, SwarmChunkProofStep{
					SiblingHex: hex.EncodeToString(nodes[idx+1][:]),
					IsLeft:     false,
				})
			} else {
				steps = append(steps, SwarmChunkProofStep{OddAlone: true})
			}
		} else {
			steps = append(steps, SwarmChunkProofStep{
				SiblingHex: hex.EncodeToString(nodes[idx-1][:]),
				IsLeft:     true,
			})
		}
		idx /= 2
	}
	return &ChunkProof{
		ChunkIndex: index,
		ChunkCount: d.ChunkCount,
		ByteLength: d.ByteLength,
		LeafHash:   hex.EncodeToString(d.Leaves[index][:]),
		Steps:      steps,
	}, nil
}

// VerifyChunk immediately verifies a single chunk and its proof against rootHex.
// Enforces exact tree geometry, leaf position, odd-promotion domain separation,
// and chunk byte length so forged indices or truncated chunks fail closed.
func VerifyChunk(rootHex string, chunkIndex int, chunkData []byte, proof *ChunkProof) bool {
	if proof == nil || chunkIndex < 0 || proof.ChunkIndex != chunkIndex || proof.ChunkCount <= 0 || chunkIndex >= proof.ChunkCount {
		return false
	}
	if len(chunkData) == 0 || len(chunkData) > SwarmChunkSize {
		return false
	}
	if proof.ByteLength <= 0 {
		return false
	}
	wantChunks, err := expectedChunkCount(proof.ByteLength)
	if err != nil || wantChunks != proof.ChunkCount {
		return false
	}
	if chunkIndex < proof.ChunkCount-1 {
		if len(chunkData) != SwarmChunkSize {
			return false
		}
	} else {
		wantLast := proof.ByteLength - int64(proof.ChunkCount-1)*int64(SwarmChunkSize)
		if int64(len(chunkData)) != wantLast {
			return false
		}
	}

	expectedRoot, err := decodeHex32(rootHex)
	if err != nil {
		return false
	}

	cur := hashSwarmLeaf(chunkData)
	if proof.LeafHash != "" {
		wantLeaf, err := decodeHex32(proof.LeafHash)
		if err != nil || subtle.ConstantTimeCompare(cur[:], wantLeaf[:]) != 1 {
			return false
		}
	}

	idx := chunkIndex
	levelLen := proof.ChunkCount
	for _, step := range proof.Steps {
		if levelLen <= 1 {
			return false
		}
		if idx%2 == 0 {
			if idx+1 < levelLen {
				if step.OddAlone || step.IsLeft {
					return false
				}
				sib, err := decodeHex32(step.SiblingHex)
				if err != nil {
					return false
				}
				cur = hashSwarmNode(cur, sib)
			} else {
				if !step.OddAlone || step.IsLeft || step.SiblingHex != "" {
					return false
				}
				cur = hashSwarmOdd(cur)
			}
		} else {
			if step.OddAlone || !step.IsLeft {
				return false
			}
			sib, err := decodeHex32(step.SiblingHex)
			if err != nil {
				return false
			}
			cur = hashSwarmNode(sib, cur)
		}
		idx /= 2
		levelLen = (levelLen + 1) / 2
	}
	if levelLen != 1 || idx != 0 {
		return false
	}
	return subtle.ConstantTimeCompare(cur[:], expectedRoot[:]) == 1
}

// SwarmShardDescriptor pins one content-addressed shard so forks/LoRAs deduplicate identical shards.
type SwarmShardDescriptor struct {
	ShardID    string `json:"shardId"`
	Kind       string `json:"kind"` // "expert" | "attention" | "lora" | "public_kv_pack"
	RootHex    string `json:"rootHex"`
	ByteLength int64  `json:"byteLength"`
	ChunkCount int    `json:"chunkCount"`
}

// SignedModelManifest is a Triple-Family (Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87)
// signed manifest pinning model metadata and content-addressed shard roots.
type SignedModelManifest struct {
	ModelID       string                 `json:"modelId"`
	QuantCodec    string                 `json:"quantCodec"`
	TokenizerHash string                 `json:"tokenizerHash"`
	Shards        []SwarmShardDescriptor `json:"shards"`
	IssuedAtUnix  int64                  `json:"issuedAtUnix"`
	PublisherPub  PublicIdentity         `json:"publisherPub"`
	Sigs          DualSig                `json:"sigs"`
}

func isValidShardKind(kind string) bool {
	switch kind {
	case ShardKindExpert, ShardKindAttention, ShardKindLoRA, ShardKindPublicKVPack:
		return true
	default:
		return false
	}
}

func validateShardDescriptor(s SwarmShardDescriptor) error {
	if s.ShardID == "" {
		return errors.New("shardId is required")
	}
	if !isValidShardKind(s.Kind) {
		return fmt.Errorf("invalid shard kind %q", s.Kind)
	}
	if _, err := decodeHex32(s.RootHex); err != nil {
		return fmt.Errorf("shard %q invalid rootHex: %w", s.ShardID, err)
	}
	wantChunks, err := expectedChunkCount(s.ByteLength)
	if err != nil {
		return fmt.Errorf("shard %q invalid byteLength: %w", s.ShardID, err)
	}
	if s.ChunkCount != wantChunks {
		return fmt.Errorf("shard %q chunkCount %d != expected %d", s.ShardID, s.ChunkCount, wantChunks)
	}
	return nil
}

func validateModelManifestFields(m *SignedModelManifest) error {
	if m == nil {
		return errors.New("manifest is nil")
	}
	if m.ModelID == "" || m.QuantCodec == "" || m.TokenizerHash == "" {
		return errors.New("modelId, quantCodec, and tokenizerHash are required")
	}
	if m.IssuedAtUnix <= 0 {
		return errors.New("issuedAtUnix must be positive")
	}
	if len(m.Shards) == 0 {
		return errors.New("manifest must contain at least one shard")
	}
	for _, s := range m.Shards {
		if err := validateShardDescriptor(s); err != nil {
			return err
		}
	}
	return nil
}

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

func modelManifestDigest(m *SignedModelManifest) []byte {
	h := sha3.New256()
	_, _ = h.Write([]byte("qveil-swarm-manifest-v1\x00"))
	writeLenPrefixed(h, m.ModelID)
	writeLenPrefixed(h, m.QuantCodec)
	writeLenPrefixed(h, m.TokenizerHash)
	writeLenPrefixed(h, m.PublisherPub.IDHex)
	var numBuf [8]byte
	binary.BigEndian.PutUint64(numBuf[:], uint64(m.IssuedAtUnix))
	_, _ = h.Write(numBuf[:])
	var countBuf [4]byte
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(m.Shards)))
	_, _ = h.Write(countBuf[:])
	for _, s := range m.Shards {
		writeLenPrefixed(h, s.ShardID)
		writeLenPrefixed(h, s.Kind)
		writeLenPrefixed(h, strings.ToLower(s.RootHex))
		binary.BigEndian.PutUint64(numBuf[:], uint64(s.ByteLength))
		_, _ = h.Write(numBuf[:])
		binary.BigEndian.PutUint32(countBuf[:], uint32(s.ChunkCount))
		_, _ = h.Write(countBuf[:])
	}
	return h.Sum(nil)
}

// SignModelManifest returns a signed copy of m authenticated with id's Triple-Family keys.
func SignModelManifest(id *ScopedIdentity, m *SignedModelManifest) (*SignedModelManifest, error) {
	if id == nil {
		return nil, errors.New("publisher identity is required")
	}
	if err := validateModelManifestFields(m); err != nil {
		return nil, err
	}
	shards := make([]SwarmShardDescriptor, len(m.Shards))
	for i, s := range m.Shards {
		s.RootHex = strings.ToLower(s.RootHex)
		shards[i] = s
	}
	out := &SignedModelManifest{
		ModelID:       m.ModelID,
		QuantCodec:    m.QuantCodec,
		TokenizerHash: m.TokenizerHash,
		Shards:        shards,
		IssuedAtUnix:  m.IssuedAtUnix,
		PublisherPub:  id.Public(),
	}
	out.Sigs = id.DualSign(modelManifestDigest(out))
	return out, nil
}

// VerifyModelManifest verifies manifest structure, publisher pin binding, and Triple-Family signature.
func VerifyModelManifest(m *SignedModelManifest, pinnedPublisherIDHex string) error {
	if err := validateModelManifestFields(m); err != nil {
		return fmt.Errorf("FAIL-CLOSED: invalid model manifest: %w", err)
	}
	pin := strings.ToLower(pinnedPublisherIDHex)
	if len(pin) != 64 {
		return errors.New("FAIL-CLOSED: pinnedPublisherIDHex must be 64 hex characters")
	}
	if err := m.PublisherPub.Validate(); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(m.PublisherPub.IDHex)), []byte(pin)) != 1 {
		return errors.New("FAIL-CLOSED: manifest publisher IDHex does not match pinned publisher")
	}
	if err := DualVerify(m.PublisherPub, modelManifestDigest(m), m.Sigs); err != nil {
		return fmt.Errorf("FAIL-CLOSED: manifest triple-family signature invalid: %w", err)
	}
	return nil
}
