package qveil

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// WAVE 113B: QVEIL-UFT v2 + PQ-MLS + AI WEIGHT MERKLE-DAG (0x04) MESH SERVICE
//
// Wires PQMLSGroup (RFC 9420 hybrid X25519 + ML-KEM-1024 TreeKEM + RFC 9605
// SFrame), BlindMeshRelay (zero-knowledge 1:N SVC fan-out), and SwarmDAG
// (16 KiB domain-separated BLAKE2b-256 Merkle DAG + Triple-Family signed
// manifests) into a single concurrent-safe UFTMeshNode.
// ============================================================================

const (
	// MaxWeightLeafMetaBytes bounds the JSON metadata prefix inside an SFrame weight leaf.
	MaxWeightLeafMetaBytes = 64 * 1024
)

// UFTWeightLeafMeta is the authenticated metadata header inside each SFrame-encrypted
// UFTv2ClassAIWeightDAG (0x04) Merkle leaf payload.
type UFTWeightLeafMeta struct {
	ModelID    string     `json:"modelId"`
	ShardID    string     `json:"shardId"`
	RootHex    string     `json:"rootHex"`
	ChunkIndex int        `json:"chunkIndex"`
	ChunkCount int        `json:"chunkCount"`
	ByteLength int64      `json:"byteLength"`
	Proof      ChunkProof `json:"proof"`
}

// UFTWeightPublishResult summarizes a completed AI weight Merkle-DAG broadcast over BlindMeshRelay.
type UFTWeightPublishResult struct {
	ModelID         string
	ShardID         string
	Epoch           uint64
	RootHex         string
	SHA256Hex       string
	ByteLength      int64
	ChunksSent      int
	FramesDelivered int
	FramesPruned    int
	DAG             *SwarmDAG
	Manifest        *SignedModelManifest
}

// MarshalUFTWeightLeaf encodes a UFTWeightLeafMeta and raw 16 KiB chunk data into
// a compact binary envelope: [uint32 big-endian metaLen][metaJSON][chunkData].
func MarshalUFTWeightLeaf(meta UFTWeightLeafMeta, chunkData []byte) ([]byte, error) {
	if len(chunkData) == 0 || len(chunkData) > SwarmChunkSize {
		return nil, fmt.Errorf("uft-mesh: invalid weight chunk length %d", len(chunkData))
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("uft-mesh: marshal weight leaf meta: %w", err)
	}
	if len(metaBytes) > MaxWeightLeafMetaBytes {
		return nil, fmt.Errorf("uft-mesh: weight leaf meta length %d exceeds max %d", len(metaBytes), MaxWeightLeafMetaBytes)
	}
	out := make([]byte, 4+len(metaBytes)+len(chunkData))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(metaBytes)))
	copy(out[4:4+len(metaBytes)], metaBytes)
	copy(out[4+len(metaBytes):], chunkData)
	return out, nil
}

// UnmarshalUFTWeightLeaf decodes the binary leaf envelope produced by MarshalUFTWeightLeaf.
func UnmarshalUFTWeightLeaf(raw []byte) (UFTWeightLeafMeta, []byte, error) {
	if len(raw) < 5 {
		return UFTWeightLeafMeta{}, nil, fmt.Errorf("uft-mesh: truncated weight leaf (%d bytes)", len(raw))
	}
	metaLen := int(binary.BigEndian.Uint32(raw[0:4]))
	if metaLen <= 0 || metaLen > MaxWeightLeafMetaBytes || 4+metaLen >= len(raw) {
		return UFTWeightLeafMeta{}, nil, fmt.Errorf("uft-mesh: invalid weight leaf meta length %d (total %d)", metaLen, len(raw))
	}
	var meta UFTWeightLeafMeta
	if err := json.Unmarshal(raw[4:4+metaLen], &meta); err != nil {
		return UFTWeightLeafMeta{}, nil, fmt.Errorf("uft-mesh: unmarshal weight leaf meta: %w", err)
	}
	chunkData := make([]byte, len(raw)-(4+metaLen))
	copy(chunkData, raw[4+metaLen:])
	return meta, chunkData, nil
}

// UFTWeightReassembler verifies every incoming 16 KiB BLAKE2b Merkle-DAG leaf against
// an expected signed Merkle root and reassembles the exact weight tensor fail-closed.
type UFTWeightReassembler struct {
	mu         sync.Mutex
	shardID    string
	rootHex    string
	byteLength int64
	chunkCount int
	chunks     [][]byte
	received   int
}

// NewUFTWeightReassembler verifies manifest against pinnedPublisherIDHex (Triple-Family DualVerify)
// and initializes a fail-closed Merkle leaf reassembler for shardID.
func NewUFTWeightReassembler(manifest *SignedModelManifest, pinnedPublisherIDHex string, shardID string) (*UFTWeightReassembler, error) {
	if err := VerifyModelManifest(manifest, pinnedPublisherIDHex); err != nil {
		return nil, err
	}
	for _, s := range manifest.Shards {
		if s.ShardID == shardID {
			return NewUFTWeightReassemblerFromRoot(s.ShardID, s.RootHex, s.ByteLength, s.ChunkCount)
		}
	}
	return nil, fmt.Errorf("FAIL-CLOSED: shard %q not found in signed manifest %q", shardID, manifest.ModelID)
}

// NewUFTWeightReassemblerFromRoot initializes a fail-closed Merkle leaf reassembler pinned to rootHex.
func NewUFTWeightReassemblerFromRoot(shardID, rootHex string, byteLength int64, chunkCount int) (*UFTWeightReassembler, error) {
	if shardID == "" {
		return nil, errors.New("FAIL-CLOSED: shardID is required")
	}
	if _, err := decodeHex32(rootHex); err != nil {
		return nil, fmt.Errorf("FAIL-CLOSED: invalid expected rootHex: %w", err)
	}
	wantChunks, err := expectedChunkCount(byteLength)
	if err != nil {
		return nil, fmt.Errorf("FAIL-CLOSED: invalid byteLength: %w", err)
	}
	if chunkCount != wantChunks {
		return nil, fmt.Errorf("FAIL-CLOSED: chunkCount %d != expected %d", chunkCount, wantChunks)
	}
	return &UFTWeightReassembler{
		shardID:    shardID,
		rootHex:    strings.ToLower(rootHex),
		byteLength: byteLength,
		chunkCount: chunkCount,
		chunks:     make([][]byte, chunkCount),
	}, nil
}

// RootHex returns the pinned 64-hex BLAKE2b-256 Merkle root.
func (r *UFTWeightReassembler) RootHex() string {
	return r.rootHex
}

// IngestLeaf verifies a single decrypted leaf's BLAKE2b Merkle proof against the pinned root.
// Any 1-bit tamper in the leaf data, proof, or metadata is rejected fail-closed.
func (r *UFTWeightReassembler) IngestLeaf(meta UFTWeightLeafMeta, chunkData []byte) (complete bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if meta.ShardID != r.shardID {
		return false, fmt.Errorf("FAIL-CLOSED: leaf shardId %q != expected %q", meta.ShardID, r.shardID)
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(meta.RootHex)), []byte(r.rootHex)) != 1 {
		return false, fmt.Errorf("FAIL-CLOSED: leaf rootHex %q != pinned root %q", meta.RootHex, r.rootHex)
	}
	if meta.ByteLength != r.byteLength || meta.ChunkCount != r.chunkCount {
		return false, fmt.Errorf("FAIL-CLOSED: leaf geometry (%d bytes, %d chunks) != expected (%d bytes, %d chunks)",
			meta.ByteLength, meta.ChunkCount, r.byteLength, r.chunkCount)
	}
	if meta.ChunkIndex < 0 || meta.ChunkIndex >= r.chunkCount {
		return false, fmt.Errorf("FAIL-CLOSED: leaf chunkIndex %d out of range [0, %d)", meta.ChunkIndex, r.chunkCount)
	}
	if !VerifyChunk(r.rootHex, meta.ChunkIndex, chunkData, &meta.Proof) {
		return false, fmt.Errorf("FAIL-CLOSED: BLAKE2b Merkle verification failed for shard %q chunk %d", r.shardID, meta.ChunkIndex)
	}

	if existing := r.chunks[meta.ChunkIndex]; existing != nil {
		if subtle.ConstantTimeCompare(existing, chunkData) != 1 {
			return false, fmt.Errorf("FAIL-CLOSED: conflicting duplicate chunk %d for shard %q", meta.ChunkIndex, r.shardID)
		}
		return r.received == r.chunkCount, nil
	}

	r.chunks[meta.ChunkIndex] = append([]byte(nil), chunkData...)
	r.received++
	return r.received == r.chunkCount, nil
}

// ReceivedCount returns how many unique verified chunks have been ingested so far.
func (r *UFTWeightReassembler) ReceivedCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.received
}

// Assemble returns the exact reassembled weight blob once all Merkle-verified chunks have arrived.
func (r *UFTWeightReassembler) Assemble() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.received != r.chunkCount {
		return nil, fmt.Errorf("FAIL-CLOSED: incomplete shard %q: %d/%d verified chunks", r.shardID, r.received, r.chunkCount)
	}
	out := make([]byte, 0, r.byteLength)
	for i, c := range r.chunks {
		if c == nil {
			return nil, fmt.Errorf("FAIL-CLOSED: missing chunk %d in shard %q", i, r.shardID)
		}
		out = append(out, c...)
	}
	if int64(len(out)) != r.byteLength {
		return nil, fmt.Errorf("FAIL-CLOSED: assembled length %d != expected %d", len(out), r.byteLength)
	}
	return out, nil
}

// UFTMeshNode combines a PQMLSGroup, a BlindMeshRelay, and SwarmDAG verified streaming
// so a node can publish/receive simultaneous 1:N encrypted video (0x01) and AI weight
// Merkle-DAG shards (0x04) over the same BlindMeshRelay.
type UFTMeshNode struct {
	mu                    sync.RWMutex
	NodeID                string
	SenderKID             uint32
	Group                 *PQMLSGroup
	Relay                 *BlindMeshRelay
	PublisherID           *ScopedIdentity
	seq                   atomic.Uint64
	senderMap             map[uint32]string
	subCh                 <-chan []byte
	subscribed            bool
	replay                *SFrameDecryptor
	beforeWeightChunkHook func(chunkIndex int) // optional internal test hook for mid-upload epoch rotation/revocation tests
}

// NewUFTMeshNode constructs a UFTMeshNode bound to an existing PQMLSGroup and BlindMeshRelay.
// publisherID is optional and only required if this node signs SignedModelManifests.
func NewUFTMeshNode(nodeID string, senderKID uint32, group *PQMLSGroup, relay *BlindMeshRelay, publisherID *ScopedIdentity) (*UFTMeshNode, error) {
	if nodeID == "" {
		return nil, errors.New("uft-mesh: nodeID is required")
	}
	if group == nil {
		return nil, errors.New("uft-mesh: PQMLSGroup is required")
	}
	if relay == nil {
		return nil, errors.New("uft-mesh: BlindMeshRelay is required")
	}
	return &UFTMeshNode{
		NodeID:      nodeID,
		SenderKID:   senderKID,
		Group:       group,
		Relay:       relay,
		PublisherID: publisherID,
		senderMap: map[uint32]string{
			senderKID: nodeID,
		},
		replay: NewSFrameDecryptor(),
	}, nil
}

func (n *UFTMeshNode) replayDecryptor() *SFrameDecryptor {
	n.mu.RLock()
	dec := n.replay
	n.mu.RUnlock()
	if dec != nil {
		return dec
	}
	n.mu.Lock()
	if n.replay == nil {
		n.replay = NewSFrameDecryptor()
	}
	dec = n.replay
	n.mu.Unlock()
	return dec
}

// RegisterSender maps a remote publisher's SenderKID to its PQ-MLS senderID.
func (n *UFTMeshNode) RegisterSender(senderKID uint32, senderID string) {
	n.mu.Lock()
	n.senderMap[senderKID] = senderID
	n.mu.Unlock()
}

// Subscribe attaches this node to the BlindMeshRelay with the specified SVC ceilings.
func (n *UFTMeshNode) Subscribe(maxTemporalLayer, maxSpatialLayer uint8, bufSize int) (<-chan []byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.subscribed {
		return n.subCh, nil
	}
	ch, err := n.Relay.Subscribe(n.NodeID, maxTemporalLayer, maxSpatialLayer, bufSize)
	if err != nil {
		return nil, err
	}
	n.subCh = ch
	n.subscribed = true
	return ch, nil
}

// Unsubscribe detaches this node from the BlindMeshRelay.
func (n *UFTMeshNode) Unsubscribe() {
	n.mu.Lock()
	wasSub := n.subscribed
	n.subscribed = false
	n.subCh = nil
	n.mu.Unlock()
	if wasSub {
		n.Relay.Unsubscribe(n.NodeID)
	}
}

// Channel returns the active subscription channel, or nil if not subscribed.
func (n *UFTMeshNode) Channel() <-chan []byte {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.subCh
}

// PublishWeightShard splits blob into 16 KiB BLAKE2b Merkle-DAG leaves (BuildSwarmDAG),
// encrypts each leaf with PQ-MLS SFrame at the current group epoch, wraps it in
// UFTv2Header{StreamClass: UFTv2ClassAIWeightDAG, Flags: UFTv2FlagMerkleLeaf},
// and fans every leaf out over BlindMeshRelay.
// If n.PublisherID is set, also produces a Triple-Family SignedModelManifest.
func (n *UFTMeshNode) PublishWeightShard(modelID, shardID, quantCodec, tokenizerHash, kind string, blob []byte) (*UFTWeightPublishResult, error) {
	if modelID == "" || shardID == "" {
		return nil, errors.New("uft-mesh: modelID and shardID are required")
	}
	dag, err := BuildSwarmDAG(blob)
	if err != nil {
		return nil, fmt.Errorf("uft-mesh: build swarm DAG: %w", err)
	}

	var manifest *SignedModelManifest
	if n.PublisherID != nil {
		if quantCodec == "" {
			quantCodec = "puc-q4"
		}
		if tokenizerHash == "" {
			tokenizerHash = "sha256:default"
		}
		if kind == "" {
			kind = ShardKindExpert
		}
		manifest, err = SignModelManifest(n.PublisherID, &SignedModelManifest{
			ModelID:       modelID,
			QuantCodec:    quantCodec,
			TokenizerHash: tokenizerHash,
			IssuedAtUnix:  time.Now().Unix(),
			Shards: []SwarmShardDescriptor{
				{
					ShardID:    shardID,
					Kind:       kind,
					RootHex:    dag.RootHex,
					ByteLength: dag.ByteLength,
					ChunkCount: dag.ChunkCount,
				},
			},
		})
		if err != nil {
			return nil, fmt.Errorf("uft-mesh: sign model manifest: %w", err)
		}
	}

	// Check live membership & fetch initial epoch SFrame key atomically before chunk loop.
	curEpoch, key, salt, err := n.Group.ActiveEpochSFrameKey(n.NodeID)
	if err != nil {
		return nil, fmt.Errorf("uft-mesh: export sframe key: %w", err)
	}
	defer func() {
		zeroBytes(key[:])
		zeroBytes(salt[:])
	}()

	totalDelivered := 0
	totalPruned := 0
	for i := 0; i < dag.ChunkCount; i++ {
		n.mu.RLock()
		hook := n.beforeWeightChunkHook
		n.mu.RUnlock()
		if hook != nil {
			hook(i)
		}

		// Re-verify live group membership & epoch before EVERY chunk so mid-upload member
		// revocation NEVER leaks remaining chunks under the revoked epoch!
		liveEpoch, active := n.Group.LiveEpochIfActive()
		if !active {
			return nil, fmt.Errorf("uft-mesh: publish aborted at chunk %d: %w", i, ErrMemberRevoked)
		}
		if liveEpoch != curEpoch {
			zeroBytes(key[:])
			zeroBytes(salt[:])
			curEpoch, key, salt, err = n.Group.ActiveEpochSFrameKey(n.NodeID)
			if err != nil {
				return nil, fmt.Errorf("uft-mesh: rotate sframe key at chunk %d (epoch %d): %w", i, liveEpoch, err)
			}
		}

		start := i * SwarmChunkSize
		end := start + SwarmChunkSize
		if end > len(blob) {
			end = len(blob)
		}
		proof, err := dag.ProveChunk(i)
		if err != nil {
			return nil, fmt.Errorf("uft-mesh: prove chunk %d: %w", i, err)
		}
		meta := UFTWeightLeafMeta{
			ModelID:    modelID,
			ShardID:    shardID,
			RootHex:    dag.RootHex,
			ChunkIndex: i,
			ChunkCount: dag.ChunkCount,
			ByteLength: dag.ByteLength,
			Proof:      *proof,
		}
		plaintext, err := MarshalUFTWeightLeaf(meta, blob[start:end])
		if err != nil {
			return nil, err
		}

		seq := n.seq.Add(1)
		hdr := UFTv2Header{
			Version:       UFTv2Version,
			StreamClass:   UFTv2ClassAIWeightDAG,
			Epoch:         uint32(curEpoch),
			SenderKID:     n.SenderKID,
			Seq:           seq,
			SpatialLayer:  0,
			TemporalLayer: 0,
			Flags:         UFTv2FlagMerkleLeaf,
		}
		ct, err := SFrameEncrypt(key, salt, uint64(n.SenderKID), seq, hdr.MarshalAAD(), plaintext)
		if err != nil {
			return nil, fmt.Errorf("uft-mesh: sframe encrypt chunk %d: %w", i, err)
		}
		wire, err := MarshalUFTv2Frame(hdr, ct)
		if err != nil {
			return nil, fmt.Errorf("uft-mesh: marshal UFTv2 frame chunk %d: %w", i, err)
		}
		delivered, pruned, err := n.Relay.FanOut(wire)
		if err != nil {
			return nil, fmt.Errorf("uft-mesh: relay fanout chunk %d: %w", i, err)
		}
		totalDelivered += delivered
		totalPruned += pruned
	}

	digest := sha256.Sum256(blob)
	return &UFTWeightPublishResult{
		ModelID:         modelID,
		ShardID:         shardID,
		Epoch:           curEpoch,
		RootHex:         dag.RootHex,
		SHA256Hex:       hex.EncodeToString(digest[:]),
		ByteLength:      dag.ByteLength,
		ChunksSent:      dag.ChunkCount,
		FramesDelivered: totalDelivered,
		FramesPruned:    totalPruned,
		DAG:             dag,
		Manifest:        manifest,
	}, nil
}

// PublishVideoFrame encrypts a live SVC video frame with PQ-MLS SFrame, wraps it in
// UFTv2Header{StreamClass: UFTv2ClassLiveVideo}, and fans it out over BlindMeshRelay.
func (n *UFTMeshNode) PublishVideoFrame(temporalLayer, spatialLayer uint8, keyframe bool, payload []byte) (UFTv2Header, int, int, error) {
	epoch, key, salt, err := n.Group.ActiveEpochSFrameKey(n.NodeID)
	if err != nil {
		return UFTv2Header{}, 0, 0, fmt.Errorf("uft-mesh: export sframe key: %w", err)
	}
	defer func() {
		zeroBytes(key[:])
		zeroBytes(salt[:])
	}()
	seq := n.seq.Add(1)
	flags := uint8(0)
	if keyframe {
		flags = UFTv2FlagKeyframe
	}
	hdr := UFTv2Header{
		Version:       UFTv2Version,
		StreamClass:   UFTv2ClassLiveVideo,
		Epoch:         uint32(epoch),
		SenderKID:     n.SenderKID,
		Seq:           seq,
		SpatialLayer:  spatialLayer,
		TemporalLayer: temporalLayer,
		Flags:         flags,
	}
	ct, err := SFrameEncrypt(key, salt, uint64(n.SenderKID), seq, hdr.MarshalAAD(), payload)
	if err != nil {
		return UFTv2Header{}, 0, 0, fmt.Errorf("uft-mesh: sframe encrypt video seq=%d: %w", seq, err)
	}
	wire, err := MarshalUFTv2Frame(hdr, ct)
	if err != nil {
		return UFTv2Header{}, 0, 0, fmt.Errorf("uft-mesh: marshal video frame seq=%d: %w", seq, err)
	}
	delivered, pruned, err := n.Relay.FanOut(wire)
	if err != nil {
		return UFTv2Header{}, 0, 0, fmt.Errorf("uft-mesh: relay fanout video seq=%d: %w", seq, err)
	}
	return hdr, delivered, pruned, nil
}

// DecryptFrame decodes a raw UFTv2 wire frame, enforces the 1024-bit per-(epoch, senderKID)
// sliding anti-replay window (Check BEFORE AEAD -> AEAD decrypt -> Mark ONLY AFTER auth succeeds),
// exports the PQ-MLS SFrame key for (senderID, hdr.Epoch), and authenticates + decrypts the payload.
// If senderID is empty, it is resolved from the node's RegisterSender map via hdr.SenderKID.
func (n *UFTMeshNode) DecryptFrame(rawFrame []byte, senderID string) (UFTv2Header, []byte, error) {
	hdr, ct, err := UnmarshalUFTv2Frame(rawFrame)
	if err != nil {
		return UFTv2Header{}, nil, err
	}
	if senderID == "" {
		n.mu.RLock()
		senderID = n.senderMap[hdr.SenderKID]
		n.mu.RUnlock()
	}
	if senderID == "" {
		return hdr, nil, fmt.Errorf("uft-mesh: unknown sender for SenderKID 0x%x", hdr.SenderKID)
	}
	key, salt, err := n.Group.ExportSFrameKey(senderID, uint64(hdr.Epoch))
	if err != nil {
		return hdr, nil, fmt.Errorf("uft-mesh: no SFrame key for sender %q epoch %d: %w", senderID, hdr.Epoch, err)
	}
	defer func() {
		zeroBytes(key[:])
		zeroBytes(salt[:])
	}()
	dec := n.replayDecryptor()
	plain, err := dec.Decrypt(uint64(hdr.Epoch), key, salt, uint64(hdr.SenderKID), hdr.Seq, hdr.MarshalAAD(), ct)
	if err != nil {
		return hdr, nil, fmt.Errorf("uft-mesh: SFrame decrypt failed (epoch %d seq %d): %w", hdr.Epoch, hdr.Seq, err)
	}
	if curEp := n.Group.CurrentEpoch(); curEp > 0 {
		maxRet := uint64(n.Group.MaxRetainedEpochs())
		if maxRet > 0 && curEp >= maxRet {
			dec.PruneEpochsBelow(curEp - (maxRet - 1))
		}
	}
	return hdr, plain, nil
}

// ReceiveWeightLeaf decrypts a UFTv2ClassAIWeightDAG (0x04) frame, verifies its
// UFTv2FlagMerkleLeaf flag and BLAKE2b Merkle inclusion proof against reassembler's
// pinned root, and ingests the verified chunk.
func (n *UFTMeshNode) ReceiveWeightLeaf(rawFrame []byte, senderID string, reassembler *UFTWeightReassembler) (UFTv2Header, *UFTWeightLeafMeta, bool, error) {
	if reassembler == nil {
		return UFTv2Header{}, nil, false, errors.New("uft-mesh: reassembler is required")
	}
	hdr, plain, err := n.DecryptFrame(rawFrame, senderID)
	if err != nil {
		return hdr, nil, false, err
	}
	if hdr.StreamClass != UFTv2ClassAIWeightDAG {
		return hdr, nil, false, fmt.Errorf("uft-mesh: expected stream class 0x%02x, got 0x%02x", UFTv2ClassAIWeightDAG, hdr.StreamClass)
	}
	if hdr.Flags&UFTv2FlagMerkleLeaf == 0 {
		return hdr, nil, false, errors.New("uft-mesh: AI weight frame missing UFTv2FlagMerkleLeaf flag")
	}
	meta, chunkData, err := UnmarshalUFTWeightLeaf(plain)
	if err != nil {
		return hdr, nil, false, err
	}
	complete, err := reassembler.IngestLeaf(meta, chunkData)
	if err != nil {
		return hdr, &meta, false, err
	}
	return hdr, &meta, complete, nil
}

// ReceiveVideoFrame decrypts a UFTv2ClassLiveVideo (0x01) frame and returns its header and plaintext.
func (n *UFTMeshNode) ReceiveVideoFrame(rawFrame []byte, senderID string) (UFTv2Header, []byte, error) {
	hdr, plain, err := n.DecryptFrame(rawFrame, senderID)
	if err != nil {
		return hdr, nil, err
	}
	if hdr.StreamClass != UFTv2ClassLiveVideo {
		return hdr, nil, fmt.Errorf("uft-mesh: expected stream class 0x%02x, got 0x%02x", UFTv2ClassLiveVideo, hdr.StreamClass)
	}
	return hdr, plain, nil
}
