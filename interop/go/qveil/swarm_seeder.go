package qveil

import (
	"context"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// PHASE 1 (TRACK C): Q-VEIL SWARM PEER SEEDER, PREPAID BYTE LEASES & DOWNLOADER
//
// Streams 16 KiB Merkle-verified tensor/LoRA/KV-pack chunks peer-to-peer over
// HTTP or custom Q-Veil SOCKS5/.qveil transports. Prepaid byte-window leases
// amortize settlement over 16–64 MiB bursts; any peer serving even 1 corrupted
// byte is immediately banned and failed over to an honest peer.
// ============================================================================

const (
	SwarmLeaseHeader     = "X-QVeil-Byte-Lease"
	SwarmShardRootHeader = "X-QVeil-Shard-Root"
	SwarmChunkIdxHeader  = "X-QVeil-Chunk-Index"
	SwarmChunkProofHdr   = "X-QVeil-Chunk-Proof"

	BytesPerMiB        int64 = 1024 * 1024
	DefaultSwarmLease  int64 = 16 * BytesPerMiB
	MaxSwarmLeaseBytes int64 = 64 * BytesPerMiB
	maxLeaseHeaderLen        = 64 * 1024
)

// SwarmByteLease authorizes a client to pull up to MaxBytes of a shard in a single
// prepaid burst before settling once instead of per-chunk blind-sign roundtrips.
type SwarmByteLease struct {
	LeaseID            string         `json:"leaseId"`
	ShardRootHex       string         `json:"shardRootHex"`
	MaxBytes           int64          `json:"maxBytes"`
	MicrocreditsPerMiB uint64         `json:"microcreditsPerMiB"`
	ExpiresAtUnix      int64          `json:"expiresAtUnix"`
	ClientPub          PublicIdentity `json:"clientPub"`
	ClientSig          DualSig        `json:"clientSig"`
}

func validateSwarmByteLeaseFields(l *SwarmByteLease) error {
	if l == nil {
		return errors.New("byte lease is nil")
	}
	if l.LeaseID == "" {
		return errors.New("leaseId is required")
	}
	if _, err := decodeHex32(l.ShardRootHex); err != nil {
		return fmt.Errorf("invalid lease shardRootHex: %w", err)
	}
	if l.MaxBytes <= 0 {
		return errors.New("lease maxBytes must be positive")
	}
	if l.ExpiresAtUnix <= 0 {
		return errors.New("lease expiresAtUnix must be positive")
	}
	return nil
}

func swarmByteLeaseDigest(l *SwarmByteLease) []byte {
	h := sha3.New256()
	_, _ = h.Write([]byte("qveil-swarm-lease-v1\x00"))
	writeLenPrefixed(h, l.LeaseID)
	writeLenPrefixed(h, strings.ToLower(l.ShardRootHex))
	writeLenPrefixed(h, l.ClientPub.IDHex)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(l.MaxBytes))
	_, _ = h.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], l.MicrocreditsPerMiB)
	_, _ = h.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], uint64(l.ExpiresAtUnix))
	_, _ = h.Write(buf[:])
	return h.Sum(nil)
}

// SignSwarmByteLease returns a copy of l signed with client's Triple-Family identity.
func SignSwarmByteLease(client *ScopedIdentity, l *SwarmByteLease) (*SwarmByteLease, error) {
	if client == nil {
		return nil, errors.New("client identity is required")
	}
	if err := validateSwarmByteLeaseFields(l); err != nil {
		return nil, err
	}
	out := &SwarmByteLease{
		LeaseID:            l.LeaseID,
		ShardRootHex:       strings.ToLower(l.ShardRootHex),
		MaxBytes:           l.MaxBytes,
		MicrocreditsPerMiB: l.MicrocreditsPerMiB,
		ExpiresAtUnix:      l.ExpiresAtUnix,
		ClientPub:          client.Public(),
	}
	out.ClientSig = client.DualSign(swarmByteLeaseDigest(out))
	return out, nil
}

// VerifySwarmByteLease checks lease fields, expiry, client pin binding, and Triple-Family signature.
func VerifySwarmByteLease(l *SwarmByteLease, nowUnix int64) error {
	if err := validateSwarmByteLeaseFields(l); err != nil {
		return fmt.Errorf("FAIL-CLOSED: invalid byte lease: %w", err)
	}
	if l.ExpiresAtUnix <= nowUnix {
		return errors.New("FAIL-CLOSED: byte lease expired")
	}
	if err := DualVerify(l.ClientPub, swarmByteLeaseDigest(l), l.ClientSig); err != nil {
		return fmt.Errorf("FAIL-CLOSED: byte lease signature invalid: %w", err)
	}
	return nil
}

// SettleSwarmByteLeaseCost computes ceil(servedBytes * microcreditsPerMiB / 1 MiB) without overflow.
func SettleSwarmByteLeaseCost(servedBytes int64, microcreditsPerMiB uint64) uint64 {
	if servedBytes <= 0 || microcreditsPerMiB == 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(servedBytes), microcreditsPerMiB)
	mib := uint64(BytesPerMiB)
	// Add (mib - 1) for ceiling division.
	lo, carry := bits.Add64(lo, mib-1, 0)
	hi += carry
	if hi >= mib {
		return ^uint64(0)
	}
	q, _ := bits.Div64(hi, lo, mib)
	return q
}

// MaxCostMicrocredits returns the worst-case microcredit cost of this lease.
func (l *SwarmByteLease) MaxCostMicrocredits() uint64 {
	if l == nil {
		return 0
	}
	return SettleSwarmByteLeaseCost(l.MaxBytes, l.MicrocreditsPerMiB)
}

func encodeByteLeaseHeader(l *SwarmByteLease) (string, error) {
	if l == nil {
		return "", nil
	}
	raw, err := json.Marshal(l)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

type storedSwarmShard struct {
	dag  *SwarmDAG
	data []byte
}

// SwarmHaveResponse reports the shard roots currently seeded by a SwarmPeerServer.
type SwarmHaveResponse struct {
	Roots       []string `json:"roots"`
	BitfieldHex string   `json:"bitfieldHex,omitempty"`
}

type leaseState struct {
	clientIDHex string
	shardRoot   string
	served      int64
}

// SwarmPeerServer is a lightweight HTTP/mesh seeder for content-addressed tensor/KV shards.
type SwarmPeerServer struct {
	mu           sync.RWMutex
	manifest     *SignedModelManifest
	shards       map[string]*storedSwarmShard
	requireLease bool

	leaseMu sync.Mutex
	leases  map[string]*leaseState
}

// NewSwarmPeerServer creates a new shard seeder serving the optional signed manifest.
func NewSwarmPeerServer(manifest *SignedModelManifest) *SwarmPeerServer {
	return &SwarmPeerServer{
		manifest: manifest,
		shards:   make(map[string]*storedSwarmShard),
		leases:   make(map[string]*leaseState),
	}
}

// SetManifest updates the manifest served on GET /v1/swarm/manifest.
func (s *SwarmPeerServer) SetManifest(manifest *SignedModelManifest) {
	s.mu.Lock()
	s.manifest = manifest
	s.mu.Unlock()
}

// SetRequireLease toggles fail-closed prepaid byte-lease enforcement on chunk endpoints.
func (s *SwarmPeerServer) SetRequireLease(require bool) {
	s.mu.Lock()
	s.requireLease = require
	s.mu.Unlock()
}

// AddShard computes the 16 KiB Merkle DAG for data and registers it under its RootHex.
func (s *SwarmPeerServer) AddShard(data []byte) (*SwarmDAG, error) {
	dag, err := BuildSwarmDAG(data)
	if err != nil {
		return nil, err
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	s.mu.Lock()
	s.shards[dag.RootHex] = &storedSwarmShard{dag: dag, data: cp}
	s.mu.Unlock()
	return dag, nil
}

// HaveRoots returns a sorted slice of shard RootHex strings available on this seeder.
func (s *SwarmPeerServer) HaveRoots() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	roots := make([]string, 0, len(s.shards))
	for r := range s.shards {
		roots = append(roots, r)
	}
	sort.Strings(roots)
	return roots
}

// LeaseServedBytes returns total bytes served against leaseID so far.
func (s *SwarmPeerServer) LeaseServedBytes(leaseID string) int64 {
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	st := s.leases[leaseID]
	if st == nil {
		return 0
	}
	return st.served
}

// Handler returns the HTTP handler implementing /v1/swarm/{manifest,have,chunk/{root}/{index}}.
func (s *SwarmPeerServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/swarm/manifest", s.handleManifest)
	mux.HandleFunc("GET /v1/swarm/have", s.handleHave)
	mux.HandleFunc("GET /v1/swarm/chunk/{root}/{index}", s.handleChunk)
	return mux
}

func (s *SwarmPeerServer) handleManifest(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	m := s.manifest
	s.mu.RUnlock()
	if m == nil {
		http.Error(w, "manifest not configured", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(m)
}

func (s *SwarmPeerServer) handleHave(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	roots := make([]string, 0, len(s.shards))
	for r := range s.shards {
		roots = append(roots, r)
	}
	var bitfieldHex string
	if s.manifest != nil && len(s.manifest.Shards) > 0 {
		bf := make([]byte, (len(s.manifest.Shards)+7)/8)
		for i, sh := range s.manifest.Shards {
			if _, ok := s.shards[strings.ToLower(sh.RootHex)]; ok {
				bf[i/8] |= 1 << (uint(i) % 8)
			}
		}
		bitfieldHex = hex.EncodeToString(bf)
	}
	s.mu.RUnlock()
	sort.Strings(roots)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(SwarmHaveResponse{
		Roots:       roots,
		BitfieldHex: bitfieldHex,
	})
}

func (s *SwarmPeerServer) authorizeChunkLease(r *http.Request, shardRoot string, chunkLen int64, requireLease bool) error {
	hdr := r.Header.Get(SwarmLeaseHeader)
	if hdr == "" {
		if requireLease {
			return errors.New("byte lease required")
		}
		return nil
	}
	if len(hdr) > maxLeaseHeaderLen {
		return errors.New("byte lease header too large")
	}
	raw, err := base64.StdEncoding.DecodeString(hdr)
	if err != nil {
		return errors.New("invalid byte lease encoding")
	}
	var lease SwarmByteLease
	if err := json.Unmarshal(raw, &lease); err != nil {
		return errors.New("invalid byte lease JSON")
	}
	if err := VerifySwarmByteLease(&lease, time.Now().Unix()); err != nil {
		return err
	}
	if strings.ToLower(lease.ShardRootHex) != shardRoot {
		return errors.New("byte lease shardRootHex mismatch")
	}
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	st := s.leases[lease.LeaseID]
	if st == nil {
		st = &leaseState{
			clientIDHex: strings.ToLower(lease.ClientPub.IDHex),
			shardRoot:   shardRoot,
		}
		s.leases[lease.LeaseID] = st
	} else if st.clientIDHex != strings.ToLower(lease.ClientPub.IDHex) || st.shardRoot != shardRoot {
		return errors.New("byte leaseId already bound to different client or shard")
	}
	if st.served+chunkLen > lease.MaxBytes || st.served+chunkLen < st.served {
		return errors.New("byte lease quota exhausted")
	}
	st.served += chunkLen
	return nil
}

func (s *SwarmPeerServer) handleChunk(w http.ResponseWriter, r *http.Request) {
	root := strings.ToLower(r.PathValue("root"))
	if _, err := decodeHex32(root); err != nil {
		http.Error(w, "invalid shard root", http.StatusBadRequest)
		return
	}
	idx, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || idx < 0 {
		http.Error(w, "invalid chunk index", http.StatusBadRequest)
		return
	}

	s.mu.RLock()
	shard, ok := s.shards[root]
	requireLease := s.requireLease
	s.mu.RUnlock()
	if !ok {
		http.Error(w, "shard not found", http.StatusNotFound)
		return
	}
	if idx >= shard.dag.ChunkCount {
		http.Error(w, "chunk index out of range", http.StatusNotFound)
		return
	}

	start := idx * SwarmChunkSize
	end := start + SwarmChunkSize
	if end > len(shard.data) {
		end = len(shard.data)
	}
	chunk := shard.data[start:end]

	if err := s.authorizeChunkLease(r, root, int64(len(chunk)), requireLease); err != nil {
		http.Error(w, err.Error(), http.StatusPaymentRequired)
		return
	}

	proof, err := shard.dag.ProveChunk(idx)
	if err != nil {
		http.Error(w, "failed to prove chunk", http.StatusInternalServerError)
		return
	}
	proofJSON, err := json.Marshal(proof)
	if err != nil {
		http.Error(w, "failed to encode proof", http.StatusInternalServerError)
		return
	}

	if r.URL.Query().Get("format") == "json" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"rootHex":    root,
			"chunkIndex": idx,
			"dataBase64": base64.StdEncoding.EncodeToString(chunk),
			"proof":      proof,
		})
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "public, immutable, max-age=31536000")
	w.Header().Set(SwarmShardRootHeader, root)
	w.Header().Set(SwarmChunkIdxHeader, strconv.Itoa(idx))
	w.Header().Set(SwarmChunkProofHdr, base64.StdEncoding.EncodeToString(proofJSON))
	w.Header().Set("Content-Length", strconv.Itoa(len(chunk)))
	_, _ = w.Write(chunk)
}

type chunkCorruptionError struct {
	peer   string
	index  int
	reason string
}

func (e *chunkCorruptionError) Error() string {
	return fmt.Sprintf("corrupted chunk %d from %s: %s", e.index, e.peer, e.reason)
}

// SwarmDownloaderConfig configures a multi-peer verified-streaming SwarmDownloader.
type SwarmDownloaderConfig struct {
	Peers       []string
	HTTPClient  *http.Client    // optional; pass Q-Veil SOCKS5/.qveil client for mesh transport
	Concurrency int             // optional; defaults to min(8, max(1, len(Peers)*2))
	Lease       *SwarmByteLease // optional prepaid byte-window lease sent on each chunk request
}

// SwarmDownloader pulls 16 KiB chunks in parallel across peers, verifies every chunk
// immediately against ShardRootHex, bans any peer serving 1 corrupted byte, and fails over.
type SwarmDownloader struct {
	peers       []string
	client      *http.Client
	concurrency int
	leaseHeader string

	mu           sync.Mutex
	banned       map[string]string
	chunksByPeer map[string]int
	rr           int
}

// NewSwarmDownloader creates a SwarmDownloader over the provided peer base URLs.
func NewSwarmDownloader(cfg SwarmDownloaderConfig) (*SwarmDownloader, error) {
	seen := make(map[string]struct{}, len(cfg.Peers))
	peers := make([]string, 0, len(cfg.Peers))
	for _, raw := range cfg.Peers {
		p := strings.TrimRight(strings.TrimSpace(raw), "/")
		if p == "" {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		peers = append(peers, p)
	}
	if len(peers) == 0 {
		return nil, errors.New("at least one swarm peer URL is required")
	}
	leaseHdr, err := encodeByteLeaseHeader(cfg.Lease)
	if err != nil {
		return nil, fmt.Errorf("encode byte lease: %w", err)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	conc := cfg.Concurrency
	if conc <= 0 {
		conc = len(peers) * 2
		if conc > 8 {
			conc = 8
		}
		if conc < 1 {
			conc = 1
		}
	}
	return &SwarmDownloader{
		peers:        peers,
		client:       client,
		concurrency:  conc,
		leaseHeader:  leaseHdr,
		banned:       make(map[string]string),
		chunksByPeer: make(map[string]int),
	}, nil
}

// IsBanned reports whether peerURL was banned for serving corrupted data.
func (d *SwarmDownloader) IsBanned(peerURL string) bool {
	p := strings.TrimRight(strings.TrimSpace(peerURL), "/")
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.banned[p]
	return ok
}

// BannedPeers returns a copy of banned peer URLs mapped to their ban reason.
func (d *SwarmDownloader) BannedPeers() map[string]string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make(map[string]string, len(d.banned))
	for k, v := range d.banned {
		out[k] = v
	}
	return out
}

// ChunksByPeer returns the count of verified chunks accepted from each peer.
func (d *SwarmDownloader) ChunksByPeer() map[string]int {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make(map[string]int, len(d.chunksByPeer))
	for k, v := range d.chunksByPeer {
		out[k] = v
	}
	return out
}

func (d *SwarmDownloader) banPeerLocked(peer, reason string) {
	if _, exists := d.banned[peer]; !exists {
		d.banned[peer] = reason
	}
}

func (d *SwarmDownloader) pickPeerLocked(tried map[string]struct{}) (string, bool) {
	n := len(d.peers)
	for i := 0; i < n; i++ {
		idx := (d.rr + i) % n
		p := d.peers[idx]
		if _, isBanned := d.banned[p]; isBanned {
			continue
		}
		if _, alreadyTried := tried[p]; alreadyTried {
			continue
		}
		d.rr = (idx + 1) % n
		return p, true
	}
	return "", false
}

func (d *SwarmDownloader) fetchAndVerifyChunk(ctx context.Context, peer string, shard SwarmShardDescriptor, index int) ([]byte, error) {
	url := fmt.Sprintf("%s/v1/swarm/chunk/%s/%d", peer, shard.RootHex, index)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if d.leaseHeader != "" {
		req.Header.Set(SwarmLeaseHeader, d.leaseHeader)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("peer %s returned HTTP %d for chunk %d", peer, resp.StatusCode, index)
	}
	if gotRoot := resp.Header.Get(SwarmShardRootHeader); gotRoot != "" && strings.ToLower(gotRoot) != shard.RootHex {
		return nil, &chunkCorruptionError{peer: peer, index: index, reason: "shard root header mismatch"}
	}
	if gotIdx := resp.Header.Get(SwarmChunkIdxHeader); gotIdx != "" && gotIdx != strconv.Itoa(index) {
		return nil, &chunkCorruptionError{peer: peer, index: index, reason: "chunk index header mismatch"}
	}
	proofHdr := resp.Header.Get(SwarmChunkProofHdr)
	if proofHdr == "" {
		return nil, &chunkCorruptionError{peer: peer, index: index, reason: "missing Merkle proof header"}
	}
	proofJSON, err := base64.StdEncoding.DecodeString(proofHdr)
	if err != nil {
		return nil, &chunkCorruptionError{peer: peer, index: index, reason: "invalid Merkle proof base64"}
	}
	var proof ChunkProof
	if err := json.Unmarshal(proofJSON, &proof); err != nil {
		return nil, &chunkCorruptionError{peer: peer, index: index, reason: "invalid Merkle proof JSON"}
	}
	if proof.ByteLength != shard.ByteLength || proof.ChunkCount != shard.ChunkCount {
		return nil, &chunkCorruptionError{peer: peer, index: index, reason: "proof metadata mismatch"}
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, SwarmChunkSize+1))
	if err != nil {
		return nil, &chunkCorruptionError{peer: peer, index: index, reason: "chunk body read error: " + err.Error()}
	}
	if len(data) > SwarmChunkSize {
		return nil, &chunkCorruptionError{peer: peer, index: index, reason: "chunk exceeds 16 KiB limit"}
	}
	if !VerifyChunk(shard.RootHex, index, data, &proof) {
		return nil, &chunkCorruptionError{peer: peer, index: index, reason: "Merkle verification failed"}
	}
	return data, nil
}

// DownloadShard downloads all chunks of shard in parallel across the configured peer pool,
// verifying every 16 KiB chunk immediately and banning/failing over from any corrupt peer.
func (d *SwarmDownloader) DownloadShard(ctx context.Context, shard SwarmShardDescriptor) ([]byte, error) {
	shard.RootHex = strings.ToLower(shard.RootHex)
	if err := validateShardDescriptor(shard); err != nil {
		return nil, err
	}
	if shard.ByteLength > int64(int(^uint(0)>>1)) {
		return nil, errors.New("shard exceeds addressable memory size")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	out := make([]byte, shard.ByteLength)
	pending := make([]int, shard.ChunkCount)
	tried := make([]map[string]struct{}, shard.ChunkCount)
	for i := 0; i < shard.ChunkCount; i++ {
		pending[i] = i
		tried[i] = make(map[string]struct{}, len(d.peers))
	}

	var (
		stateMu   sync.Mutex
		cond      = sync.NewCond(&stateMu)
		remaining = shard.ChunkCount
		fatalErr  error
	)

	stopCancel := context.AfterFunc(ctx, func() {
		stateMu.Lock()
		if fatalErr == nil {
			fatalErr = ctx.Err()
		}
		cond.Broadcast()
		stateMu.Unlock()
	})
	defer stopCancel()

	workers := d.concurrency
	if workers > shard.ChunkCount {
		workers = shard.ChunkCount
	}

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for {
				stateMu.Lock()
				var (
					chunkIdx int
					peer     string
					found    bool
				)
				for {
					if fatalErr != nil || remaining == 0 {
						stateMu.Unlock()
						return
					}
					d.mu.Lock()
					for pi := 0; pi < len(pending); pi++ {
						cand := pending[pi]
						if p, ok := d.pickPeerLocked(tried[cand]); ok {
							chunkIdx = cand
							peer = p
							tried[cand][p] = struct{}{}
							// Pop candidate preserving rough order.
							pending = append(pending[:pi], pending[pi+1:]...)
							found = true
							break
						}
					}
					d.mu.Unlock()
					if found {
						break
					}
					if len(pending) > 0 {
						fatalErr = fmt.Errorf("no healthy swarm peer remaining for chunk %d", pending[0])
						cond.Broadcast()
						stateMu.Unlock()
						return
					}
					cond.Wait()
				}
				stateMu.Unlock()

				chunkData, err := d.fetchAndVerifyChunk(ctx, peer, shard, chunkIdx)
				if err != nil {
					var corruptErr *chunkCorruptionError
					isCorrupt := errors.As(err, &corruptErr)

					stateMu.Lock()
					if isCorrupt {
						d.mu.Lock()
						d.banPeerLocked(peer, corruptErr.reason)
						d.mu.Unlock()
					}
					if fatalErr == nil {
						if ctx.Err() != nil {
							fatalErr = ctx.Err()
						} else {
							pending = append(pending, chunkIdx)
							d.mu.Lock()
							_, hasFallback := d.pickPeerLocked(tried[chunkIdx])
							d.mu.Unlock()
							if !hasFallback {
								fatalErr = fmt.Errorf("all peers failed or banned for chunk %d: %w", chunkIdx, err)
							}
						}
					}
					cond.Broadcast()
					stateMu.Unlock()
					continue
				}

				// Never accept bytes from a peer banned while this request was in flight.
				if d.IsBanned(peer) {
					stateMu.Lock()
					if fatalErr == nil {
						pending = append(pending, chunkIdx)
						d.mu.Lock()
						_, hasFallback := d.pickPeerLocked(tried[chunkIdx])
						d.mu.Unlock()
						if !hasFallback {
							fatalErr = fmt.Errorf("no unbanned peer remaining for chunk %d", chunkIdx)
						}
					}
					cond.Broadcast()
					stateMu.Unlock()
					continue
				}

				start := chunkIdx * SwarmChunkSize
				end := start + len(chunkData)
				copy(out[start:end], chunkData)

				stateMu.Lock()
				d.mu.Lock()
				d.chunksByPeer[peer]++
				d.mu.Unlock()
				remaining--
				cond.Broadcast()
				stateMu.Unlock()
			}
		}()
	}

	wg.Wait()
	if fatalErr != nil {
		return nil, fatalErr
	}
	return out, nil
}
