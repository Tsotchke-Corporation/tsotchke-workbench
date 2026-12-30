package qveil

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWave99SwarmDecomposeChangeV2ExactMicrocredits(t *testing.T) {
	cases := []struct {
		amount uint64
		want   map[uint64]int
	}{
		{
			amount: 391,
			want: map[uint64]int{
				Denom100Micro: 3,
				Denom10Micro:  9,
				Denom1Micro:   1,
			},
		},
		{
			amount: 0,
			want:   map[uint64]int{},
		},
		{
			amount: 11_111_111,
			want: map[uint64]int{
				Denom10Dollars: 1,
				Denom1Dollar:   1,
				Denom10Cents:   1,
				Denom1Cent:     1,
				Denom1000Micro: 1,
				Denom100Micro:  1,
				Denom10Micro:   1,
				Denom1Micro:    1,
			},
		},
		{
			amount: 9_999,
			want: map[uint64]int{
				Denom1000Micro: 9,
				Denom100Micro:  9,
				Denom10Micro:   9,
				Denom1Micro:    9,
			},
		},
	}

	for _, tc := range cases {
		counts, residual := DecomposeChangeV2(tc.amount)
		if residual != 0 {
			t.Fatalf("DecomposeChangeV2(%d): expected 0 residual, got %d", tc.amount, residual)
		}
		var sum uint64
		for d, c := range counts {
			sum += d * uint64(c)
			if tc.want[d] != c {
				t.Fatalf("DecomposeChangeV2(%d): denom %d got count %d, want %d", tc.amount, d, c, tc.want[d])
			}
		}
		if len(counts) != len(tc.want) {
			t.Fatalf("DecomposeChangeV2(%d): got counts %v, want %v", tc.amount, counts, tc.want)
		}
		if sum != tc.amount {
			t.Fatalf("DecomposeChangeV2(%d): reconstructed %d", tc.amount, sum)
		}
	}

	// Verify legacy StandardDenominations and DecomposeChange remain unchanged.
	if len(StandardDenominations) != 4 || StandardDenominations[len(StandardDenominations)-1] != Denom1Cent {
		t.Fatalf("legacy StandardDenominations unexpectedly changed: %v", StandardDenominations)
	}
	legacyCounts, legacyRes := DecomposeChange(391)
	if len(legacyCounts) != 0 || legacyRes != 391 {
		t.Fatalf("legacy DecomposeChange(391) unexpectedly changed: counts=%v residual=%d", legacyCounts, legacyRes)
	}
}

func TestWave99SwarmSignedModelManifest(t *testing.T) {
	pubID, err := GenerateScopedIdentity("publisher")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity publisher: %v", err)
	}
	attackerID, err := GenerateScopedIdentity("publisher")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity attacker: %v", err)
	}

	shardData := make([]byte, 5*SwarmChunkSize+321) // odd 6 chunks, tests non-power-of-two tail
	rng := rand.New(rand.NewSource(99))
	rng.Read(shardData)
	dag, err := BuildSwarmDAG(shardData)
	if err != nil {
		t.Fatalf("BuildSwarmDAG: %v", err)
	}

	// Spot-check Merkle proof verification on every chunk including odd tail and CVE-2012-2459 guards.
	for i := 0; i < dag.ChunkCount; i++ {
		proof, err := dag.ProveChunk(i)
		if err != nil {
			t.Fatalf("ProveChunk(%d): %v", i, err)
		}
		start := i * SwarmChunkSize
		end := start + SwarmChunkSize
		if end > len(shardData) {
			end = len(shardData)
		}
		chunk := shardData[start:end]
		if !VerifyChunk(dag.RootHex, i, chunk, proof) {
			t.Fatalf("VerifyChunk(%d) failed for valid chunk", i)
		}
		// Reject wrong index binding.
		if i+1 < dag.ChunkCount && VerifyChunk(dag.RootHex, i+1, chunk, proof) {
			t.Fatalf("VerifyChunk accepted chunk %d under index %d", i, i+1)
		}
		// Reject single flipped bit.
		corrupt := append([]byte(nil), chunk...)
		corrupt[0] ^= 0x01
		if VerifyChunk(dag.RootHex, i, corrupt, proof) {
			t.Fatalf("VerifyChunk accepted 1-bit corrupted chunk %d", i)
		}
	}

	unsigned := &SignedModelManifest{
		ModelID:       "tsotchke/selene-moe-q4",
		QuantCodec:    "q4_k_m",
		TokenizerHash: "tok-sha3-256-test",
		IssuedAtUnix:  time.Now().Unix(),
		Shards: []SwarmShardDescriptor{
			{
				ShardID:    "expert-00",
				Kind:       ShardKindExpert,
				RootHex:    dag.RootHex,
				ByteLength: dag.ByteLength,
				ChunkCount: dag.ChunkCount,
			},
		},
	}

	signed, err := SignModelManifest(pubID, unsigned)
	if err != nil {
		t.Fatalf("SignModelManifest: %v", err)
	}
	if err := VerifyModelManifest(signed, pubID.IDHex); err != nil {
		t.Fatalf("VerifyModelManifest valid manifest failed: %v", err)
	}

	// Wrong publisher pin MUST fail closed.
	if err := VerifyModelManifest(signed, attackerID.IDHex); err == nil {
		t.Fatalf("VerifyModelManifest accepted wrong publisher IDHex")
	}

	// Tampered shard root MUST fail closed.
	tampered := *signed
	tampered.Shards = append([]SwarmShardDescriptor(nil), signed.Shards...)
	r := []byte(tampered.Shards[0].RootHex)
	if r[0] == 'a' {
		r[0] = 'b'
	} else {
		r[0] = 'a'
	}
	tampered.Shards[0].RootHex = string(r)
	if err := VerifyModelManifest(&tampered, pubID.IDHex); err == nil {
		t.Fatalf("VerifyModelManifest accepted tampered shard root")
	}
}

func TestWave99SwarmDownloaderBanAndFailover(t *testing.T) {
	pubID, err := GenerateScopedIdentity("publisher")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity publisher: %v", err)
	}
	clientID, err := GenerateScopedIdentity("client")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity client: %v", err)
	}

	// Build a multi-chunk quantized tensor shard (19 chunks -> exercises odd Merkle levels + partial tail).
	rng := rand.New(rand.NewSource(2026099))
	original := make([]byte, 18*SwarmChunkSize+777)
	rng.Read(original)

	honest := NewSwarmPeerServer(nil)
	dag, err := honest.AddShard(original)
	if err != nil {
		t.Fatalf("honest AddShard: %v", err)
	}
	manifest, err := SignModelManifest(pubID, &SignedModelManifest{
		ModelID:       "tsotchke/qwen-expert-shard",
		QuantCodec:    "iq4_xs",
		TokenizerHash: "tok-v1",
		IssuedAtUnix:  time.Now().Unix(),
		Shards: []SwarmShardDescriptor{
			{
				ShardID:    "expert-07",
				Kind:       ShardKindExpert,
				RootHex:    dag.RootHex,
				ByteLength: dag.ByteLength,
				ChunkCount: dag.ChunkCount,
			},
		},
	})
	if err != nil {
		t.Fatalf("SignModelManifest: %v", err)
	}
	honest.SetManifest(manifest)
	honest.SetRequireLease(true)

	// Malicious peer proxies the shard but flips exactly 1 bit in every chunk it serves.
	evilBacking := NewSwarmPeerServer(manifest)
	if _, err := evilBacking.AddShard(original); err != nil {
		t.Fatalf("evilBacking AddShard: %v", err)
	}
	var evilHits atomic.Int32
	evilHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/swarm/chunk/") {
			evilHits.Add(1)
			rec := httptest.NewRecorder()
			evilBacking.Handler().ServeHTTP(rec, r)
			for k, vals := range rec.Header() {
				for _, v := range vals {
					w.Header().Add(k, v)
				}
			}
			body := append([]byte(nil), rec.Body.Bytes()...)
			if rec.Code == http.StatusOK && len(body) > 0 {
				body[len(body)/2] ^= 0x01 // Flip 1 single bit!
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(body)
			return
		}
		evilBacking.Handler().ServeHTTP(w, r)
	})

	honestSrv := httptest.NewServer(honest.Handler())
	defer honestSrv.Close()
	evilSrv := httptest.NewServer(evilHandler)
	defer evilSrv.Close()

	// Verify /v1/swarm/manifest and /v1/swarm/have bitfield.
	resp, err := http.Get(honestSrv.URL + "/v1/swarm/have")
	if err != nil {
		t.Fatalf("GET /v1/swarm/have: %v", err)
	}
	var have SwarmHaveResponse
	if err := json.NewDecoder(resp.Body).Decode(&have); err != nil {
		resp.Body.Close()
		t.Fatalf("decode have: %v", err)
	}
	resp.Body.Close()
	if len(have.Roots) != 1 || have.Roots[0] != dag.RootHex || have.BitfieldHex != "01" {
		t.Fatalf("unexpected have response: %+v", have)
	}

	// Sign a prepaid byte-window lease covering the shard burst.
	lease, err := SignSwarmByteLease(clientID, &SwarmByteLease{
		LeaseID:            "lease-wave99-001",
		ShardRootHex:       dag.RootHex,
		MaxBytes:           dag.ByteLength,
		MicrocreditsPerMiB: 391,
		ExpiresAtUnix:      time.Now().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignSwarmByteLease: %v", err)
	}
	if err := VerifySwarmByteLease(lease, time.Now().Unix()); err != nil {
		t.Fatalf("VerifySwarmByteLease: %v", err)
	}

	// Verify unleased chunk fetch fails closed with HTTP 402 on honest seeder.
	unleased, err := http.Get(honestSrv.URL + "/v1/swarm/chunk/" + dag.RootHex + "/0")
	if err != nil {
		t.Fatalf("unleased GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, unleased.Body)
	unleased.Body.Close()
	if unleased.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("expected HTTP 402 without lease, got %d", unleased.StatusCode)
	}

	// Download with evil peer listed FIRST so it is guaranteed to be hit immediately.
	dl, err := NewSwarmDownloader(SwarmDownloaderConfig{
		Peers:       []string{evilSrv.URL, honestSrv.URL},
		Concurrency: 1,
		Lease:       lease,
	})
	if err != nil {
		t.Fatalf("NewSwarmDownloader: %v", err)
	}
	got, err := dl.DownloadShard(context.Background(), manifest.Shards[0])
	if err != nil {
		t.Fatalf("DownloadShard: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("reassembled shard bytes differ from original")
	}
	if !dl.IsBanned(evilSrv.URL) {
		t.Fatalf("expected malicious peer %s to be banned", evilSrv.URL)
	}
	if dl.IsBanned(honestSrv.URL) {
		t.Fatalf("honest peer %s must not be banned", honestSrv.URL)
	}
	if evilHits.Load() != 1 {
		t.Fatalf("expected malicious peer to be banned after 1 chunk (16 KiB), got %d hits", evilHits.Load())
	}
	if stats := dl.ChunksByPeer(); stats[honestSrv.URL] != dag.ChunkCount || stats[evilSrv.URL] != 0 {
		t.Fatalf("unexpected chunk stats: %+v", stats)
	}
	if served := honest.LeaseServedBytes(lease.LeaseID); served != dag.ByteLength {
		t.Fatalf("expected lease served bytes %d, got %d", dag.ByteLength, served)
	}

	// Re-requesting beyond MaxBytes MUST return HTTP 402.
	leaseRaw, _ := json.Marshal(lease)
	req, _ := http.NewRequest(http.MethodGet, honestSrv.URL+"/v1/swarm/chunk/"+dag.RootHex+"/"+strconv.Itoa(0), nil)
	req.Header.Set(SwarmLeaseHeader, base64.StdEncoding.EncodeToString(leaseRaw))
	over, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("over-quota GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, over.Body)
	over.Body.Close()
	if over.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("expected HTTP 402 after lease exhaustion, got %d", over.StatusCode)
	}
}
