package qveil

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sync"
	"testing"
)

func TestWave113_UFTv2MeshWeightDAGAndSimultaneousVideo(t *testing.T) {
	const (
		groupID       = "qveil-wave113-uft-mesh"
		publisherID   = "georefine-studio-publisher"
		publisherKID  = uint32(0x113B01)
		modelID       = "georefine-puc-70b-q4"
		shardID       = "expert-layer12-shard0"
		shardByteSize = 512 * 1024 // 512 KiB = 32 x 16 KiB BLAKE2b Merkle-DAG leaves
		numMembers    = 5
	)

	// 1. Initialize publisher Triple-Family identity, PQ-MLS group, and shared BlindMeshRelay
	pubIdentity, err := GenerateScopedIdentity("georefine-weight-publisher")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	pinnedPubIDHex := pubIdentity.Public().IDHex

	relay := NewBlindMeshRelay()
	pubGroup, err := NewPQMLSGroup(groupID, publisherID)
	if err != nil {
		t.Fatalf("NewPQMLSGroup: %v", err)
	}
	publisher, err := NewUFTMeshNode(publisherID, publisherKID, pubGroup, relay, pubIdentity)
	if err != nil {
		t.Fatalf("NewUFTMeshNode(publisher): %v", err)
	}

	// 2. Onboard 5 PQ-MLS group members onto the same BlindMeshRelay
	// Members 0..1 are bandwidth-constrained (MaxTemporalLayer=0 for video),
	// Members 2..4 are full-bandwidth (MaxTemporalLayer=2 for video).
	// All 5 receive all 32 AI weight Merkle-DAG leaves (TemporalLayer=0, SpatialLayer=0).
	type memberCtx struct {
		node        *UFTMeshNode
		constrained bool
		ch          <-chan []byte
	}
	members := make([]*memberCtx, 0, numMembers)
	for i := 0; i < numMembers; i++ {
		mid := fmt.Sprintf("mesh-member-%d", i+1)
		leaf, err := GeneratePQMLSLeafKeyPair(mid)
		if err != nil {
			t.Fatalf("GeneratePQMLSLeafKeyPair(%s): %v", mid, err)
		}
		commit, welcome, err := pubGroup.AddMember(mid, leaf.Public)
		if err != nil {
			t.Fatalf("AddMember(%s): %v", mid, err)
		}
		for _, existing := range members {
			if err := existing.node.Group.ProcessCommit(commit); err != nil {
				t.Fatalf("existing %s ProcessCommit(add %s): %v", existing.node.NodeID, mid, err)
			}
		}
		subGroup, err := JoinPQMLSGroup(welcome, leaf)
		if err != nil {
			t.Fatalf("JoinPQMLSGroup(%s): %v", mid, err)
		}
		subNode, err := NewUFTMeshNode(mid, uint32(0x2000+i), subGroup, relay, nil)
		if err != nil {
			t.Fatalf("NewUFTMeshNode(%s): %v", mid, err)
		}
		subNode.RegisterSender(publisherKID, publisherID)

		constrained := i < 2
		maxTemp := uint8(2)
		if constrained {
			maxTemp = 0
		}
		ch, err := subNode.Subscribe(maxTemp, 2, 128)
		if err != nil {
			t.Fatalf("Subscribe(%s): %v", mid, err)
		}
		members = append(members, &memberCtx{
			node:        subNode,
			constrained: constrained,
			ch:          ch,
		})
	}
	defer func() {
		for _, m := range members {
			m.node.Unsubscribe()
		}
	}()

	// 3. Generate deterministic-length 512 KiB simulated GeoRefine/PUC weight shard (32 x 16 KiB leaves)
	weightShard := make([]byte, shardByteSize)
	if _, err := io.ReadFull(rand.Reader, weightShard); err != nil {
		t.Fatalf("generate 512 KiB weight shard: %v", err)
	}
	wantSHA256Bytes := sha256.Sum256(weightShard)
	wantSHA256Hex := hex.EncodeToString(wantSHA256Bytes[:])

	// 4. Stream 512 KiB AI weight shard (0x04) AND simultaneous 1:N SVC video frames (0x01)
	// concurrently over the exact same BlindMeshRelay under -race!
	type videoSpec struct {
		temporal uint8
		keyframe bool
		payload  []byte
	}
	videoSpecs := []videoSpec{
		{temporal: 0, keyframe: true, payload: []byte("svc-video-keyframe-T0-0")},
		{temporal: 1, keyframe: false, payload: []byte("svc-video-enhance-T1-1")},
		{temporal: 2, keyframe: false, payload: []byte("svc-video-enhance-T2-2")},
		{temporal: 0, keyframe: false, payload: []byte("svc-video-base-T0-3")},
		{temporal: 1, keyframe: false, payload: []byte("svc-video-enhance-T1-4")},
		{temporal: 2, keyframe: false, payload: []byte("svc-video-enhance-T2-5")},
	}

	var (
		pubRes   *UFTWeightPublishResult
		pubErr   error
		videoErr error
		videoMu  sync.Mutex
		sentVid  = make(map[uint64][]byte, len(videoSpecs))
		wg       sync.WaitGroup
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		pubRes, pubErr = publisher.PublishWeightShard(modelID, shardID, "puc-q4", "sha256:georefine-tok-v1", ShardKindExpert, weightShard)
	}()
	go func() {
		defer wg.Done()
		for _, vs := range videoSpecs {
			hdr, delivered, pruned, err := publisher.PublishVideoFrame(vs.temporal, 0, vs.keyframe, vs.payload)
			if err != nil {
				videoMu.Lock()
				videoErr = err
				videoMu.Unlock()
				return
			}
			if vs.temporal == 0 && (delivered != numMembers || pruned != 0) {
				videoMu.Lock()
				videoErr = fmt.Errorf("T0 video frame: delivered=%d pruned=%d, want %d/0", delivered, pruned, numMembers)
				videoMu.Unlock()
				return
			}
			if vs.temporal > 0 && (delivered != 3 || pruned != 2) {
				videoMu.Lock()
				videoErr = fmt.Errorf("T%d video frame: delivered=%d pruned=%d, want 3/2", vs.temporal, delivered, pruned)
				videoMu.Unlock()
				return
			}
			videoMu.Lock()
			sentVid[hdr.Seq] = vs.payload
			videoMu.Unlock()
		}
	}()
	wg.Wait()

	if pubErr != nil {
		t.Fatalf("PublishWeightShard: %v", pubErr)
	}
	if videoErr != nil {
		t.Fatalf("PublishVideoFrame: %v", videoErr)
	}
	if pubRes.ChunksSent != 32 {
		t.Fatalf("expected 32 x 16 KiB Merkle leaves, got %d", pubRes.ChunksSent)
	}
	if pubRes.SHA256Hex != wantSHA256Hex {
		t.Fatalf("publish SHA-256 mismatch: got %s, want %s", pubRes.SHA256Hex, wantSHA256Hex)
	}
	if pubRes.FramesDelivered != 32*numMembers || pubRes.FramesPruned != 0 {
		t.Fatalf("expected 160 delivered / 0 pruned weight leaves, got %d / %d", pubRes.FramesDelivered, pubRes.FramesPruned)
	}

	// 5. All 5 authorized members concurrently decrypt, Merkle-verify, reassemble the exact 512 KiB
	// SHA-256 weight shard, AND decrypt all expected SVC video frames!
	var subWG sync.WaitGroup
	subErrs := make(chan error, numMembers)
	for _, m := range members {
		m := m
		subWG.Add(1)
		go func() {
			defer subWG.Done()
			reassembler, err := NewUFTWeightReassembler(pubRes.Manifest, pinnedPubIDHex, shardID)
			if err != nil {
				subErrs <- fmt.Errorf("%s NewUFTWeightReassembler: %w", m.node.NodeID, err)
				return
			}
			gotVideos := 0
			wantVideos := 6
			if m.constrained {
				wantVideos = 2
			}
			for len(m.ch) > 0 {
				raw := <-m.ch
				hdr, _, err := UnmarshalUFTv2Frame(raw)
				if err != nil {
					subErrs <- fmt.Errorf("%s UnmarshalUFTv2Frame: %w", m.node.NodeID, err)
					return
				}
				switch hdr.StreamClass {
				case UFTv2ClassAIWeightDAG:
					if _, _, _, err := m.node.ReceiveWeightLeaf(raw, "", reassembler); err != nil {
						subErrs <- fmt.Errorf("%s ReceiveWeightLeaf: %w", m.node.NodeID, err)
						return
					}
				case UFTv2ClassLiveVideo:
					if m.constrained && hdr.TemporalLayer != 0 {
						subErrs <- fmt.Errorf("%s constrained member received T%d video", m.node.NodeID, hdr.TemporalLayer)
						return
					}
					vHdr, vPlain, err := m.node.ReceiveVideoFrame(raw, "")
					if err != nil {
						subErrs <- fmt.Errorf("%s ReceiveVideoFrame: %w", m.node.NodeID, err)
						return
					}
					if !bytes.Equal(vPlain, sentVid[vHdr.Seq]) {
						subErrs <- fmt.Errorf("%s video seq=%d payload mismatch", m.node.NodeID, vHdr.Seq)
						return
					}
					gotVideos++
				default:
					subErrs <- fmt.Errorf("%s unexpected stream class 0x%02x", m.node.NodeID, hdr.StreamClass)
					return
				}
			}

			if gotVideos != wantVideos {
				subErrs <- fmt.Errorf("%s video count=%d, want %d", m.node.NodeID, gotVideos, wantVideos)
				return
			}
			reassembled, err := reassembler.Assemble()
			if err != nil {
				subErrs <- fmt.Errorf("%s Assemble: %w", m.node.NodeID, err)
				return
			}
			gotSum := sha256.Sum256(reassembled)
			if hex.EncodeToString(gotSum[:]) != wantSHA256Hex {
				subErrs <- fmt.Errorf("%s SHA-256 mismatch: got %x, want %s", m.node.NodeID, gotSum, wantSHA256Hex)
				return
			}
		}()
	}
	subWG.Wait()
	close(subErrs)
	for err := range subErrs {
		t.Fatal(err)
	}

	// 6. FAIL-CLOSED: 1-bit tampered leaf MUST be rejected!
	// (a) 1-bit flip inside weight leaf data (even when validly SFrame-encrypted!) -> BLAKE2b Merkle check rejects!
	t.Run("FailClosed_OneBitTamperedWeightLeaf", func(t *testing.T) {
		tamperReassembler, err := NewUFTWeightReassembler(pubRes.Manifest, pinnedPubIDHex, shardID)
		if err != nil {
			t.Fatalf("NewUFTWeightReassembler: %v", err)
		}
		proof0, err := pubRes.DAG.ProveChunk(0)
		if err != nil {
			t.Fatalf("ProveChunk(0): %v", err)
		}
		tamperedChunk := append([]byte(nil), weightShard[:SwarmChunkSize]...)
		tamperedChunk[len(tamperedChunk)/2] ^= 0x01 // exact 1-bit flip

		meta := UFTWeightLeafMeta{
			ModelID:    modelID,
			ShardID:    shardID,
			RootHex:    pubRes.RootHex,
			ChunkIndex: 0,
			ChunkCount: pubRes.ChunksSent,
			ByteLength: pubRes.ByteLength,
			Proof:      *proof0,
		}
		tamperedPlain, err := MarshalUFTWeightLeaf(meta, tamperedChunk)
		if err != nil {
			t.Fatalf("MarshalUFTWeightLeaf: %v", err)
		}

		epoch := pubGroup.CurrentEpoch()
		k, s, err := pubGroup.ExportSFrameKey(publisherID, epoch)
		if err != nil {
			t.Fatalf("ExportSFrameKey: %v", err)
		}
		seq := publisher.seq.Add(1)
		hdr := UFTv2Header{
			Version:     UFTv2Version,
			StreamClass: UFTv2ClassAIWeightDAG,
			Epoch:       uint32(epoch),
			SenderKID:   publisherKID,
			Seq:         seq,
			Flags:       UFTv2FlagMerkleLeaf,
		}
		ct, err := SFrameEncrypt(k, s, uint64(publisherKID), seq, hdr.MarshalAAD(), tamperedPlain)
		if err != nil {
			t.Fatalf("SFrameEncrypt: %v", err)
		}
		wire, err := MarshalUFTv2Frame(hdr, ct)
		if err != nil {
			t.Fatalf("MarshalUFTv2Frame: %v", err)
		}

		if _, _, _, err := members[0].node.ReceiveWeightLeaf(wire, "", tamperReassembler); err == nil {
			t.Fatal("FAIL-CLOSED VIOLATION: 1-bit tampered weight leaf passed BLAKE2b Merkle verification")
		}
		if tamperReassembler.ReceivedCount() != 0 {
			t.Fatalf("expected 0 accepted chunks after tamper rejection, got %d", tamperReassembler.ReceivedCount())
		}

		// (b) 1-bit flip on wire ciphertext -> SFrame AES-256-GCM rejects!
		wireTampered := append([]byte(nil), wire...)
		wireTampered[len(wireTampered)-1] ^= 0x01
		if _, _, _, err := members[0].node.ReceiveWeightLeaf(wireTampered, "", tamperReassembler); err == nil {
			t.Fatal("FAIL-CLOSED VIOLATION: 1-bit wire-tampered SFrame ciphertext was accepted")
		}
	})

	// 7. PCS: Remove member-3 via PQ-MLS RemoveMember -> member-3 CANNOT decrypt subsequent weight epochs!
	t.Run("PCS_RemovedMemberCannotDecryptNextWeightEpoch", func(t *testing.T) {
		revokedIdx := 2 // mesh-member-3
		revokedID := members[revokedIdx].node.NodeID
		oldEpoch := pubGroup.CurrentEpoch()

		removeCommit, err := pubGroup.RemoveMember(revokedID)
		if err != nil {
			t.Fatalf("RemoveMember(%s): %v", revokedID, err)
		}
		newEpoch := pubGroup.CurrentEpoch()
		if newEpoch != oldEpoch+1 {
			t.Fatalf("expected epoch %d, got %d", oldEpoch+1, newEpoch)
		}

		for i, m := range members {
			err := m.node.Group.ProcessCommit(removeCommit)
			if i == revokedIdx {
				if err == nil {
					t.Fatalf("revoked member %s MUST fail ProcessCommit", revokedID)
				}
				continue
			}
			if err != nil {
				t.Fatalf("authorized member %s ProcessCommit(remove %s): %v", m.node.NodeID, revokedID, err)
			}
		}

		// Note: we deliberately keep revoked member subscribed on the blind relay to prove
		// that even when the zero-knowledge relay still fans out the ciphertext frames,
		// the revoked member CANNOT decrypt epoch+1 weight leaves!
		nextShard := make([]byte, 32*1024) // 2 x 16 KiB leaves
		if _, err := io.ReadFull(rand.Reader, nextShard); err != nil {
			t.Fatalf("generate next epoch shard: %v", err)
		}
		nextWantSum := sha256.Sum256(nextShard)
		nextWantHex := hex.EncodeToString(nextWantSum[:])

		nextRes, err := publisher.PublishWeightShard(modelID, "expert-layer13-pcs", "puc-q4", "sha256:georefine-tok-v1", ShardKindExpert, nextShard)
		if err != nil {
			t.Fatalf("PublishWeightShard(next epoch): %v", err)
		}
		if nextRes.Epoch != newEpoch {
			t.Fatalf("expected publish epoch %d, got %d", newEpoch, nextRes.Epoch)
		}

		// Authorized remaining 4 members decrypt, Merkle-verify, and reassemble bit-exact
		for i, m := range members {
			if i == revokedIdx {
				continue
			}
			reassembler, err := NewUFTWeightReassembler(nextRes.Manifest, pinnedPubIDHex, nextRes.ShardID)
			if err != nil {
				t.Fatalf("%s NewUFTWeightReassembler(next): %v", m.node.NodeID, err)
			}
			for len(m.ch) > 0 {
				raw := <-m.ch
				if _, _, _, err := m.node.ReceiveWeightLeaf(raw, "", reassembler); err != nil {
					t.Fatalf("authorized member %s failed on epoch %d leaf: %v", m.node.NodeID, newEpoch, err)
				}
			}
			got, err := reassembler.Assemble()
			if err != nil {
				t.Fatalf("authorized member %s Assemble(next): %v", m.node.NodeID, err)
			}
			sum := sha256.Sum256(got)
			if hex.EncodeToString(sum[:]) != nextWantHex {
				t.Fatalf("authorized member %s SHA-256 mismatch on epoch %d", m.node.NodeID, newEpoch)
			}
		}

		// Revoked member receives raw ciphertexts from the blind relay, but MUST fail decryption
		// both via normal ReceiveWeightLeaf (no new epoch key) AND via forced old-epoch key attempt!
		revoked := members[revokedIdx]
		revokedReassembler, err := NewUFTWeightReassembler(nextRes.Manifest, pinnedPubIDHex, nextRes.ShardID)
		if err != nil {
			t.Fatalf("revoked NewUFTWeightReassembler: %v", err)
		}
		oldKey, oldSalt, err := revoked.node.Group.ExportSFrameKey(publisherID, oldEpoch)
		if err != nil {
			t.Fatalf("revoked ExportSFrameKey(oldEpoch): %v", err)
		}
		revokedFrames := 0
		for len(revoked.ch) > 0 {
			raw := <-revoked.ch
			revokedFrames++
			if _, _, _, err := revoked.node.ReceiveWeightLeaf(raw, "", revokedReassembler); err == nil {
				t.Fatalf("PCS VIOLATION: revoked member %s decrypted epoch %d weight leaf", revokedID, newEpoch)
			}
			hdr, ct, err := UnmarshalUFTv2Frame(raw)
			if err != nil {
				t.Fatalf("UnmarshalUFTv2Frame: %v", err)
			}
			if _, err := SFrameDecrypt(oldKey, oldSalt, uint64(hdr.SenderKID), hdr.Seq, hdr.MarshalAAD(), ct); err == nil {
				t.Fatalf("PCS VIOLATION: revoked member %s decrypted epoch %d leaf using old epoch %d key", revokedID, newEpoch, oldEpoch)
			}
		}
		if revokedFrames != nextRes.ChunksSent {
			t.Fatalf("expected revoked member to observe %d blind relay frames, got %d", nextRes.ChunksSent, revokedFrames)
		}
	})
}
