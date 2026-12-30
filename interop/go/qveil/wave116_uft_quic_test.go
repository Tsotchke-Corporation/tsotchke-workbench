package qveil

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestWave116_LiveQUICDatagramUFTv2FanOutAndSVCPruning(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	// 1. Spin up a real zero-knowledge UFTQUICServer on 127.0.0.1:0 (holds ZERO keys).
	srv, err := ListenUFTQUICServer("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenUFTQUICServer: %v", err)
	}
	defer func() {
		if err := srv.Close(); err != nil {
			t.Errorf("srv.Close: %v", err)
		}
	}()
	addr := srv.Addr().String()

	// 2. Establish a PQ-MLS group across 1 publisher + 4 subscribers (relay is NOT a member).
	const (
		groupID   = "wave116-live-svc-room"
		pubID     = "publisher-alice"
		senderKID = uint32(0x116A0001)
	)
	subIDs := []string{"sub-t0-a", "sub-t0-b", "sub-full-a", "sub-full-b"}

	pubGroup, err := NewPQMLSGroup(groupID, pubID)
	if err != nil {
		t.Fatalf("NewPQMLSGroup: %v", err)
	}
	subGroups := make(map[string]*PQMLSGroup, len(subIDs))
	for _, id := range subIDs {
		leaf, err := GeneratePQMLSLeafKeyPair(id)
		if err != nil {
			t.Fatalf("GeneratePQMLSLeafKeyPair(%s): %v", id, err)
		}
		commit, welcome, err := pubGroup.AddMember(id, leaf.Public)
		if err != nil {
			t.Fatalf("AddMember(%s): %v", id, err)
		}
		for existingID, existingGroup := range subGroups {
			if err := existingGroup.ProcessCommit(commit); err != nil {
				t.Fatalf("ProcessCommit(%s): %v", existingID, err)
			}
		}
		joined, err := JoinPQMLSGroup(welcome, leaf)
		if err != nil {
			t.Fatalf("JoinPQMLSGroup(%s): %v", id, err)
		}
		subGroups[id] = joined
	}

	epoch := pubGroup.CurrentEpoch()
	pubKey, pubSalt, err := pubGroup.ExportSFrameKey(pubID, epoch)
	if err != nil {
		t.Fatalf("publisher ExportSFrameKey: %v", err)
	}

	// Verify each subscriber independently derives the exact same SFrame key & salt.
	subKeys := make(map[string][32]byte, len(subIDs))
	subSalts := make(map[string][12]byte, len(subIDs))
	for _, id := range subIDs {
		k, s, err := subGroups[id].ExportSFrameKey(pubID, epoch)
		if err != nil {
			t.Fatalf("subscriber %s ExportSFrameKey: %v", id, err)
		}
		if k != pubKey || s != pubSalt {
			t.Fatalf("subscriber %s SFrame key/salt mismatch with publisher", id)
		}
		subKeys[id] = k
		subSalts[id] = s
	}

	// 3. Connect 1 publisher, 2 constrained T0-only subscribers, 2 full-bandwidth T0+T1+T2 subscribers,
	//    and 1 malicious publisher that sends garbage/malformed datagrams.
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()

	pubClient, err := DialUFTQUICClient(dialCtx, addr, UFTQUICControlRequest{
		Role: UFTQUICRolePublisher,
	})
	if err != nil {
		t.Fatalf("DialUFTQUICClient(publisher): %v", err)
	}
	defer pubClient.Close()

	maliciousClient, err := DialUFTQUICClient(dialCtx, addr, UFTQUICControlRequest{
		Role: UFTQUICRolePublisher,
	})
	if err != nil {
		t.Fatalf("DialUFTQUICClient(malicious): %v", err)
	}
	defer maliciousClient.Close()

	type subSpec struct {
		id          string
		maxSpatial  uint8
		maxTemporal uint8
		client      *UFTQUICClient
	}
	subs := []*subSpec{
		{id: "sub-t0-a", maxSpatial: 0, maxTemporal: 0},
		{id: "sub-t0-b", maxSpatial: 0, maxTemporal: 0},
		{id: "sub-full-a", maxSpatial: 2, maxTemporal: 2},
		{id: "sub-full-b", maxSpatial: 2, maxTemporal: 2},
	}
	for _, sub := range subs {
		c, err := DialUFTQUICClient(dialCtx, addr, UFTQUICControlRequest{
			Role:        UFTQUICRoleSubscriber,
			MaxSpatial:  sub.maxSpatial,
			MaxTemporal: sub.maxTemporal,
		})
		if err != nil {
			t.Fatalf("DialUFTQUICClient(%s): %v", sub.id, err)
		}
		sub.client = c
		defer c.Close()
	}

	// 4. Construct SFrame-encrypted UFTv2 test frames:
	//    - Video T0 keyframes/base frames (Spatial=0, Temporal=0)
	//    - Video T1 enhancement frames (Spatial=0, Temporal=1)
	//    - Video T2 high-fps enhancement frames (Spatial=1, Temporal=2)
	//    - AIWeightDAG (0x04) tensor delta frames at T0 (Spatial=0, Temporal=0) and T2 (Spatial=1, Temporal=2)
	type testFrame struct {
		hdr       UFTv2Header
		plaintext []byte
		wire      []byte
	}
	var frames []testFrame
	var seq uint64
	addFrame := func(class uint8, spatial, temporal, flags uint8, payload string) {
		seq++
		hdr := UFTv2Header{
			Version:       UFTv2Version,
			StreamClass:   class,
			Epoch:         uint32(epoch),
			SenderKID:     senderKID,
			Seq:           seq,
			SpatialLayer:  spatial,
			TemporalLayer: temporal,
			Flags:         flags,
		}
		pt := []byte(payload)
		ct, err := SFrameEncrypt(pubKey, pubSalt, uint64(hdr.SenderKID), hdr.Seq, hdr.MarshalAAD(), pt)
		if err != nil {
			t.Fatalf("SFrameEncrypt(seq=%d): %v", seq, err)
		}
		wire, err := MarshalUFTv2Frame(hdr, ct)
		if err != nil {
			t.Fatalf("MarshalUFTv2Frame(seq=%d): %v", seq, err)
		}
		frames = append(frames, testFrame{hdr: hdr, plaintext: pt, wire: wire})
	}

	for i := 0; i < 4; i++ {
		addFrame(UFTv2ClassLiveVideo, 0, 0, UFTv2FlagKeyframe, fmt.Sprintf("video-T0-base-%d", i))
		addFrame(UFTv2ClassLiveVideo, 0, 1, 0, fmt.Sprintf("video-T1-enh-%d", i))
		addFrame(UFTv2ClassLiveVideo, 1, 2, 0, fmt.Sprintf("video-T2-hi-%d", i))
		addFrame(UFTv2ClassAIWeightDAG, 0, 0, UFTv2FlagMerkleLeaf, fmt.Sprintf("ai-weight-dag-T0-shard-%d", i))
		addFrame(UFTv2ClassAIWeightDAG, 1, 2, UFTv2FlagMerkleLeaf, fmt.Sprintf("ai-weight-dag-T2-shard-%d", i))
	}

	expectedBySeq := make(map[uint64]testFrame, len(frames))
	expectedT0Count := 0
	for _, f := range frames {
		expectedBySeq[f.hdr.Seq] = f
		if f.hdr.TemporalLayer == 0 && f.hdr.SpatialLayer == 0 {
			expectedT0Count++
		}
	}
	expectedFullCount := len(frames)

	// 5. Start subscriber receiver goroutines.
	type subResult struct {
		received map[uint64]UFTv2Header
		err      error
	}
	results := make([]subResult, len(subs))
	var recvWG sync.WaitGroup
	recvCtx, recvCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer recvCancel()

	for idx, sub := range subs {
		expectedCount := expectedFullCount
		if sub.maxTemporal == 0 && sub.maxSpatial == 0 {
			expectedCount = expectedT0Count
		}
		recvWG.Add(1)
		go func(i int, s *subSpec, want int) {
			defer recvWG.Done()
			got := make(map[uint64]UFTv2Header, want)
			k := subKeys[s.id]
			salt := subSalts[s.id]

			for len(got) < want {
				raw, err := s.client.ReceiveUFTFrame(recvCtx)
				if err != nil {
					results[i] = subResult{received: got, err: fmt.Errorf("%s: received %d/%d frames before error: %w", s.id, len(got), want, err)}
					return
				}
				hdr, ct, err := UnmarshalUFTv2Frame(raw)
				if err != nil {
					results[i] = subResult{received: got, err: fmt.Errorf("%s: UnmarshalUFTv2Frame failed: %w", s.id, err)}
					return
				}
				if hdr.TemporalLayer > s.maxTemporal || hdr.SpatialLayer > s.maxSpatial {
					results[i] = subResult{received: got, err: fmt.Errorf("%s: SVC layer leak! got (S=%d,T=%d) exceeding max (S=%d,T=%d)",
						s.id, hdr.SpatialLayer, hdr.TemporalLayer, s.maxSpatial, s.maxTemporal)}
					return
				}
				plain, err := SFrameDecrypt(k, salt, uint64(hdr.SenderKID), hdr.Seq, hdr.MarshalAAD(), ct)
				if err != nil {
					results[i] = subResult{received: got, err: fmt.Errorf("%s: SFrameDecrypt(seq=%d) failed: %w", s.id, hdr.Seq, err)}
					return
				}
				exp, ok := expectedBySeq[hdr.Seq]
				if !ok {
					results[i] = subResult{received: got, err: fmt.Errorf("%s: unexpected seq=%d", s.id, hdr.Seq)}
					return
				}
				if !bytes.Equal(plain, exp.plaintext) {
					results[i] = subResult{received: got, err: fmt.Errorf("%s: plaintext mismatch on seq=%d: got %q, want %q", s.id, hdr.Seq, plain, exp.plaintext)}
					return
				}
				got[hdr.Seq] = hdr
			}

			// For constrained T0-only subscribers, wait briefly to prove ZERO T1/T2 frames leak after T0 completes.
			if s.maxTemporal == 0 {
				leakCtx, leakCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
				extra, err := s.client.ReceiveUFTFrame(leakCtx)
				leakCancel()
				if err == nil {
					hdr, _, uErr := UnmarshalUFTv2Frame(extra)
					results[i] = subResult{received: got, err: fmt.Errorf("%s: unexpected extra datagram leaked (unmarshalErr=%v, hdr=%+v)", s.id, uErr, hdr)}
					return
				}
			}

			results[i] = subResult{received: got}
		}(idx, sub, expectedCount)
	}

	// 6. Send malformed/garbage datagrams from the malicious client BEFORE and INTERLEAVED with valid frames.
	badVersion := make([]byte, UFTv2WireHeaderSize+8)
	badVersion[0] = 99 // invalid version
	badVersion[1] = UFTv2ClassLiveVideo
	binary.BigEndian.PutUint32(badVersion[UFTv2AADHeaderSize:UFTv2WireHeaderSize], 8)

	badClass := make([]byte, UFTv2WireHeaderSize+8)
	badClass[0] = UFTv2Version
	badClass[1] = 0xFE // invalid stream class
	binary.BigEndian.PutUint32(badClass[UFTv2AADHeaderSize:UFTv2WireHeaderSize], 8)

	badLen := make([]byte, UFTv2WireHeaderSize+8)
	badLen[0] = UFTv2Version
	badLen[1] = UFTv2ClassLiveVideo
	binary.BigEndian.PutUint32(badLen[UFTv2AADHeaderSize:UFTv2WireHeaderSize], 999) // length mismatch

	malformedDatagrams := [][]byte{
		[]byte("short"),
		[]byte{0x00, 0x01, 0x02, 0x03},
		badVersion,
		badClass,
		badLen,
	}
	for _, bad := range malformedDatagrams {
		if err := maliciousClient.SendUFTFrame(bad); err != nil {
			t.Fatalf("maliciousClient.SendUFTFrame: %v", err)
		}
	}

	// 7. Stream all valid encrypted UFTv2 frames from the publisher over real UDP/QUIC datagrams.
	for i, f := range frames {
		if err := pubClient.SendUFTFrame(f.wire); err != nil {
			t.Fatalf("pubClient.SendUFTFrame(seq=%d): %v", f.hdr.Seq, err)
		}
		if i%5 == 0 {
			_ = maliciousClient.SendUFTFrame(badLen)
		}
		// Slight pacing avoids loopback UDP socket buffer drops under -race.
		time.Sleep(2 * time.Millisecond)
	}

	recvWG.Wait()

	for idx, sub := range subs {
		res := results[idx]
		if res.err != nil {
			t.Fatalf("subscriber %s failed: %v", sub.id, res.err)
		}
		if sub.maxTemporal == 0 {
			if len(res.received) != expectedT0Count {
				t.Fatalf("constrained subscriber %s got %d frames, want %d T0-only frames", sub.id, len(res.received), expectedT0Count)
			}
			for _, hdr := range res.received {
				if hdr.TemporalLayer != 0 || hdr.SpatialLayer != 0 {
					t.Fatalf("constrained subscriber %s received non-T0 frame: %+v", sub.id, hdr)
				}
			}
		} else {
			if len(res.received) != expectedFullCount {
				t.Fatalf("full subscriber %s got %d frames, want %d", sub.id, len(res.received), expectedFullCount)
			}
			var sawVideoT0, sawVideoT1, sawVideoT2, sawAIWeightT0, sawAIWeightT2 bool
			for _, hdr := range res.received {
				switch {
				case hdr.StreamClass == UFTv2ClassLiveVideo && hdr.TemporalLayer == 0:
					sawVideoT0 = true
				case hdr.StreamClass == UFTv2ClassLiveVideo && hdr.TemporalLayer == 1:
					sawVideoT1 = true
				case hdr.StreamClass == UFTv2ClassLiveVideo && hdr.TemporalLayer == 2:
					sawVideoT2 = true
				case hdr.StreamClass == UFTv2ClassAIWeightDAG && hdr.TemporalLayer == 0:
					sawAIWeightT0 = true
				case hdr.StreamClass == UFTv2ClassAIWeightDAG && hdr.TemporalLayer == 2:
					sawAIWeightT2 = true
				}
			}
			if !sawVideoT0 || !sawVideoT1 || !sawVideoT2 || !sawAIWeightT0 || !sawAIWeightT2 {
				t.Fatalf("full subscriber %s missing expected classes/layers: video(%v,%v,%v) aiDAG(%v,%v)",
					sub.id, sawVideoT0, sawVideoT1, sawVideoT2, sawAIWeightT0, sawAIWeightT2)
			}
		}
	}

	stats := srv.Stats()
	if stats.DroppedMalformed < uint64(len(malformedDatagrams)) {
		t.Fatalf("expected at least %d dropped malformed datagrams, got %d", len(malformedDatagrams), stats.DroppedMalformed)
	}
	if stats.PrunedDatagrams == 0 {
		t.Fatalf("expected non-zero SVC-pruned datagrams for constrained T0 subscribers, got 0")
	}

	// 8. Tear down all clients and server cleanly and verify zero goroutine leaks.
	_ = pubClient.Close()
	_ = maliciousClient.Close()
	for _, sub := range subs {
		_ = sub.client.Close()
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+4 {
		t.Fatalf("goroutine leak detected after Close: before=%d after=%d", baseGoroutines, after)
	}
}
