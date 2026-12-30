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

func TestWave117_UFTQUICServerHighConcurrencyAdversarialStress(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	// 1. Start a live zero-knowledge UFTQUICServer on 127.0.0.1:0 (holds ZERO keys).
	srv, err := ListenUFTQUICServer("127.0.0.1:0", UFTQUICServerConfig{})
	if err != nil {
		t.Fatalf("ListenUFTQUICServer: %v", err)
	}
	defer func() {
		if err := srv.Close(); err != nil {
			t.Errorf("srv.Close: %v", err)
		}
	}()
	addr := srv.Addr().String()

	// 2. Establish a PQ-MLS group across 1 publisher + 12 concurrent subscribers
	//    (6 constrained T0-only + 6 full-bandwidth). The relay is NOT a member.
	const (
		groupID       = "wave117-qveild-uft-stress-room"
		pubID         = "publisher-wave117"
		senderKID     = uint32(0x117B0001)
		numT0Subs     = 6
		numFullSubs   = 6
		numAdvClients = 2
		totalSubs     = numT0Subs + numFullSubs
	)

	type subSpec struct {
		id          string
		maxSpatial  uint8
		maxTemporal uint8
		client      *UFTQUICClient
	}
	subs := make([]*subSpec, 0, totalSubs)
	for i := 0; i < numT0Subs; i++ {
		subs = append(subs, &subSpec{
			id:          fmt.Sprintf("sub-t0-%02d", i),
			maxSpatial:  0,
			maxTemporal: 0,
		})
	}
	for i := 0; i < numFullSubs; i++ {
		subs = append(subs, &subSpec{
			id:          fmt.Sprintf("sub-full-%02d", i),
			maxSpatial:  2,
			maxTemporal: 2,
		})
	}

	pubGroup, err := NewPQMLSGroup(groupID, pubID)
	if err != nil {
		t.Fatalf("NewPQMLSGroup: %v", err)
	}
	subGroups := make(map[string]*PQMLSGroup, totalSubs)
	for _, sub := range subs {
		leaf, err := GeneratePQMLSLeafKeyPair(sub.id)
		if err != nil {
			t.Fatalf("GeneratePQMLSLeafKeyPair(%s): %v", sub.id, err)
		}
		commit, welcome, err := pubGroup.AddMember(sub.id, leaf.Public)
		if err != nil {
			t.Fatalf("AddMember(%s): %v", sub.id, err)
		}
		for existingID, existingGroup := range subGroups {
			if err := existingGroup.ProcessCommit(commit); err != nil {
				t.Fatalf("ProcessCommit(%s): %v", existingID, err)
			}
		}
		joined, err := JoinPQMLSGroup(welcome, leaf)
		if err != nil {
			t.Fatalf("JoinPQMLSGroup(%s): %v", sub.id, err)
		}
		subGroups[sub.id] = joined
	}

	epoch := pubGroup.CurrentEpoch()
	pubKey, pubSalt, err := pubGroup.ExportSFrameKey(pubID, epoch)
	if err != nil {
		t.Fatalf("publisher ExportSFrameKey: %v", err)
	}

	subKeys := make(map[string][32]byte, totalSubs)
	subSalts := make(map[string][12]byte, totalSubs)
	for _, sub := range subs {
		k, s, err := subGroups[sub.id].ExportSFrameKey(pubID, epoch)
		if err != nil {
			t.Fatalf("subscriber %s ExportSFrameKey: %v", sub.id, err)
		}
		if k != pubKey || s != pubSalt {
			t.Fatalf("subscriber %s SFrame key/salt mismatch with publisher", sub.id)
		}
		subKeys[sub.id] = k
		subSalts[sub.id] = s
	}

	// 3. Dial 1 publisher, 12 concurrent subscribers, and 2 adversarial clients over real UDP/QUIC.
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer dialCancel()

	pubClient, err := DialUFTQUICClient(dialCtx, addr, UFTQUICControlRequest{
		Role: UFTQUICRolePublisher,
	})
	if err != nil {
		t.Fatalf("DialUFTQUICClient(publisher): %v", err)
	}
	defer pubClient.Close()

	advClients := make([]*UFTQUICClient, numAdvClients)
	for i := 0; i < numAdvClients; i++ {
		ac, err := DialUFTQUICClient(dialCtx, addr, UFTQUICControlRequest{
			Role: UFTQUICRolePublisher,
		})
		if err != nil {
			t.Fatalf("DialUFTQUICClient(adversary-%d): %v", i, err)
		}
		advClients[i] = ac
		defer ac.Close()
	}

	var dialWG sync.WaitGroup
	dialErrs := make([]error, totalSubs)
	for idx, sub := range subs {
		dialWG.Add(1)
		go func(i int, s *subSpec) {
			defer dialWG.Done()
			c, err := DialUFTQUICClient(dialCtx, addr, UFTQUICControlRequest{
				Role:        UFTQUICRoleSubscriber,
				MaxSpatial:  s.maxSpatial,
				MaxTemporal: s.maxTemporal,
			})
			if err != nil {
				dialErrs[i] = fmt.Errorf("DialUFTQUICClient(%s): %w", s.id, err)
				return
			}
			s.client = c
		}(idx, sub)
	}
	dialWG.Wait()
	for _, err := range dialErrs {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, sub := range subs {
		defer sub.client.Close()
	}

	// 4. Build 120 PQ-MLS SFrame-encrypted UFTv2 frames (video T0/T1/T2 + AI-weight DAG T0/T2).
	type testFrame struct {
		hdr       UFTv2Header
		plaintext []byte
		wire      []byte
	}
	const rounds = 24 // 24 * 5 = 120 frames
	frames := make([]testFrame, 0, rounds*5)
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

	for r := 0; r < rounds; r++ {
		addFrame(UFTv2ClassLiveVideo, 0, 0, UFTv2FlagKeyframe, fmt.Sprintf("w117-video-T0-keyframe-%03d", r))
		addFrame(UFTv2ClassLiveVideo, 0, 1, 0, fmt.Sprintf("w117-video-T1-enh-%03d", r))
		addFrame(UFTv2ClassLiveVideo, 1, 2, 0, fmt.Sprintf("w117-video-T2-hi-%03d", r))
		addFrame(UFTv2ClassAIWeightDAG, 0, 0, UFTv2FlagMerkleLeaf, fmt.Sprintf("w117-ai-weight-T0-shard-%03d", r))
		addFrame(UFTv2ClassAIWeightDAG, 1, 2, UFTv2FlagMerkleLeaf, fmt.Sprintf("w117-ai-weight-T2-shard-%03d", r))
	}
	if len(frames) != 120 {
		t.Fatalf("expected 120 frames, built %d", len(frames))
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

	// 5. Launch 12 concurrent subscriber receiver goroutines.
	type subResult struct {
		received map[uint64]UFTv2Header
		err      error
	}
	results := make([]subResult, totalSubs)
	var recvWG sync.WaitGroup
	recvCtx, recvCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer recvCancel()

	for idx, sub := range subs {
		want := expectedFullCount
		if sub.maxTemporal == 0 && sub.maxSpatial == 0 {
			want = expectedT0Count
		}
		recvWG.Add(1)
		go func(i int, s *subSpec, expected int) {
			defer recvWG.Done()
			got := make(map[uint64]UFTv2Header, expected)
			k := subKeys[s.id]
			salt := subSalts[s.id]

			for len(got) < expected {
				raw, err := s.client.ReceiveUFTFrame(recvCtx)
				if err != nil {
					results[i] = subResult{
						received: got,
						err:      fmt.Errorf("%s: received %d/%d frames before error: %w", s.id, len(got), expected, err),
					}
					return
				}
				hdr, ct, err := UnmarshalUFTv2Frame(raw)
				if err != nil {
					results[i] = subResult{
						received: got,
						err:      fmt.Errorf("%s: UnmarshalUFTv2Frame failed: %w", s.id, err),
					}
					return
				}
				if hdr.TemporalLayer > s.maxTemporal || hdr.SpatialLayer > s.maxSpatial {
					results[i] = subResult{
						received: got,
						err: fmt.Errorf("%s: SVC layer leak! got (S=%d,T=%d) > max (S=%d,T=%d)",
							s.id, hdr.SpatialLayer, hdr.TemporalLayer, s.maxSpatial, s.maxTemporal),
					}
					return
				}
				plain, err := SFrameDecrypt(k, salt, uint64(hdr.SenderKID), hdr.Seq, hdr.MarshalAAD(), ct)
				if err != nil {
					results[i] = subResult{
						received: got,
						err:      fmt.Errorf("%s: SFrameDecrypt(seq=%d) failed: %w", s.id, hdr.Seq, err),
					}
					return
				}
				exp, ok := expectedBySeq[hdr.Seq]
				if !ok {
					results[i] = subResult{
						received: got,
						err:      fmt.Errorf("%s: unexpected seq=%d", s.id, hdr.Seq),
					}
					return
				}
				if !bytes.Equal(plain, exp.plaintext) {
					results[i] = subResult{
						received: got,
						err:      fmt.Errorf("%s: plaintext mismatch on seq=%d", s.id, hdr.Seq),
					}
					return
				}
				got[hdr.Seq] = hdr
			}

			// Verify zero T1/T2 leakage for constrained T0-only subscribers.
			if s.maxTemporal == 0 {
				leakCtx, leakCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
				extra, err := s.client.ReceiveUFTFrame(leakCtx)
				leakCancel()
				if err == nil {
					hdr, _, uErr := UnmarshalUFTv2Frame(extra)
					results[i] = subResult{
						received: got,
						err:      fmt.Errorf("%s: leaked extra datagram (unmarshalErr=%v, hdr=%+v)", s.id, uErr, hdr),
					}
					return
				}
			}

			results[i] = subResult{received: got}
		}(idx, sub, want)
	}

	// 6. Prepare adversarial payloads: malformed UFTv2 frames + oversized payloads.
	badVersion := make([]byte, UFTv2WireHeaderSize+16)
	badVersion[0] = 0x7F
	badVersion[1] = UFTv2ClassLiveVideo
	binary.BigEndian.PutUint32(badVersion[UFTv2AADHeaderSize:UFTv2WireHeaderSize], 16)

	badClass := make([]byte, UFTv2WireHeaderSize+16)
	badClass[0] = UFTv2Version
	badClass[1] = 0xEE
	binary.BigEndian.PutUint32(badClass[UFTv2AADHeaderSize:UFTv2WireHeaderSize], 16)

	badLen := make([]byte, UFTv2WireHeaderSize+16)
	badLen[0] = UFTv2Version
	badLen[1] = UFTv2ClassAIWeightDAG
	binary.BigEndian.PutUint32(badLen[UFTv2AADHeaderSize:UFTv2WireHeaderSize], 4096)

	truncated := []byte{UFTv2Version, UFTv2ClassLiveVideo, 0x00, 0x01, 0x02}
	oversized := bytes.Repeat([]byte{0xAA}, DefaultUFTQUICMaxDatagramSize+512)

	malformedPool := [][]byte{badVersion, badClass, badLen, truncated}

	// 7. Run 2 adversarial clients concurrently (firing >= 220 malformed datagrams + oversized probes)
	//    while the healthy publisher streams all 120 encrypted UFTv2 frames.
	var advWG sync.WaitGroup
	const malformedPerAdv = 120 // 2 * 120 = 240 malformed datagrams (>= 200 required)
	const oversizedPerAdv = 10
	for idx, ac := range advClients {
		advWG.Add(1)
		go func(advID int, client *UFTQUICClient) {
			defer advWG.Done()
			for i := 0; i < malformedPerAdv; i++ {
				payload := malformedPool[(i+advID)%len(malformedPool)]
				_ = client.SendUFTFrame(payload)
				if i%12 == 0 && i/12 < oversizedPerAdv {
					// Oversized datagram probe (rejected either at QUIC MTU or server MaxDatagramSize).
					_ = client.SendUFTFrame(oversized)
				}
				time.Sleep(1500 * time.Microsecond)
			}
		}(idx, ac)
	}

	for _, f := range frames {
		if err := pubClient.SendUFTFrame(f.wire); err != nil {
			t.Fatalf("pubClient.SendUFTFrame(seq=%d): %v", f.hdr.Seq, err)
		}
		// Pacing prevents loopback UDP socket buffer drops across 12 subscribers under -race.
		time.Sleep(4 * time.Millisecond)
	}

	advWG.Wait()
	recvWG.Wait()

	// 8. Verify 100% healthy subscriber delivery & strict SVC pruning.
	for idx, sub := range subs {
		res := results[idx]
		if res.err != nil {
			t.Fatalf("subscriber %s failed: %v", sub.id, res.err)
		}
		if sub.maxTemporal == 0 {
			if len(res.received) != expectedT0Count {
				t.Fatalf("constrained subscriber %s got %d frames, want %d", sub.id, len(res.received), expectedT0Count)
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

	// Wait briefly for any in-flight adversarial datagrams to be accounted by servePublisher.
	statsDeadline := time.Now().Add(2 * time.Second)
	var stats UFTQUICServerStats
	for time.Now().Before(statsDeadline) {
		stats = srv.Stats()
		if stats.DroppedMalformed >= 200 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if stats.DroppedMalformed < 200 {
		t.Fatalf("expected DroppedMalformed >= 200, got %d (full stats: %+v)", stats.DroppedMalformed, stats)
	}
	expectedMinPruned := uint64((expectedFullCount - expectedT0Count) * numT0Subs)
	if stats.PrunedDatagrams < expectedMinPruned {
		t.Fatalf("expected PrunedDatagrams >= %d, got %d", expectedMinPruned, stats.PrunedDatagrams)
	}

	t.Logf("Wave117 stress stats: received=%d forwarded=%d pruned=%d droppedMalformed=%d droppedOversized=%d droppedRateLimited=%d sendErrors=%d",
		stats.ReceivedDatagrams, stats.ForwardedDatagrams, stats.PrunedDatagrams,
		stats.DroppedMalformed, stats.DroppedOversized, stats.DroppedRateLimited, stats.SendErrors)

	// 9. Tear down all clients and server cleanly and verify zero goroutine leaks.
	_ = pubClient.Close()
	for _, ac := range advClients {
		_ = ac.Close()
	}
	for _, sub := range subs {
		_ = sub.client.Close()
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}

	leakDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(leakDeadline) {
		if runtime.NumGoroutine() <= baseGoroutines+6 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+6 {
		t.Fatalf("goroutine leak detected after Close: before=%d after=%d", baseGoroutines, after)
	}
}
