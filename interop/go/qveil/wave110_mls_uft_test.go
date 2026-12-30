package qveil

import (
	"bytes"
	"fmt"
	"testing"
)

func TestWave110_PQMLSGroupAndSFramePCS(t *testing.T) {
	const groupID = "qveil-room-wave110-mls"
	const senderID = "alice-broadcaster"
	const senderKID = uint64(0x11001)

	// 1. Create group with creator (alice)
	alice, err := NewPQMLSGroup(groupID, senderID)
	if err != nil {
		t.Fatalf("NewPQMLSGroup: %v", err)
	}
	if alice.CurrentEpoch() != 0 || alice.MemberCount() != 1 {
		t.Fatalf("expected epoch 0, 1 member; got epoch %d, %d members", alice.CurrentEpoch(), alice.MemberCount())
	}

	// 2. Add 5 members sequentially, propagating commits to existing members and welcomes to new ones
	memberNames := []string{"bob", "carol", "dave", "erin", "frank"}
	peers := make(map[string]*PQMLSGroup, len(memberNames))

	for i, name := range memberNames {
		leaf, err := GeneratePQMLSLeafKeyPair(name)
		if err != nil {
			t.Fatalf("GeneratePQMLSLeafKeyPair(%s): %v", name, err)
		}
		commit, welcome, err := alice.AddMember(name, leaf.Public)
		if err != nil {
			t.Fatalf("AddMember(%s): %v", name, err)
		}
		wantEpoch := uint64(i + 1)
		if commit.Epoch != wantEpoch || alice.CurrentEpoch() != wantEpoch {
			t.Fatalf("expected epoch %d after adding %s, got commit=%d alice=%d", wantEpoch, name, commit.Epoch, alice.CurrentEpoch())
		}

		// All previously joined peers process the commit
		for prevName, prevGroup := range peers {
			if err := prevGroup.ProcessCommit(commit); err != nil {
				t.Fatalf("peer %s ProcessCommit(add %s): %v", prevName, name, err)
			}
		}

		// Newly added member joins via PQMLSWelcome
		joined, err := JoinPQMLSGroup(welcome, leaf)
		if err != nil {
			t.Fatalf("JoinPQMLSGroup(%s): %v", name, err)
		}
		peers[name] = joined
	}

	if alice.MemberCount() != 6 || alice.CurrentEpoch() != 5 {
		t.Fatalf("expected 6 members at epoch 5, got %d members at epoch %d", alice.MemberCount(), alice.CurrentEpoch())
	}

	// 3. Export SFrame keys at epoch 5 and verify all 5 members decrypt Alice's frame bit-exact
	ep5 := alice.CurrentEpoch()
	aliceKey5, aliceSalt5, err := alice.ExportSFrameKey(senderID, ep5)
	if err != nil {
		t.Fatalf("alice ExportSFrameKey(ep5): %v", err)
	}

	meta5 := []byte("svc-meta:L0T0:ep5")
	plaintext5 := []byte("Wave 110 PQ-MLS + RFC 9605 SFrame encrypted media payload")
	ct5, err := SFrameEncrypt(aliceKey5, aliceSalt5, senderKID, 42, meta5, plaintext5)
	if err != nil {
		t.Fatalf("SFrameEncrypt(ep5): %v", err)
	}

	for name, peer := range peers {
		k, s, err := peer.ExportSFrameKey(senderID, ep5)
		if err != nil {
			t.Fatalf("peer %s ExportSFrameKey(ep5): %v", name, err)
		}
		if k != aliceKey5 || s != aliceSalt5 {
			t.Fatalf("peer %s derived mismatched SFrame key/salt at epoch %d", name, ep5)
		}
		got, err := SFrameDecrypt(k, s, senderKID, 42, meta5, ct5)
		if err != nil {
			t.Fatalf("peer %s SFrameDecrypt(ep5): %v", name, err)
		}
		if !bytes.Equal(got, plaintext5) {
			t.Fatalf("peer %s decrypted mismatch: got %q, want %q", name, got, plaintext5)
		}
	}

	// Verify AAD tamper resistance (modified metadata must fail authentication)
	tamperedMeta := []byte("svc-meta:L0T2:ep5")
	if _, err := SFrameDecrypt(aliceKey5, aliceSalt5, senderKID, 42, tamperedMeta, ct5); err == nil {
		t.Fatal("expected SFrameDecrypt to fail on tampered AAD metadata")
	}

	// 4. Remove "dave" -> advances epoch to 6 with Post-Compromise Security (PCS)
	removeCommit, err := alice.RemoveMember("dave")
	if err != nil {
		t.Fatalf("RemoveMember(dave): %v", err)
	}
	ep6 := alice.CurrentEpoch()
	if ep6 != 6 || alice.MemberCount() != 5 {
		t.Fatalf("expected epoch 6 and 5 members after removal, got epoch %d and %d members", ep6, alice.MemberCount())
	}

	// Remaining members process removal commit; removed member ("dave") MUST fail to process it
	for name, peer := range peers {
		err := peer.ProcessCommit(removeCommit)
		if name == "dave" {
			if err == nil {
				t.Fatal("removed member dave MUST NOT be able to process epoch 6 commit")
			}
			continue
		}
		if err != nil {
			t.Fatalf("remaining member %s ProcessCommit(remove dave): %v", name, err)
		}
	}

	// 5. Encrypt a new frame at epoch 6; remaining members decrypt, removed member fails!
	aliceKey6, aliceSalt6, err := alice.ExportSFrameKey(senderID, ep6)
	if err != nil {
		t.Fatalf("alice ExportSFrameKey(ep6): %v", err)
	}
	if aliceKey6 == aliceKey5 {
		t.Fatal("PCS violation: epoch 6 SFrame key must differ from epoch 5 key")
	}

	meta6 := []byte("svc-meta:L0T0:ep6-post-removal")
	plaintext6 := []byte("Confidential epoch 6 frame after revoking dave")
	ct6, err := SFrameEncrypt(aliceKey6, aliceSalt6, senderKID, 43, meta6, plaintext6)
	if err != nil {
		t.Fatalf("SFrameEncrypt(ep6): %v", err)
	}

	// Remaining members decrypt bit-exact
	for name, peer := range peers {
		if name == "dave" {
			continue
		}
		k, s, err := peer.ExportSFrameKey(senderID, ep6)
		if err != nil {
			t.Fatalf("remaining member %s ExportSFrameKey(ep6): %v", name, err)
		}
		got, err := SFrameDecrypt(k, s, senderKID, 43, meta6, ct6)
		if err != nil {
			t.Fatalf("remaining member %s SFrameDecrypt(ep6): %v", name, err)
		}
		if !bytes.Equal(got, plaintext6) {
			t.Fatalf("remaining member %s decrypted mismatch at ep6", name)
		}
	}

	// Removed member ("dave") cannot export epoch 6 key AND cannot decrypt epoch 6 ciphertext using epoch 5 key
	dave := peers["dave"]
	if _, _, err := dave.ExportSFrameKey(senderID, ep6); err == nil {
		t.Fatal("removed member dave must not have epoch 6 key")
	}
	daveOldKey, daveOldSalt, err := dave.ExportSFrameKey(senderID, ep5)
	if err != nil {
		t.Fatalf("dave ExportSFrameKey(ep5): %v", err)
	}
	if _, err := SFrameDecrypt(daveOldKey, daveOldSalt, senderKID, 43, meta6, ct6); err == nil {
		t.Fatal("PCS violation: removed member dave decrypted epoch 6 frame with old epoch 5 key")
	}
}

func TestWave110_UFTv2AllStreamClassesAndBlindMeshFanOut(t *testing.T) {
	// 1. Verify QVEIL-UFT v2 framing roundtrip across all 4 stream classes
	classes := []struct {
		name  string
		class uint8
		flags uint8
	}{
		{"LiveVideo", UFTv2ClassLiveVideo, UFTv2FlagKeyframe},
		{"WhisperV3", UFTv2ClassWhisperV3, UFTv2FlagCover},
		{"FileDrop", UFTv2ClassFileDrop, UFTv2FlagFEC},
		{"AIWeightDAG", UFTv2ClassAIWeightDAG, UFTv2FlagMerkleLeaf},
	}

	for i, tc := range classes {
		hdr := UFTv2Header{
			Version:       UFTv2Version,
			StreamClass:   tc.class,
			Epoch:         uint32(10 + i),
			SenderKID:     uint32(1000 + i),
			Seq:           uint64(500 + i),
			SpatialLayer:  uint8(i % 2),
			TemporalLayer: uint8(i % 3),
			Flags:         tc.flags,
		}
		payload := []byte("sframe-ciphertext-" + tc.name)
		wire, err := MarshalUFTv2Frame(hdr, payload)
		if err != nil {
			t.Fatalf("MarshalUFTv2Frame(%s): %v", tc.name, err)
		}
		gotHdr, gotPayload, err := UnmarshalUFTv2Frame(wire)
		if err != nil {
			t.Fatalf("UnmarshalUFTv2Frame(%s): %v", tc.name, err)
		}
		if gotHdr != hdr {
			t.Fatalf("%s header mismatch: got %+v, want %+v", tc.name, gotHdr, hdr)
		}
		if !bytes.Equal(gotPayload, payload) {
			t.Fatalf("%s payload mismatch", tc.name)
		}
	}

	// 2. Blind 1:N SVC Mesh Fan-Out to 10 viewers (5 constrained T0-only + 5 full-bandwidth T0+T1+T2)
	const groupID = "qveil-live-broadcast-10viewers"
	const senderID = "studio-encoder"
	const senderKID = uint32(0x7777)

	broadcaster, err := NewPQMLSGroup(groupID, senderID)
	if err != nil {
		t.Fatalf("NewPQMLSGroup: %v", err)
	}

	relay := NewBlindMeshRelay()
	type viewerState struct {
		id          string
		constrained bool
		group       *PQMLSGroup
		ch          <-chan []byte
	}
	viewers := make([]*viewerState, 0, 10)

	for i := 0; i < 10; i++ {
		vid := fmt.Sprintf("viewer-%02d", i)
		constrained := i < 5
		leaf, err := GeneratePQMLSLeafKeyPair(vid)
		if err != nil {
			t.Fatalf("GeneratePQMLSLeafKeyPair(%s): %v", vid, err)
		}
		commit, welcome, err := broadcaster.AddMember(vid, leaf.Public)
		if err != nil {
			t.Fatalf("AddMember(%s): %v", vid, err)
		}
		for _, existing := range viewers {
			if err := existing.group.ProcessCommit(commit); err != nil {
				t.Fatalf("viewer %s ProcessCommit: %v", existing.id, err)
			}
		}
		vGroup, err := JoinPQMLSGroup(welcome, leaf)
		if err != nil {
			t.Fatalf("JoinPQMLSGroup(%s): %v", vid, err)
		}
		maxTemp := uint8(2)
		if constrained {
			maxTemp = 0
		}
		ch, err := relay.Subscribe(vid, maxTemp, 2, 32)
		if err != nil {
			t.Fatalf("relay.Subscribe(%s): %v", vid, err)
		}
		viewers = append(viewers, &viewerState{
			id:          vid,
			constrained: constrained,
			group:       vGroup,
			ch:          ch,
		})
	}

	epoch := broadcaster.CurrentEpoch()
	sendKey, sendSalt, err := broadcaster.ExportSFrameKey(senderID, epoch)
	if err != nil {
		t.Fatalf("broadcaster ExportSFrameKey: %v", err)
	}

	// Broadcaster sends 6 frames: 2x T0, 2x T1, 2x T2
	type sentFrame struct {
		seq           uint64
		temporalLayer uint8
		plaintext     []byte
	}
	sent := []sentFrame{
		{seq: 1, temporalLayer: 0, plaintext: []byte("keyframe-T0-seq1")},
		{seq: 2, temporalLayer: 1, plaintext: []byte("enhance-T1-seq2")},
		{seq: 3, temporalLayer: 2, plaintext: []byte("enhance-T2-seq3")},
		{seq: 4, temporalLayer: 0, plaintext: []byte("baseframe-T0-seq4")},
		{seq: 5, temporalLayer: 1, plaintext: []byte("enhance-T1-seq5")},
		{seq: 6, temporalLayer: 2, plaintext: []byte("enhance-T2-seq6")},
	}
	expectedPlainBySeq := make(map[uint64][]byte, len(sent))

	for _, f := range sent {
		expectedPlainBySeq[f.seq] = f.plaintext
		flags := uint8(0)
		if f.seq == 1 {
			flags = UFTv2FlagKeyframe
		}
		hdr := UFTv2Header{
			Version:       UFTv2Version,
			StreamClass:   UFTv2ClassLiveVideo,
			Epoch:         uint32(epoch),
			SenderKID:     senderKID,
			Seq:           f.seq,
			SpatialLayer:  0,
			TemporalLayer: f.temporalLayer,
			Flags:         flags,
		}
		ct, err := SFrameEncrypt(sendKey, sendSalt, uint64(senderKID), f.seq, hdr.MarshalAAD(), f.plaintext)
		if err != nil {
			t.Fatalf("SFrameEncrypt(seq=%d): %v", f.seq, err)
		}
		wire, err := MarshalUFTv2Frame(hdr, ct)
		if err != nil {
			t.Fatalf("MarshalUFTv2Frame(seq=%d): %v", f.seq, err)
		}
		delivered, pruned, err := relay.FanOut(wire)
		if err != nil {
			t.Fatalf("relay.FanOut(seq=%d): %v", f.seq, err)
		}
		if f.temporalLayer == 0 {
			if delivered != 10 || pruned != 0 {
				t.Fatalf("T0 frame seq=%d: expected delivered=10 pruned=0, got delivered=%d pruned=%d", f.seq, delivered, pruned)
			}
		} else {
			if delivered != 5 || pruned != 5 {
				t.Fatalf("T%d frame seq=%d: expected delivered=5 pruned=5, got delivered=%d pruned=%d", f.temporalLayer, f.seq, delivered, pruned)
			}
		}
	}

	// Verify each viewer receives the exact expected subset and decrypts every frame bit-exact
	for _, v := range viewers {
		wantCount := 6
		if v.constrained {
			wantCount = 2
		}
		vKey, vSalt, err := v.group.ExportSFrameKey(senderID, epoch)
		if err != nil {
			t.Fatalf("viewer %s ExportSFrameKey: %v", v.id, err)
		}
		gotCount := 0
		for len(v.ch) > 0 {
			raw := <-v.ch
			hdr, ct, err := UnmarshalUFTv2Frame(raw)
			if err != nil {
				t.Fatalf("viewer %s UnmarshalUFTv2Frame: %v", v.id, err)
			}
			if v.constrained && hdr.TemporalLayer != 0 {
				t.Fatalf("constrained viewer %s received non-T0 frame (T%d)", v.id, hdr.TemporalLayer)
			}
			plain, err := SFrameDecrypt(vKey, vSalt, uint64(hdr.SenderKID), hdr.Seq, hdr.MarshalAAD(), ct)
			if err != nil {
				t.Fatalf("viewer %s SFrameDecrypt(seq=%d): %v", v.id, hdr.Seq, err)
			}
			if !bytes.Equal(plain, expectedPlainBySeq[hdr.Seq]) {
				t.Fatalf("viewer %s seq=%d plaintext mismatch: got %q, want %q", v.id, hdr.Seq, plain, expectedPlainBySeq[hdr.Seq])
			}
			gotCount++
		}
		if gotCount != wantCount {
			t.Fatalf("viewer %s (constrained=%v): got %d frames, want %d", v.id, v.constrained, gotCount, wantCount)
		}
		relay.Unsubscribe(v.id)
	}
}
