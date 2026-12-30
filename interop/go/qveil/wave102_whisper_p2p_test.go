package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWave102WhisperP2PDirectMessagingAndSignals(t *testing.T) {
	aliceProf, err := NewWhisperProfile()
	if err != nil {
		t.Fatalf("alice profile: %v", err)
	}
	bobProf, err := NewWhisperProfile()
	if err != nil {
		t.Fatalf("bob profile: %v", err)
	}

	aliceNode, err := NewWhisperP2PNode(WhisperP2PConfig{
		ListenAddr: "127.0.0.1:0",
		Identity:   aliceProf.Identity,
		PadCells:   true,
	})
	if err != nil {
		t.Fatalf("alice p2p node: %v", err)
	}
	defer func() { _ = aliceNode.Close() }()

	bobNode, err := NewWhisperP2PNode(WhisperP2PConfig{
		ListenAddr: "127.0.0.1:0",
		Identity:   bobProf.Identity,
		PadCells:   true,
	})
	if err != nil {
		t.Fatalf("bob p2p node: %v", err)
	}
	defer func() { _ = bobNode.Close() }()

	// Direct P2P registration — ZERO central server!
	aliceNode.RegisterPeer(bobNode.PeerID(), bobNode.Addr())
	bobNode.RegisterPeer(aliceNode.PeerID(), aliceNode.Addr())

	if got := aliceNode.PeerStatus(bobNode.PeerID()); got != WhisperP2PStatusRelay {
		t.Fatalf("expected initial status %q before connect, got %q", WhisperP2PStatusRelay, got)
	}

	// Set up PQ SPQR WhisperRatchetSessions for E2E message encryption inside P2P frames.
	aliceSess, err := NewWhisperInitiatorSession(aliceProf, bobProf.Bundle)
	if err != nil {
		t.Fatalf("alice ratchet session: %v", err)
	}
	bobSess, err := NewWhisperResponderSession(bobProf, aliceProf.Identity.IDHex)
	if err != nil {
		t.Fatalf("bob ratchet session: %v", err)
	}

	bobRecvCh := make(chan WhisperP2PFrame, 16)
	bobNode.OnFrame(func(peerID string, f WhisperP2PFrame) {
		if peerID != aliceNode.PeerID() {
			t.Errorf("unexpected sender peerID %s", peerID)
		}
		bobRecvCh <- f
	})

	aliceRecvCh := make(chan WhisperP2PFrame, 16)
	aliceNode.OnFrame(func(peerID string, f WhisperP2PFrame) {
		if peerID != bobNode.PeerID() {
			t.Errorf("unexpected sender peerID %s", peerID)
		}
		aliceRecvCh <- f
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Warm up the PQ P2P handshake once with a ping/pong so we measure live P2P signal latency.
	if err := aliceNode.SendFrame(ctx, bobNode.PeerID(), WhisperP2PFrame{
		Type:  WhisperFramePing,
		MsgID: "ping-1",
	}); err != nil {
		t.Fatalf("send ping: %v", err)
	}
	select {
	case pong := <-aliceRecvCh:
		if pong.Type != WhisperFramePong || pong.MsgID != "ping-1" {
			t.Fatalf("expected pong for ping-1, got %+v", pong)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for pong")
	}
	// Drain ping on Bob's side.
	select {
	case ping := <-bobRecvCh:
		if ping.Type != WhisperFramePing {
			t.Fatalf("expected ping on bob, got %+v", ping)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for ping on bob")
	}

	if got := aliceNode.PeerStatus(bobNode.PeerID()); got != WhisperP2PStatusDirect {
		t.Fatalf("expected active status %q, got %q", WhisperP2PStatusDirect, got)
	}

	// Encrypt E2E WhisperEnvelope before timing the P2P delivery burst.
	env, err := aliceSess.Encrypt([]byte("Hello Bob over direct PQ P2P!"), false)
	if err != nil {
		t.Fatalf("alice encrypt: %v", err)
	}

	start := time.Now()

	// 1. Direct encrypted message
	if err := aliceNode.SendFrame(ctx, bobNode.PeerID(), WhisperP2PFrame{
		Type:     WhisperFrameMsg,
		TargetID: bobNode.PeerID(),
		MsgID:    "msg-1",
		Envelope: env,
	}); err != nil {
		t.Fatalf("send msg: %v", err)
	}
	// 2. Typing indicator
	if err := aliceNode.SendFrame(ctx, bobNode.PeerID(), WhisperP2PFrame{
		Type:     WhisperFrameTyping,
		TargetID: bobNode.PeerID(),
	}); err != nil {
		t.Fatalf("send typing: %v", err)
	}
	// 3. Emoji reaction
	if err := aliceNode.SendFrame(ctx, bobNode.PeerID(), WhisperP2PFrame{
		Type:      WhisperFrameReact,
		TargetID:  bobNode.PeerID(),
		MsgID:     "msg-1",
		ReplyToID: "msg-1",
		Emoji:     "🔥",
	}); err != nil {
		t.Fatalf("send react: %v", err)
	}
	// 4. Message edit
	if err := aliceNode.SendFrame(ctx, bobNode.PeerID(), WhisperP2PFrame{
		Type:     WhisperFrameEdit,
		TargetID: bobNode.PeerID(),
		MsgID:    "msg-1",
		Body:     "Hello Bob (edited)!",
	}); err != nil {
		t.Fatalf("send edit: %v", err)
	}
	// 5. Delete-for-everyone
	if err := aliceNode.SendFrame(ctx, bobNode.PeerID(), WhisperP2PFrame{
		Type:     WhisperFrameDelete,
		TargetID: bobNode.PeerID(),
		MsgID:    "msg-1",
	}); err != nil {
		t.Fatalf("send delete: %v", err)
	}

	// Verify Bob receives all 5 frames in order and decrypts the E2E envelope.
	wantTypes := []string{WhisperFrameMsg, WhisperFrameTyping, WhisperFrameReact, WhisperFrameEdit, WhisperFrameDelete}
	for _, want := range wantTypes {
		select {
		case f := <-bobRecvCh:
			if f.Type != want {
				t.Fatalf("expected frame type %q, got %q", want, f.Type)
			}
			switch want {
			case WhisperFrameMsg:
				pt, err := bobSess.Decrypt(f.Envelope)
				if err != nil {
					t.Fatalf("bob decrypt envelope: %v", err)
				}
				if string(pt) != "Hello Bob over direct PQ P2P!" {
					t.Fatalf("unexpected decrypted body: %q", string(pt))
				}
			case WhisperFrameReact:
				if f.Emoji != "🔥" || f.MsgID != "msg-1" {
					t.Fatalf("unexpected react frame: %+v", f)
				}
			case WhisperFrameEdit:
				if f.Body != "Hello Bob (edited)!" || f.MsgID != "msg-1" {
					t.Fatalf("unexpected edit frame: %+v", f)
				}
			case WhisperFrameDelete:
				if f.MsgID != "msg-1" {
					t.Fatalf("unexpected delete frame: %+v", f)
				}
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for frame %q", want)
		}
	}

	// 6. Delivery & Read receipts back from Bob to Alice over the same PQ P2P link.
	for _, kind := range []string{"delivered", "read"} {
		if err := bobNode.SendFrame(ctx, aliceNode.PeerID(), WhisperP2PFrame{
			Type:        WhisperFrameReceipt,
			TargetID:    aliceNode.PeerID(),
			MsgID:       "msg-1",
			ReceiptKind: kind,
		}); err != nil {
			t.Fatalf("send %s receipt: %v", kind, err)
		}
		select {
		case r := <-aliceRecvCh:
			if r.Type != WhisperFrameReceipt || r.ReceiptKind != kind || r.MsgID != "msg-1" {
				t.Fatalf("unexpected %s receipt: %+v", kind, r)
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s receipt", kind)
		}
	}

	elapsed := time.Since(start)
	if elapsed >= 100*time.Millisecond {
		t.Fatalf("expected direct P2P signals + encrypted msg delivery in <100ms, took %v", elapsed)
	}
	t.Logf("Direct P2P encrypted msg + typing + react + edit + delete + delivered/read receipts completed in %v", elapsed)
}

func TestWave102WhisperP2PEncryptedFileTransferAndTamperReject(t *testing.T) {
	aliceNode, err := NewWhisperP2PNode(WhisperP2PConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("alice node: %v", err)
	}
	defer func() { _ = aliceNode.Close() }()

	bobNode, err := NewWhisperP2PNode(WhisperP2PConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("bob node: %v", err)
	}
	defer func() { _ = bobNode.Close() }()

	aliceNode.RegisterPeer(bobNode.PeerID(), bobNode.Addr())
	bobNode.RegisterPeer(aliceNode.PeerID(), aliceNode.Addr())

	type receivedFile struct {
		peerID string
		meta   WhisperP2PFileMeta
		data   []byte
	}
	fileCh := make(chan receivedFile, 4)
	var fileCount atomic.Int32
	bobNode.OnFileReceived(func(peerID string, meta WhisperP2PFileMeta, data []byte) {
		fileCount.Add(1)
		fileCh <- receivedFile{peerID: peerID, meta: meta, data: data}
	})

	// 1. Stream a 128 KiB file (8 x 16 KiB Merkle DAG chunks) directly P2P.
	payload := make([]byte, 128*1024)
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		t.Fatalf("rand payload: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sentMeta, err := aliceNode.SendEncryptedFile(ctx, bobNode.PeerID(), "file-msg-1", "quantum-weights.bin", "application/octet-stream", payload)
	if err != nil {
		t.Fatalf("SendEncryptedFile failed: %v", err)
	}
	if sentMeta.ChunkCount != 8 || sentMeta.Size != int64(len(payload)) {
		t.Fatalf("unexpected sentMeta: %+v", sentMeta)
	}

	select {
	case got := <-fileCh:
		if got.peerID != aliceNode.PeerID() {
			t.Fatalf("wrong sender peerID: %s", got.peerID)
		}
		if got.meta.MerkleRootHex != sentMeta.MerkleRootHex || got.meta.Name != "quantum-weights.bin" {
			t.Fatalf("metadata mismatch: got=%+v want=%+v", got.meta, sentMeta)
		}
		if !bytes.Equal(got.data, payload) {
			t.Fatal("reconstructed 128 KiB file is not bit-exact")
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for verified file on receiver")
	}

	// 2. Confirm a corrupted chunk is rejected fail-closed with a negative file_ack
	//    and NEVER fires OnFileReceived.
	ackCh := make(chan WhisperP2PFrame, 4)
	aliceNode.OnFrame(func(_ string, f WhisperP2PFrame) {
		if f.Type == WhisperFrameFileAck && f.FileMeta != nil && f.FileMeta.FileID == "tampered-file-01" {
			ackCh <- f
		}
	})

	dag, err := BuildSwarmDAG(payload)
	if err != nil {
		t.Fatalf("BuildSwarmDAG: %v", err)
	}
	if err := aliceNode.SendFrame(ctx, bobNode.PeerID(), WhisperP2PFrame{
		Type:     WhisperFrameFileOffer,
		TargetID: bobNode.PeerID(),
		MsgID:    "file-msg-tamper",
		FileMeta: &WhisperP2PFileMeta{
			FileID:        "tampered-file-01",
			MsgID:         "file-msg-tamper",
			Name:          "corrupt.bin",
			MimeType:      "application/octet-stream",
			Size:          int64(len(payload)),
			MerkleRootHex: dag.RootHex,
			ChunkCount:    dag.ChunkCount,
		},
	}); err != nil {
		t.Fatalf("send tamper offer: %v", err)
	}

	// Send chunk 0 valid, then chunk 1 with a single flipped bit!
	proof0, err := dag.ProveChunk(0)
	if err != nil {
		t.Fatalf("prove chunk 0: %v", err)
	}
	if err := aliceNode.SendFrame(ctx, bobNode.PeerID(), WhisperP2PFrame{
		Type:       WhisperFrameFileChunk,
		TargetID:   bobNode.PeerID(),
		MsgID:      "file-msg-tamper",
		FileMeta:   &WhisperP2PFileMeta{FileID: "tampered-file-01"},
		ChunkIndex: 0,
		ChunkData:  bytes.Clone(payload[0:SwarmChunkSize]),
		ChunkProof: proof0,
	}); err != nil {
		t.Fatalf("send chunk 0: %v", err)
	}

	proof1, err := dag.ProveChunk(1)
	if err != nil {
		t.Fatalf("prove chunk 1: %v", err)
	}
	corruptedChunk1 := bytes.Clone(payload[SwarmChunkSize : 2*SwarmChunkSize])
	corruptedChunk1[42] ^= 0x01 // Flip 1 bit!
	if err := aliceNode.SendFrame(ctx, bobNode.PeerID(), WhisperP2PFrame{
		Type:       WhisperFrameFileChunk,
		TargetID:   bobNode.PeerID(),
		MsgID:      "file-msg-tamper",
		FileMeta:   &WhisperP2PFileMeta{FileID: "tampered-file-01"},
		ChunkIndex: 1,
		ChunkData:  corruptedChunk1,
		ChunkProof: proof1,
	}); err != nil {
		t.Fatalf("send corrupted chunk 1: %v", err)
	}

	select {
	case ack := <-ackCh:
		if ack.Accepted {
			t.Fatalf("FAIL: corrupted chunk was erroneously accepted: %+v", ack)
		}
		if ack.Error == "" {
			t.Fatal("expected non-empty rejection error in file_ack")
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for tamper rejection file_ack")
	}

	if got := fileCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 verified file callback, got %d", got)
	}
}

func TestWave102WhisperP2PGroupChatAndOfflineFallback(t *testing.T) {
	alice, err := NewWhisperP2PNode(WhisperP2PConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("alice: %v", err)
	}
	defer func() { _ = alice.Close() }()

	bob, err := NewWhisperP2PNode(WhisperP2PConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("bob: %v", err)
	}
	defer func() { _ = bob.Close() }()

	carol, err := NewWhisperP2PNode(WhisperP2PConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("carol: %v", err)
	}
	defer func() { _ = carol.Close() }()

	alice.RegisterPeer(bob.PeerID(), bob.Addr())
	alice.RegisterPeer(carol.PeerID(), carol.Addr())

	members := []string{alice.PeerID(), bob.PeerID(), carol.PeerID()}
	aliceGroup, err := NewWhisperGroupChannel("grp-quantum-ops", members)
	if err != nil {
		t.Fatalf("alice group: %v", err)
	}
	// Clone shared epoch key to Bob and Carol (as distributed pairwise in Whisper).
	bobGroup := &WhisperGroupChannel{
		GroupID:    aliceGroup.GroupID,
		Epoch:      aliceGroup.Epoch,
		GroupKey:   aliceGroup.GroupKey,
		Members:    map[string]bool{alice.PeerID(): true, bob.PeerID(): true, carol.PeerID(): true},
		lastMsgNum: make(map[string]uint64),
	}
	carolGroup := &WhisperGroupChannel{
		GroupID:    aliceGroup.GroupID,
		Epoch:      aliceGroup.Epoch,
		GroupKey:   aliceGroup.GroupKey,
		Members:    map[string]bool{alice.PeerID(): true, bob.PeerID(): true, carol.PeerID(): true},
		lastMsgNum: make(map[string]uint64),
	}

	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		decrypted  = make(map[string]string)
	)
	wg.Add(2)
	bob.OnFrame(func(peerID string, f WhisperP2PFrame) {
		if f.Type != WhisperFrameGroupMsg || f.GroupMsg == nil {
			return
		}
		pt, err := bobGroup.OpenGroupMessage(peerID, f.GroupMsg.Epoch, f.GroupMsg.MsgNum, f.GroupMsg.Nonce, f.GroupMsg.Ciphertext)
		if err != nil {
			t.Errorf("bob open group msg: %v", err)
			return
		}
		mu.Lock()
		decrypted["bob"] = string(pt)
		mu.Unlock()
		wg.Done()
	})
	carol.OnFrame(func(peerID string, f WhisperP2PFrame) {
		if f.Type != WhisperFrameGroupMsg || f.GroupMsg == nil {
			return
		}
		pt, err := carolGroup.OpenGroupMessage(peerID, f.GroupMsg.Epoch, f.GroupMsg.MsgNum, f.GroupMsg.Nonce, f.GroupMsg.Ciphertext)
		if err != nil {
			t.Errorf("carol open group msg: %v", err)
			return
		}
		mu.Lock()
		decrypted["carol"] = string(pt)
		mu.Unlock()
		wg.Done()
	})

	nonce, ct, epoch, msgNum, err := aliceGroup.SealGroupMessage(alice.PeerID(), []byte("3-peer P2P PQ group fan-out!"))
	if err != nil {
		t.Fatalf("seal group msg: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	errs := alice.SendGroupFrame(ctx, members, WhisperP2PFrame{
		Type:     WhisperFrameGroupMsg,
		TargetID: aliceGroup.GroupID,
		MsgID:    "grp-msg-1",
		GroupMsg: &WhisperP2PGroupMessage{
			GroupID:    aliceGroup.GroupID,
			Epoch:      epoch,
			MsgNum:     msgNum,
			Nonce:      nonce,
			Ciphertext: ct,
		},
	})
	if len(errs) != 0 {
		t.Fatalf("expected zero fan-out errors, got %v", errs)
	}

	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()
	select {
	case <-doneCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for 3-peer group fan-out")
	}

	mu.Lock()
	if decrypted["bob"] != "3-peer P2P PQ group fan-out!" || decrypted["carol"] != "3-peer P2P PQ group fan-out!" {
		t.Fatalf("unexpected group decryptions: %+v", decrypted)
	}
	mu.Unlock()

	// Offline fallback check: close Carol and verify SendFrame returns ErrWhisperP2PFallback
	// so the caller cleanly falls back to the dead-drop mailbox relay.
	if err := carol.Close(); err != nil {
		t.Fatalf("close carol: %v", err)
	}
	// Give readLoop a brief moment to observe EOF and evict the dead pooled connection.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if alice.PeerStatus(carol.PeerID()) == WhisperP2PStatusRelay {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	fallbackCtx, fallbackCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer fallbackCancel()

	err = alice.SendFrame(fallbackCtx, carol.PeerID(), WhisperP2PFrame{
		Type:     WhisperFrameMsg,
		TargetID: carol.PeerID(),
		MsgID:    "offline-msg-1",
		Body:     "should fall back to dead-drop relay",
	})
	if err == nil {
		t.Fatal("expected fallback error when sending to offline peer, got nil")
	}
	if !errors.Is(err, ErrWhisperP2PFallback) {
		t.Fatalf("expected errors.Is(err, ErrWhisperP2PFallback), got: %v", err)
	}
	if got := alice.PeerStatus(carol.PeerID()); got != WhisperP2PStatusRelay {
		t.Fatalf("expected offline peer status %q, got %q", WhisperP2PStatusRelay, got)
	}
}
