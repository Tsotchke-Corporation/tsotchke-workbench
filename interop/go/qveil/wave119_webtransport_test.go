package qveil

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func TestWave119_WebTransportCertComplianceAndCertHashEndpoint(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	srv, err := ListenUFTWebTransportServer("127.0.0.1:0", UFTQUICServerConfig{})
	if err != nil {
		t.Fatalf("ListenUFTWebTransportServer: %v", err)
	}
	defer func() {
		if err := srv.Close(); err != nil {
			t.Errorf("srv.Close: %v", err)
		}
	}()

	// 1. Validate server-generated W3C WebTransport leaf certificate locally.
	expectedHash := srv.CertSHA256()
	var zeroHash [32]byte
	if expectedHash == zeroHash {
		t.Fatal("CertSHA256 returned all-zero hash")
	}
	localCert := srv.Certificate()
	if localCert == nil {
		t.Fatal("Certificate() returned nil")
	}
	pub, ok := localCert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Fatalf("expected ECDSA P-256 leaf key, got %T", localCert.PublicKey)
	}
	validity := localCert.NotAfter.Sub(localCert.NotBefore)
	if validity <= 0 || validity > 14*24*time.Hour {
		t.Fatalf("W3C WebTransport violation: cert validity %v must be in (0, 14d]", validity)
	}

	// 2. Fetch GET /qveil/uft/v2/cert-hash over real HTTP/3 with EnableDatagrams: true.
	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
		},
		EnableDatagrams: true,
	}
	httpClient := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
	}

	endpoint := "https://" + srv.Addr().String() + UFTWebTransportCertHashPath
	resp, err := httpClient.Get(endpoint)
	if err != nil {
		t.Fatalf("HTTP/3 GET %s: %v", endpoint, err)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		t.Fatalf("read cert-hash body: %v", readErr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET cert-hash status = %d, want 200 (body=%q)", resp.StatusCode, string(body))
	}
	if resp.ProtoMajor != 3 {
		t.Fatalf("expected HTTP/3 response, got %s", resp.Proto)
	}

	// 3. Verify the live TLS leaf certificate presented on the wire matches W3C rules & srv.CertSHA256().
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatal("missing peer TLS certificate on HTTP/3 response")
	}
	wireLeaf := resp.TLS.PeerCertificates[0]
	wirePub, ok := wireLeaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || wirePub.Curve != elliptic.P256() {
		t.Fatalf("wire leaf cert is not ECDSA P-256: %T", wireLeaf.PublicKey)
	}
	wireValidity := wireLeaf.NotAfter.Sub(wireLeaf.NotBefore)
	if wireValidity <= 0 || wireValidity > 14*24*time.Hour {
		t.Fatalf("wire leaf cert validity %v exceeds 14-day W3C WebTransport ceiling", wireValidity)
	}
	wireHash := sha256.Sum256(wireLeaf.Raw)
	if wireHash != expectedHash {
		t.Fatalf("wire cert SHA-256 %x != srv.CertSHA256() %x", wireHash, expectedHash)
	}

	// 4. Verify the JSON payload fields match srv.CertSHA256() bit-for-bit.
	var payload UFTWebTransportCertHashResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("unmarshal cert-hash JSON (%q): %v", string(body), err)
	}
	if payload.CertSHA256Base64 != srv.CertHashBase64() {
		t.Fatalf("certSha256Base64 = %q, want %q", payload.CertSHA256Base64, srv.CertHashBase64())
	}
	decodedB64, err := base64.StdEncoding.DecodeString(payload.CertSHA256Base64)
	if err != nil {
		t.Fatalf("base64 decode certSha256Base64: %v", err)
	}
	if !bytes.Equal(decodedB64, expectedHash[:]) {
		t.Fatalf("decoded base64 hash %x != srv.CertSHA256() %x", decodedB64, expectedHash)
	}
	wantHex := hex.EncodeToString(expectedHash[:])
	if payload.CertSHA256Hex != wantHex {
		t.Fatalf("certSha256Hex = %q, want %q", payload.CertSHA256Hex, wantHex)
	}
	if payload.ALPN != "h3" {
		t.Fatalf("alpn = %q, want %q", payload.ALPN, "h3")
	}
	if payload.Protocol != "qveil-uft-v2" {
		t.Fatalf("protocol = %q, want %q", payload.Protocol, "qveil-uft-v2")
	}
	if !payload.ZeroKnowledge {
		t.Fatal("zeroKnowledge must be true")
	}

	// 5. Verify mismatched SHA-256 pin fails closed during WebTransport dial.
	wrongPin := expectedHash
	wrongPin[0] ^= 0xff
	failCtx, failCancel := context.WithTimeout(context.Background(), 3*time.Second)
	badClient, badErr := DialUFTWebTransportClient(
		failCtx,
		srv.Addr().String(),
		UFTQUICControlRequest{Role: UFTQUICRolePublisher},
		UFTWebTransportClientConfig{PinCertSHA256: &wrongPin},
	)
	failCancel()
	if badErr == nil {
		_ = badClient.Close()
		t.Fatal("expected DialUFTWebTransportClient to fail closed on mismatched SHA-256 cert pin")
	}

	// 6. Clean teardown & goroutine leak check.
	if err := tr.Close(); err != nil {
		t.Fatalf("http3.Transport.Close: %v", err)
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
		t.Fatalf("goroutine leak after Close: before=%d after=%d", baseGoroutines, after)
	}
}

func TestWave119_WebTransportH3ConnectUFTv2BlindRelayAndSVCPruning(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	// 1. Start zero-knowledge HTTP/3 WebTransport server on 127.0.0.1:0 (holds ZERO keys).
	srv, err := ListenUFTWebTransportServer("127.0.0.1:0", UFTQUICServerConfig{})
	if err != nil {
		t.Fatalf("ListenUFTWebTransportServer: %v", err)
	}
	defer func() {
		if err := srv.Close(); err != nil {
			t.Errorf("srv.Close: %v", err)
		}
	}()
	addr := srv.Addr().String()
	certPin := srv.CertSHA256()

	// 2. Establish a PQ-MLS group across 1 publisher + 2 subscribers (relay is NOT a member).
	const (
		groupID   = "wave119-webtransport-h3-room"
		pubID     = "wt-publisher-alice"
		senderKID = uint32(0x119A0001)
	)
	subIDs := []string{"sub-full", "sub-t0-only"}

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

	// 3. Open real HTTP/3 Extended CONNECT (:protocol=webtransport) sessions pinned to srv.CertSHA256():
	//    1 publisher + 1 malicious publisher + 2 subscribers (full + T0-only).
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()

	pinCfg := UFTWebTransportClientConfig{PinCertSHA256: &certPin}

	pubClient, err := DialUFTWebTransportClient(dialCtx, addr, UFTQUICControlRequest{
		Role: UFTQUICRolePublisher,
	}, pinCfg)
	if err != nil {
		t.Fatalf("DialUFTWebTransportClient(publisher): %v", err)
	}
	defer pubClient.Close()

	// Verify server HTTP/3 SETTINGS advertise Extended CONNECT (0x08), H3 Datagrams (0x33),
	// and WebTransport max sessions (0x2b603742).
	settings := pubClient.ServerSettings()
	if settings == nil || !settings.EnableExtendedConnect || !settings.EnableDatagrams {
		t.Fatalf("server HTTP/3 settings missing Extended CONNECT or Datagrams: %+v", settings)
	}
	if settings.Other[SettingWebTransportMaxSessions] < 1 {
		t.Fatalf("server HTTP/3 settings missing SETTINGS_WEBTRANSPORT_MAX_SESSIONS (0x%x): %+v",
			SettingWebTransportMaxSessions, settings.Other)
	}

	maliciousClient, err := DialUFTWebTransportClient(dialCtx, addr, UFTQUICControlRequest{
		Role: UFTQUICRolePublisher,
	}, pinCfg)
	if err != nil {
		t.Fatalf("DialUFTWebTransportClient(malicious): %v", err)
	}
	defer maliciousClient.Close()

	type subSpec struct {
		id          string
		maxSpatial  uint8
		maxTemporal uint8
		client      *UFTWebTransportClient
	}
	subs := []*subSpec{
		{id: "sub-full", maxSpatial: 2, maxTemporal: 2},
		{id: "sub-t0-only", maxSpatial: 0, maxTemporal: 0},
	}
	for _, sub := range subs {
		c, err := DialUFTWebTransportClient(dialCtx, addr, UFTQUICControlRequest{
			Role:        UFTQUICRoleSubscriber,
			MaxSpatial:  sub.maxSpatial,
			MaxTemporal: sub.maxTemporal,
		}, pinCfg)
		if err != nil {
			t.Fatalf("DialUFTWebTransportClient(%s): %v", sub.id, err)
		}
		if c.ViewerID() == "" {
			t.Fatalf("subscriber %s did not receive X-QVeil-Viewer-Id", sub.id)
		}
		sub.client = c
		defer c.Close()
	}

	// 4. Build PQ-MLS SFrame-encrypted UFTv2 frames across video (T0/T1/T2) & AIWeightDAG (T0/T2).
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
		addFrame(UFTv2ClassLiveVideo, 0, 0, UFTv2FlagKeyframe, fmt.Sprintf("wt-video-T0-key-%d", i))
		addFrame(UFTv2ClassLiveVideo, 0, 1, 0, fmt.Sprintf("wt-video-T1-enh-%d", i))
		addFrame(UFTv2ClassLiveVideo, 1, 2, 0, fmt.Sprintf("wt-video-T2-hi-%d", i))
		addFrame(UFTv2ClassAIWeightDAG, 0, 0, UFTv2FlagMerkleLeaf, fmt.Sprintf("wt-ai-dag-T0-%d", i))
		addFrame(UFTv2ClassAIWeightDAG, 1, 2, UFTv2FlagMerkleLeaf, fmt.Sprintf("wt-ai-dag-T2-%d", i))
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

	// 5. Start subscriber receive loops before publishing.
	type subResult struct {
		received map[uint64]UFTv2Header
		err      error
	}
	results := make([]subResult, len(subs))
	var recvWG sync.WaitGroup
	recvCtx, recvCancel := context.WithTimeout(context.Background(), 5*time.Second)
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
					results[i] = subResult{received: got, err: fmt.Errorf("%s: got %d/%d before err: %w", s.id, len(got), expected, err)}
					return
				}
				hdr, ct, err := UnmarshalUFTv2Frame(raw)
				if err != nil {
					results[i] = subResult{received: got, err: fmt.Errorf("%s: UnmarshalUFTv2Frame: %w", s.id, err)}
					return
				}
				if hdr.TemporalLayer > s.maxTemporal || hdr.SpatialLayer > s.maxSpatial {
					results[i] = subResult{received: got, err: fmt.Errorf("%s: SVC layer leak! got (S=%d,T=%d) > max (S=%d,T=%d)",
						s.id, hdr.SpatialLayer, hdr.TemporalLayer, s.maxSpatial, s.maxTemporal)}
					return
				}
				plain, err := SFrameDecrypt(k, salt, uint64(hdr.SenderKID), hdr.Seq, hdr.MarshalAAD(), ct)
				if err != nil {
					results[i] = subResult{received: got, err: fmt.Errorf("%s: SFrameDecrypt(seq=%d): %w", s.id, hdr.Seq, err)}
					return
				}
				exp, ok := expectedBySeq[hdr.Seq]
				if !ok {
					results[i] = subResult{received: got, err: fmt.Errorf("%s: unexpected seq=%d", s.id, hdr.Seq)}
					return
				}
				if !bytes.Equal(plain, exp.plaintext) {
					results[i] = subResult{received: got, err: fmt.Errorf("%s: plaintext mismatch on seq=%d: got %q want %q", s.id, hdr.Seq, plain, exp.plaintext)}
					return
				}
				got[hdr.Seq] = hdr
			}

			// Prove ZERO T1/T2 frames leak to constrained T0-only subscriber.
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
		}(idx, sub, want)
	}

	// 6. Inject malformed H3 datagrams before & interleaved with valid SFrame-encrypted frames.
	badVersion := make([]byte, UFTv2WireHeaderSize+8)
	badVersion[0] = 0x55
	badVersion[1] = UFTv2ClassLiveVideo
	binary.BigEndian.PutUint32(badVersion[UFTv2AADHeaderSize:UFTv2WireHeaderSize], 8)

	badClass := make([]byte, UFTv2WireHeaderSize+8)
	badClass[0] = UFTv2Version
	badClass[1] = 0xFD
	binary.BigEndian.PutUint32(badClass[UFTv2AADHeaderSize:UFTv2WireHeaderSize], 8)

	badLen := make([]byte, UFTv2WireHeaderSize+8)
	badLen[0] = UFTv2Version
	badLen[1] = UFTv2ClassLiveVideo
	binary.BigEndian.PutUint32(badLen[UFTv2AADHeaderSize:UFTv2WireHeaderSize], 777)

	malformed := [][]byte{
		[]byte("short"),
		{0x00, 0x01, 0x02},
		badVersion,
		badClass,
		badLen,
	}
	for _, bad := range malformed {
		if err := maliciousClient.SendUFTFrame(bad); err != nil {
			t.Fatalf("maliciousClient.SendUFTFrame: %v", err)
		}
	}

	// 7. Stream all valid frames over real UDP/HTTP/3 RFC 9297 H3 Datagrams.
	for i, f := range frames {
		if err := pubClient.SendUFTFrame(f.wire); err != nil {
			t.Fatalf("pubClient.SendUFTFrame(seq=%d): %v", f.hdr.Seq, err)
		}
		if i%4 == 0 {
			_ = maliciousClient.SendUFTFrame(badLen)
		}
		time.Sleep(3 * time.Millisecond)
	}

	recvWG.Wait()

	// 8. Validate delivery, SVC pruning, decryption, and malformed datagram rejection.
	for idx, sub := range subs {
		res := results[idx]
		if res.err != nil {
			t.Fatalf("subscriber %s failed: %v", sub.id, res.err)
		}
		if sub.maxTemporal == 0 {
			if len(res.received) != expectedT0Count {
				t.Fatalf("T0 subscriber %s got %d frames, want %d", sub.id, len(res.received), expectedT0Count)
			}
			for _, hdr := range res.received {
				if hdr.TemporalLayer != 0 || hdr.SpatialLayer != 0 {
					t.Fatalf("T0 subscriber %s got non-T0 frame: %+v", sub.id, hdr)
				}
			}
		} else {
			if len(res.received) != expectedFullCount {
				t.Fatalf("full subscriber %s got %d frames, want %d", sub.id, len(res.received), expectedFullCount)
			}
			var sawV0, sawV1, sawV2, sawAI0, sawAI2 bool
			for _, hdr := range res.received {
				switch {
				case hdr.StreamClass == UFTv2ClassLiveVideo && hdr.TemporalLayer == 0:
					sawV0 = true
				case hdr.StreamClass == UFTv2ClassLiveVideo && hdr.TemporalLayer == 1:
					sawV1 = true
				case hdr.StreamClass == UFTv2ClassLiveVideo && hdr.TemporalLayer == 2:
					sawV2 = true
				case hdr.StreamClass == UFTv2ClassAIWeightDAG && hdr.TemporalLayer == 0:
					sawAI0 = true
				case hdr.StreamClass == UFTv2ClassAIWeightDAG && hdr.TemporalLayer == 2:
					sawAI2 = true
				}
			}
			if !sawV0 || !sawV1 || !sawV2 || !sawAI0 || !sawAI2 {
				t.Fatalf("full subscriber missing expected layers: video(%v,%v,%v) ai(%v,%v)",
					sawV0, sawV1, sawV2, sawAI0, sawAI2)
			}
		}
	}

	statsDeadline := time.Now().Add(1 * time.Second)
	var stats UFTQUICServerStats
	for time.Now().Before(statsDeadline) {
		stats = srv.Stats()
		if stats.DroppedMalformed >= uint64(len(malformed)) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if stats.DroppedMalformed < uint64(len(malformed)) {
		t.Fatalf("expected at least %d dropped malformed datagrams, got %d", len(malformed), stats.DroppedMalformed)
	}
	expectedPruned := uint64(expectedFullCount - expectedT0Count)
	if stats.PrunedDatagrams < expectedPruned {
		t.Fatalf("expected at least %d SVC-pruned datagrams, got %d", expectedPruned, stats.PrunedDatagrams)
	}

	// 9. Clean teardown & zero goroutine leak check.
	_ = pubClient.Close()
	_ = maliciousClient.Close()
	for _, sub := range subs {
		_ = sub.client.Close()
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}

	leakDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(leakDeadline) {
		if runtime.NumGoroutine() <= baseGoroutines+6 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+6 {
		t.Fatalf("goroutine leak after Close: before=%d after=%d", baseGoroutines, after)
	}
}

func TestWave119_SharedBlindMeshRelayNativeQUICToWebTransport(t *testing.T) {
	// Verify native UFTQUICServer and HTTP/3 UFTWebTransportServer share a single BlindMeshRelay cleanly.
	quicSrv, err := ListenUFTQUICServer("127.0.0.1:0", UFTQUICServerConfig{})
	if err != nil {
		t.Fatalf("ListenUFTQUICServer: %v", err)
	}
	defer quicSrv.Close()

	wtSrv, err := ListenUFTWebTransportServerWithRelay("127.0.0.1:0", quicSrv.BlindMeshRelay, UFTQUICServerConfig{})
	if err != nil {
		t.Fatalf("ListenUFTWebTransportServerWithRelay: %v", err)
	}
	defer wtSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Native QUIC publisher -> shared BlindMeshRelay -> HTTP/3 WebTransport subscriber.
	pub, err := DialUFTQUICClient(ctx, quicSrv.Addr().String(), UFTQUICControlRequest{
		Role: UFTQUICRolePublisher,
	})
	if err != nil {
		t.Fatalf("DialUFTQUICClient(pub): %v", err)
	}
	defer pub.Close()

	pin := wtSrv.CertSHA256()
	wtSub, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{
		Role:        UFTQUICRoleSubscriber,
		MaxSpatial:  0,
		MaxTemporal: 0,
	}, UFTWebTransportClientConfig{PinCertSHA256: &pin})
	if err != nil {
		t.Fatalf("DialUFTWebTransportClient(sub): %v", err)
	}
	defer wtSub.Close()

	group, err := NewPQMLSGroup("wave119-shared-relay", "native-pub")
	if err != nil {
		t.Fatalf("NewPQMLSGroup: %v", err)
	}
	key, salt, err := group.ExportSFrameKey("native-pub", group.CurrentEpoch())
	if err != nil {
		t.Fatalf("ExportSFrameKey: %v", err)
	}

	// Send one T2 frame (must be pruned) and one T0 keyframe (must be delivered).
	makeWire := func(seq uint64, temporal uint8, msg string) []byte {
		hdr := UFTv2Header{
			Version:       UFTv2Version,
			StreamClass:   UFTv2ClassLiveVideo,
			Epoch:         uint32(group.CurrentEpoch()),
			SenderKID:     0x119B,
			Seq:           seq,
			SpatialLayer:  0,
			TemporalLayer: temporal,
			Flags:         UFTv2FlagKeyframe,
		}
		ct, err := SFrameEncrypt(key, salt, uint64(hdr.SenderKID), hdr.Seq, hdr.MarshalAAD(), []byte(msg))
		if err != nil {
			t.Fatalf("SFrameEncrypt: %v", err)
		}
		w, err := MarshalUFTv2Frame(hdr, ct)
		if err != nil {
			t.Fatalf("MarshalUFTv2Frame: %v", err)
		}
		return w
	}

	if err := pub.SendUFTFrame(makeWire(1, 2, "pruned-t2")); err != nil {
		t.Fatalf("pub send T2: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	if err := pub.SendUFTFrame(makeWire(2, 0, "delivered-t0-cross-transport")); err != nil {
		t.Fatalf("pub send T0: %v", err)
	}

	raw, err := wtSub.ReceiveUFTFrame(ctx)
	if err != nil {
		t.Fatalf("wtSub.ReceiveUFTFrame: %v", err)
	}
	hdr, ct, err := UnmarshalUFTv2Frame(raw)
	if err != nil {
		t.Fatalf("UnmarshalUFTv2Frame: %v", err)
	}
	if hdr.Seq != 2 || hdr.TemporalLayer != 0 {
		t.Fatalf("unexpected frame delivered across shared relay: %+v", hdr)
	}
	plain, err := SFrameDecrypt(key, salt, uint64(hdr.SenderKID), hdr.Seq, hdr.MarshalAAD(), ct)
	if err != nil {
		t.Fatalf("SFrameDecrypt: %v", err)
	}
	if string(plain) != "delivered-t0-cross-transport" {
		t.Fatalf("decrypted payload = %q, want %q", string(plain), "delivered-t0-cross-transport")
	}
}
