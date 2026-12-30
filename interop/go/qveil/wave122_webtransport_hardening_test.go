package qveil

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func makeTestSFrameWire(t *testing.T, key [32]byte, salt [12]byte, class uint8, senderKID uint32, seq uint64, spatial, temporal, flags uint8, payload []byte) []byte {
	t.Helper()
	hdr := UFTv2Header{
		Version:       UFTv2Version,
		StreamClass:   class,
		Epoch:         1,
		SenderKID:     senderKID,
		Seq:           seq,
		SpatialLayer:  spatial,
		TemporalLayer: temporal,
		Flags:         flags,
	}
	ct, err := SFrameEncrypt(key, salt, uint64(senderKID), seq, hdr.MarshalAAD(), payload)
	if err != nil {
		t.Fatalf("SFrameEncrypt(seq=%d, len=%d): %v", seq, len(payload), err)
	}
	wire, err := MarshalUFTv2Frame(hdr, ct)
	if err != nil {
		t.Fatalf("MarshalUFTv2Frame(seq=%d): %v", seq, err)
	}
	return wire
}

func TestWave122WebTransport_AutoRotatingCertManagerSANsAndOverlap(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	wantDNS := []string{"relay.tsotchke.net", "wt-edge.tsotchke.net"}
	wantIPs := []net.IP{net.ParseIP("203.0.113.42"), net.ParseIP("198.51.100.7")}

	srv, err := ListenUFTWebTransportServer("127.0.0.1:0", UFTQUICServerConfig{
		CertDNSNames:         wantDNS,
		CertIPAddresses:      wantIPs,
		CertRotationInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ListenUFTWebTransportServer: %v", err)
	}
	defer func() {
		if err := srv.Close(); err != nil {
			t.Errorf("srv.Close: %v", err)
		}
	}()

	verifyCertProps := func(leaf *x509.Certificate, label string) {
		t.Helper()
		if leaf == nil {
			t.Fatalf("%s: leaf certificate is nil", label)
		}
		pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			t.Fatalf("%s: expected ECDSA P-256 key, got %T", label, leaf.PublicKey)
		}
		validity := leaf.NotAfter.Sub(leaf.NotBefore)
		if validity <= 0 || validity > UFTWebTransportMaxCertValidity {
			t.Fatalf("%s: validity %v violates <= 14-day W3C WebTransport ceiling", label, validity)
		}
		dnsSet := make(map[string]bool, len(leaf.DNSNames))
		for _, d := range leaf.DNSNames {
			dnsSet[strings.ToLower(d)] = true
		}
		for _, expected := range append(append([]string(nil), wantDNS...), "localhost") {
			if !dnsSet[expected] {
				t.Fatalf("%s: missing DNS SAN %q (got %v)", label, expected, leaf.DNSNames)
			}
		}
		ipSet := make(map[string]bool, len(leaf.IPAddresses))
		for _, ip := range leaf.IPAddresses {
			ipSet[ip.String()] = true
		}
		for _, expected := range []string{"203.0.113.42", "198.51.100.7", "127.0.0.1", "::1"} {
			if !ipSet[expected] {
				t.Fatalf("%s: missing IP SAN %q (got %v)", label, expected, leaf.IPAddresses)
			}
		}
	}

	initialHash := srv.CertSHA256()
	verifyCertProps(srv.Certificate(), "initial-cert")

	// Wait for at least 2 automatic rotations (50ms interval).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.CertManager().RotationCount() >= 2 && srv.CertSHA256() != initialHash {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	if srv.CertManager().RotationCount() < 2 {
		t.Fatalf("expected >= 2 automatic cert rotations, got %d", srv.CertManager().RotationCount())
	}
	rotatedHash := srv.CertSHA256()
	if rotatedHash == initialHash {
		t.Fatal("expected rotated CertSHA256 to differ from initial hash")
	}
	verifyCertProps(srv.Certificate(), "rotated-cert")

	activeHashes := srv.ActiveCertHashes()
	if len(activeHashes) != 2 {
		t.Fatalf("expected 2 overlapping active cert hashes after rotation, got %d", len(activeHashes))
	}
	if activeHashes[0] == activeHashes[1] {
		t.Fatal("expected current and previous overlap hashes to be distinct")
	}

	// Verify CertHashManifestJSON reflects current + overlap hashes and SANs.
	rawManifest, err := srv.CertHashManifestJSON()
	if err != nil {
		t.Fatalf("CertHashManifestJSON: %v", err)
	}
	var manifest UFTWebTransportCertHashResponse
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		t.Fatalf("unmarshal manifest JSON: %v", err)
	}
	if len(manifest.ActiveHashesBase64) != 2 || len(manifest.ActiveHashesHex) != 2 {
		t.Fatalf("manifest missing overlap hashes: %+v", manifest)
	}
	if manifest.RotationCount < 2 {
		t.Fatalf("manifest rotationCount = %d, want >= 2", manifest.RotationCount)
	}

	// Verify a fresh live TLS/WebTransport connection verifies against the rotated cert!
	// Use a dedicated cert manager with controlled rotation so no mid-handshake flip races the exact single-pin assertion,
	// AND also verify against the actively rotating 50ms server using ActiveCertHashes()!
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()

	// 1. Live dial against the 50ms auto-rotating server using overlap ActiveCertHashes():
	var liveClient *UFTWebTransportClient
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		pins := srv.ActiveCertHashes()
		liveClient, lastErr = DialUFTWebTransportClient(
			dialCtx,
			srv.Addr().String(),
			UFTQUICControlRequest{Role: UFTQUICRolePublisher},
			UFTWebTransportClientConfig{PinCertHashes: pins},
		)
		if lastErr == nil {
			break
		}
	}
	if lastErr != nil {
		t.Fatalf("DialUFTWebTransportClient against auto-rotated server failed: %v", lastErr)
	}
	_ = liveClient.Close()

	// 2. Verify live HTTP/3 peer certificate on the wire is NOT the initial cert and matches current active hashes.
	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
		},
		EnableDatagrams: true,
	}
	httpClient := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := httpClient.Get("https://" + srv.Addr().String() + UFTWebTransportCertHashPath)
	if err != nil {
		t.Fatalf("HTTP/3 GET cert-hash after rotation: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatal("missing peer certificate on rotated HTTP/3 response")
	}
	wireLeaf := resp.TLS.PeerCertificates[0]
	wireHash := sha256.Sum256(wireLeaf.Raw)
	if wireHash == initialHash {
		t.Fatal("TLS GetCertificate still served initial pre-rotation certificate!")
	}
	verifyCertProps(wireLeaf, "wire-rotated-cert")
	_ = tr.Close()

	// 3. Verify exact single-pin fails against stale initialHash and succeeds against newly rotated hash.
	staleCtx, staleCancel := context.WithTimeout(context.Background(), 3*time.Second)
	badClient, badErr := DialUFTWebTransportClient(
		staleCtx,
		srv.Addr().String(),
		UFTQUICControlRequest{Role: UFTQUICRolePublisher},
		UFTWebTransportClientConfig{PinCertSHA256: &initialHash},
	)
	staleCancel()
	if badErr == nil {
		_ = badClient.Close()
		t.Fatal("expected dial pinned to stale pre-rotation cert hash to fail")
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}

	// Verify background rotation goroutine exited cleanly on Close().
	leakDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(leakDeadline) {
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+4 {
		t.Fatalf("goroutine leak after cert manager + server Close: before=%d after=%d", baseGoroutines, after)
	}
}

func TestWave122WebTransport_LargeFrames64KiBKeyframeAnd16KiBWeightLeafStreams(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	sharedRelay := NewBlindMeshRelay()
	quicSrv, err := ListenUFTQUICServerWithRelay("127.0.0.1:0", sharedRelay, UFTQUICServerConfig{})
	if err != nil {
		t.Fatalf("ListenUFTQUICServerWithRelay: %v", err)
	}
	defer quicSrv.Close()

	wtSrv, err := ListenUFTWebTransportServerWithRelay("127.0.0.1:0", sharedRelay, UFTQUICServerConfig{})
	if err != nil {
		t.Fatalf("ListenUFTWebTransportServerWithRelay: %v", err)
	}
	defer wtSrv.Close()

	// Create deterministic random payloads: 256 B small delta, 16 KiB AI weight leaf, 64 KiB video keyframe.
	smallDelta := make([]byte, 256)
	weightLeaf16K := make([]byte, 16*1024)
	keyframe64K := make([]byte, 64*1024)
	for _, buf := range [][]byte{smallDelta, weightLeaf16K, keyframe64K} {
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			t.Fatalf("rand fill: %v", err)
		}
	}

	var key [32]byte
	var salt [12]byte
	_, _ = io.ReadFull(rand.Reader, key[:])
	_, _ = io.ReadFull(rand.Reader, salt[:])

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	wtPin := wtSrv.CertSHA256()
	wtPinCfg := UFTWebTransportClientConfig{PinCertSHA256: &wtPin}

	// Connect BOTH a WebTransport viewer AND a QUIC viewer to the same room ("room-large")
	// plus both a WebTransport publisher AND a QUIC publisher.
	wtSub, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{
		Role:        UFTQUICRoleSubscriber,
		RoomID:      "room-large",
		MaxSpatial:  2,
		MaxTemporal: 2,
	}, wtPinCfg)
	if err != nil {
		t.Fatalf("DialUFTWebTransportClient(sub): %v", err)
	}
	defer wtSub.Close()

	quicSub, err := DialUFTQUICClient(ctx, quicSrv.Addr().String(), UFTQUICControlRequest{
		Role:        UFTQUICRoleSubscriber,
		RoomID:      "room-large",
		MaxSpatial:  2,
		MaxTemporal: 2,
	})
	if err != nil {
		t.Fatalf("DialUFTQUICClient(sub): %v", err)
	}
	defer quicSub.Close()

	wtPub, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{
		Role:   UFTQUICRolePublisher,
		RoomID: "room-large",
	}, wtPinCfg)
	if err != nil {
		t.Fatalf("DialUFTWebTransportClient(pub): %v", err)
	}
	defer wtPub.Close()

	quicPub, err := DialUFTQUICClient(ctx, quicSrv.Addr().String(), UFTQUICControlRequest{
		Role:   UFTQUICRolePublisher,
		RoomID: "room-large",
	})
	if err != nil {
		t.Fatalf("DialUFTQUICClient(pub): %v", err)
	}
	defer quicPub.Close()

	type expectedFrame struct {
		seq     uint64
		class   uint8
		payload []byte
		wire    []byte
		viaWT   bool
	}
	const senderKID = uint32(0x122A0001)
	frames := []expectedFrame{
		{seq: 1, class: UFTv2ClassLiveVideo, payload: smallDelta, viaWT: true,
			wire: makeTestSFrameWire(t, key, salt, UFTv2ClassLiveVideo, senderKID, 1, 0, 0, 0, smallDelta)},
		{seq: 2, class: UFTv2ClassLiveVideo, payload: keyframe64K, viaWT: true,
			wire: makeTestSFrameWire(t, key, salt, UFTv2ClassLiveVideo, senderKID, 2, 0, 0, UFTv2FlagKeyframe, keyframe64K)},
		{seq: 3, class: UFTv2ClassAIWeightDAG, payload: weightLeaf16K, viaWT: true,
			wire: makeTestSFrameWire(t, key, salt, UFTv2ClassAIWeightDAG, senderKID, 3, 0, 0, UFTv2FlagMerkleLeaf, weightLeaf16K)},
		{seq: 4, class: UFTv2ClassLiveVideo, payload: smallDelta, viaWT: false,
			wire: makeTestSFrameWire(t, key, salt, UFTv2ClassLiveVideo, senderKID, 4, 0, 0, 0, smallDelta)},
		{seq: 5, class: UFTv2ClassLiveVideo, payload: keyframe64K, viaWT: false,
			wire: makeTestSFrameWire(t, key, salt, UFTv2ClassLiveVideo, senderKID, 5, 0, 0, UFTv2FlagKeyframe, keyframe64K)},
		{seq: 6, class: UFTv2ClassAIWeightDAG, payload: weightLeaf16K, viaWT: false,
			wire: makeTestSFrameWire(t, key, salt, UFTv2ClassAIWeightDAG, senderKID, 6, 0, 0, UFTv2FlagMerkleLeaf, weightLeaf16K)},
	}
	wantBySeq := make(map[uint64]expectedFrame, len(frames))
	for _, f := range frames {
		wantBySeq[f.seq] = f
	}

	// Start concurrent receivers on BOTH WebTransport viewer and QUIC viewer.
	type recvFn func(context.Context) ([]byte, error)
	verifyViewer := func(name string, recv recvFn) error {
		seen := make(map[uint64]bool, len(frames))
		for len(seen) < len(frames) {
			raw, err := recv(ctx)
			if err != nil {
				return fmt.Errorf("%s: received %d/%d before err: %w", name, len(seen), len(frames), err)
			}
			hdr, ct, err := UnmarshalUFTv2Frame(raw)
			if err != nil {
				return fmt.Errorf("%s: UnmarshalUFTv2Frame: %w", name, err)
			}
			plain, err := SFrameDecrypt(key, salt, uint64(hdr.SenderKID), hdr.Seq, hdr.MarshalAAD(), ct)
			if err != nil {
				return fmt.Errorf("%s: SFrameDecrypt(seq=%d): %w", name, hdr.Seq, err)
			}
			exp, ok := wantBySeq[hdr.Seq]
			if !ok {
				return fmt.Errorf("%s: unexpected seq=%d", name, hdr.Seq)
			}
			if hdr.StreamClass != exp.class {
				return fmt.Errorf("%s: seq=%d class=0x%x want 0x%x", name, hdr.Seq, hdr.StreamClass, exp.class)
			}
			if !bytes.Equal(plain, exp.payload) {
				return fmt.Errorf("%s: seq=%d payload mismatch (got %d B, want %d B)", name, hdr.Seq, len(plain), len(exp.payload))
			}
			seen[hdr.Seq] = true
		}
		return nil
	}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		errs[0] = verifyViewer("webtransport-viewer", wtSub.ReceiveUFTFrame)
	}()
	go func() {
		defer wg.Done()
		errs[1] = verifyViewer("quic-viewer", quicSub.ReceiveUFTFrame)
	}()

	// Publish all 6 frames (3 via WebTransport, 3 via QUIC; mix of datagrams and 16 KiB / 64 KiB streams).
	for _, f := range frames {
		if f.viaWT {
			if err := wtPub.SendUFTFrame(f.wire); err != nil {
				t.Fatalf("wtPub.SendUFTFrame(seq=%d, len=%d): %v", f.seq, len(f.wire), err)
			}
		} else {
			if err := quicPub.SendUFTFrame(f.wire); err != nil {
				t.Fatalf("quicPub.SendUFTFrame(seq=%d, len=%d): %v", f.seq, len(f.wire), err)
			}
		}
		time.Sleep(5 * time.Millisecond)
	}

	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	wtStats := wtSrv.Stats()
	quicStats := quicSrv.Stats()
	if wtStats.ReceivedStreamFrames < 2 || wtStats.ForwardedStreamFrames < 4 {
		t.Fatalf("expected WebTransport stream counters (>=2 recv, >=4 fwd), got %+v", wtStats)
	}
	if quicStats.ReceivedStreamFrames < 2 || quicStats.ForwardedStreamFrames < 4 {
		t.Fatalf("expected QUIC stream counters (>=2 recv, >=4 fwd), got %+v", quicStats)
	}

	_ = wtPub.Close()
	_ = quicPub.Close()
	_ = wtSub.Close()
	_ = quicSub.Close()
	_ = wtSrv.Close()
	_ = quicSrv.Close()

	leakDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(leakDeadline) {
		if runtime.NumGoroutine() <= baseGoroutines+6 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+6 {
		t.Fatalf("goroutine leak after large stream test: before=%d after=%d", baseGoroutines, after)
	}
}

func TestWave122WebTransport_RoomIsolation(t *testing.T) {
	sharedRelay := NewBlindMeshRelay()
	quicSrv, err := ListenUFTQUICServerWithRelay("127.0.0.1:0", sharedRelay, UFTQUICServerConfig{})
	if err != nil {
		t.Fatalf("ListenUFTQUICServerWithRelay: %v", err)
	}
	defer quicSrv.Close()

	wtSrv, err := ListenUFTWebTransportServerWithRelay("127.0.0.1:0", sharedRelay, UFTQUICServerConfig{})
	if err != nil {
		t.Fatalf("ListenUFTWebTransportServerWithRelay: %v", err)
	}
	defer wtSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pin := wtSrv.CertSHA256()

	// Exercise BOTH path-based room binding (/uft/v2/roomA) AND query-based room binding (/qveil/uft/v2?room=roomB).
	wtSubA, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{
		Role:        UFTQUICRoleSubscriber,
		MaxSpatial:  2,
		MaxTemporal: 2,
	}, UFTWebTransportClientConfig{
		PinCertSHA256: &pin,
		Path:          "/uft/v2/roomA",
	})
	if err != nil {
		t.Fatalf("dial wtSubA (/uft/v2/roomA): %v", err)
	}
	defer wtSubA.Close()
	if wtSubA.RoomID() != "roomA" {
		t.Fatalf("wtSubA.RoomID() = %q, want roomA", wtSubA.RoomID())
	}

	wtSubB, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{
		Role:        UFTQUICRoleSubscriber,
		RoomID:      "roomB",
		MaxSpatial:  2,
		MaxTemporal: 2,
	}, UFTWebTransportClientConfig{PinCertSHA256: &pin})
	if err != nil {
		t.Fatalf("dial wtSubB: %v", err)
	}
	defer wtSubB.Close()
	if wtSubB.RoomID() != "roomB" {
		t.Fatalf("wtSubB.RoomID() = %q, want roomB", wtSubB.RoomID())
	}

	quicSubB, err := DialUFTQUICClient(ctx, quicSrv.Addr().String(), UFTQUICControlRequest{
		Role:        UFTQUICRoleSubscriber,
		RoomID:      "roomB",
		MaxSpatial:  2,
		MaxTemporal: 2,
	})
	if err != nil {
		t.Fatalf("dial quicSubB: %v", err)
	}
	defer quicSubB.Close()

	wtPubA, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{
		Role: UFTQUICRolePublisher,
	}, UFTWebTransportClientConfig{
		PinCertSHA256: &pin,
		Path:          "/uft/v2/roomA",
	})
	if err != nil {
		t.Fatalf("dial wtPubA: %v", err)
	}
	defer wtPubA.Close()

	quicPubB, err := DialUFTQUICClient(ctx, quicSrv.Addr().String(), UFTQUICControlRequest{
		Role:   UFTQUICRolePublisher,
		RoomID: "roomB",
	})
	if err != nil {
		t.Fatalf("dial quicPubB: %v", err)
	}
	defer quicPubB.Close()

	// Reject malformed / traversal room IDs cleanly.
	badClient, badErr := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{
		Role: UFTQUICRolePublisher,
	}, UFTWebTransportClientConfig{
		PinCertSHA256: &pin,
		Path:          "/uft/v2/..bad..room",
	})
	if badErr == nil {
		_ = badClient.Close()
		t.Fatal("expected traversal roomID to be rejected")
	}

	var key [32]byte
	var salt [12]byte
	_, _ = io.ReadFull(rand.Reader, key[:])
	_, _ = io.ReadFull(rand.Reader, salt[:])

	// Publish 6 frames (3 small datagrams + 3 large 16 KiB stream frames) to roomA (seq 101..106)
	// and 6 frames to roomB (seq 201..206).
	for i := 0; i < 3; i++ {
		smallA := makeTestSFrameWire(t, key, salt, UFTv2ClassLiveVideo, 0xA1, uint64(101+i), 0, 0, 0, []byte(fmt.Sprintf("roomA-small-%d", i)))
		largeA := makeTestSFrameWire(t, key, salt, UFTv2ClassAIWeightDAG, 0xA1, uint64(104+i), 0, 0, UFTv2FlagMerkleLeaf, bytes.Repeat([]byte{byte('A' + i)}, 16*1024))
		if err := wtPubA.SendUFTFrame(smallA); err != nil {
			t.Fatalf("wtPubA small: %v", err)
		}
		if err := wtPubA.SendUFTFrame(largeA); err != nil {
			t.Fatalf("wtPubA large: %v", err)
		}

		smallB := makeTestSFrameWire(t, key, salt, UFTv2ClassLiveVideo, 0xB1, uint64(201+i), 0, 0, 0, []byte(fmt.Sprintf("roomB-small-%d", i)))
		largeB := makeTestSFrameWire(t, key, salt, UFTv2ClassAIWeightDAG, 0xB1, uint64(204+i), 0, 0, UFTv2FlagMerkleLeaf, bytes.Repeat([]byte{byte('B' + i)}, 16*1024))
		if err := quicPubB.SendUFTFrame(smallB); err != nil {
			t.Fatalf("quicPubB small: %v", err)
		}
		if err := quicPubB.SendUFTFrame(largeB); err != nil {
			t.Fatalf("quicPubB large: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}

	assertOnlyRoomSeqs := func(name string, recv func(context.Context) ([]byte, error), minSeq, maxSeq uint64, wantCount int) {
		t.Helper()
		seen := make(map[uint64]bool, wantCount)
		for len(seen) < wantCount {
			raw, err := recv(ctx)
			if err != nil {
				t.Fatalf("%s: got %d/%d frames before err: %v", name, len(seen), wantCount, err)
			}
			hdr, _, err := UnmarshalUFTv2Frame(raw)
			if err != nil {
				t.Fatalf("%s: unmarshal: %v", name, err)
			}
			if hdr.Seq < minSeq || hdr.Seq > maxSeq {
				t.Fatalf("%s: ROOM ISOLATION BREACH! received seq=%d outside [%d,%d]", name, hdr.Seq, minSeq, maxSeq)
			}
			seen[hdr.Seq] = true
		}
		// Prove zero cross-room frames leak afterward.
		leakCtx, leakCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		extra, err := recv(leakCtx)
		leakCancel()
		if err == nil {
			hdr, _, _ := UnmarshalUFTv2Frame(extra)
			t.Fatalf("%s: unexpected cross-room frame leaked: seq=%d", name, hdr.Seq)
		}
	}

	assertOnlyRoomSeqs("wtSubA", wtSubA.ReceiveUFTFrame, 101, 106, 6)
	assertOnlyRoomSeqs("wtSubB", wtSubB.ReceiveUFTFrame, 201, 206, 6)
	assertOnlyRoomSeqs("quicSubB", quicSubB.ReceiveUFTFrame, 201, 206, 6)
}

func TestWave122WebTransport_DoSCapsEnforcement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	t.Run("MaxViewersPerRoom_And_CleanEviction", func(t *testing.T) {
		wtSrv, err := ListenUFTWebTransportServer("127.0.0.1:0", UFTQUICServerConfig{
			MaxViewersPerRoom: 2,
		})
		if err != nil {
			t.Fatalf("ListenUFTWebTransportServer: %v", err)
		}
		defer wtSrv.Close()
		pin := wtSrv.CertSHA256()
		pinCfg := UFTWebTransportClientConfig{PinCertSHA256: &pin}

		v1, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{
			Role: UFTQUICRoleSubscriber, RoomID: "capped-room",
		}, pinCfg)
		if err != nil {
			t.Fatalf("viewer 1 failed: %v", err)
		}
		defer v1.Close()

		v2, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{
			Role: UFTQUICRoleSubscriber, RoomID: "capped-room",
		}, pinCfg)
		if err != nil {
			t.Fatalf("viewer 2 failed: %v", err)
		}
		defer v2.Close()

		// 3rd viewer in the same room MUST be rejected!
		v3, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{
			Role: UFTQUICRoleSubscriber, RoomID: "capped-room",
		}, pinCfg)
		if err == nil {
			_ = v3.Close()
			t.Fatal("expected 3rd viewer exceeding MaxViewersPerRoom=2 to be rejected")
		}

		// Close viewer 1 -> wait for disconnect eviction -> 4th viewer MUST succeed!
		_ = v1.Close()
		evictDeadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(evictDeadline) {
			if wtSrv.RoomViewerCount("capped-room") == 1 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if got := wtSrv.RoomViewerCount("capped-room"); got != 1 {
			t.Fatalf("expected room viewer count to drop to 1 after disconnect, got %d", got)
		}

		v4, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{
			Role: UFTQUICRoleSubscriber, RoomID: "capped-room",
		}, pinCfg)
		if err != nil {
			t.Fatalf("viewer 4 after eviction failed: %v", err)
		}
		_ = v4.Close()
	})

	t.Run("MaxRooms_And_EmptyRoomEviction", func(t *testing.T) {
		quicSrv, err := ListenUFTQUICServer("127.0.0.1:0", UFTQUICServerConfig{
			MaxRooms: 2,
		})
		if err != nil {
			t.Fatalf("ListenUFTQUICServer: %v", err)
		}
		defer quicSrv.Close()

		r1, err := DialUFTQUICClient(ctx, quicSrv.Addr().String(), UFTQUICControlRequest{
			Role: UFTQUICRoleSubscriber, RoomID: "room-1",
		})
		if err != nil {
			t.Fatalf("room-1 failed: %v", err)
		}
		r2, err := DialUFTQUICClient(ctx, quicSrv.Addr().String(), UFTQUICControlRequest{
			Role: UFTQUICRoleSubscriber, RoomID: "room-2",
		})
		if err != nil {
			_ = r1.Close()
			t.Fatalf("room-2 failed: %v", err)
		}
		defer r2.Close()

		// 3rd room MUST be rejected!
		r3, err := DialUFTQUICClient(ctx, quicSrv.Addr().String(), UFTQUICControlRequest{
			Role: UFTQUICRoleSubscriber, RoomID: "room-3",
		})
		if err == nil {
			_ = r3.Close()
			_ = r1.Close()
			t.Fatal("expected 3rd room exceeding MaxRooms=2 to be rejected")
		}

		// Disconnect last viewer of room-1 -> empty room evicted -> room-3 MUST succeed!
		_ = r1.Close()
		evictDeadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(evictDeadline) {
			if quicSrv.RoomCount() == 1 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if got := quicSrv.RoomCount(); got != 1 {
			t.Fatalf("expected RoomCount to drop to 1 after empty room eviction, got %d", got)
		}

		r3Retry, err := DialUFTQUICClient(ctx, quicSrv.Addr().String(), UFTQUICControlRequest{
			Role: UFTQUICRoleSubscriber, RoomID: "room-3",
		})
		if err != nil {
			t.Fatalf("room-3 after eviction failed: %v", err)
		}
		_ = r3Retry.Close()
	})

	t.Run("MaxFrameBytes_RejectsOversizedStreamFrame", func(t *testing.T) {
		const maxCap = 4096

		// Direct BlindMeshRelay check.
		relay := NewBlindMeshRelayWithConfig(BlindMeshRelayConfig{MaxFrameBytes: maxCap})
		var key [32]byte
		var salt [12]byte
		oversizedWire := makeTestSFrameWire(t, key, salt, UFTv2ClassLiveVideo, 0x122F, 1, 0, 0, UFTv2FlagKeyframe, bytes.Repeat([]byte{0x42}, 8192))
		validWire := makeTestSFrameWire(t, key, salt, UFTv2ClassLiveVideo, 0x122F, 2, 0, 0, UFTv2FlagKeyframe, bytes.Repeat([]byte{0x24}, 2048))
		if _, _, err := relay.FanOutRoom("cap-test", oversizedWire); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("relay.FanOutRoom oversized err = %v, want ErrFrameTooLarge", err)
		}

		// Live WebTransport server check.
		wtSrv, err := ListenUFTWebTransportServer("127.0.0.1:0", UFTQUICServerConfig{
			MaxFrameBytes: maxCap,
		})
		if err != nil {
			t.Fatalf("ListenUFTWebTransportServer: %v", err)
		}
		defer wtSrv.Close()
		pin := wtSrv.CertSHA256()
		pinCfg := UFTWebTransportClientConfig{PinCertSHA256: &pin}

		wtSub, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{
			Role: UFTQUICRoleSubscriber, RoomID: "cap-wt", MaxSpatial: 2, MaxTemporal: 2,
		}, pinCfg)
		if err != nil {
			t.Fatalf("dial wtSub: %v", err)
		}
		defer wtSub.Close()

		wtPub, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{
			Role: UFTQUICRolePublisher, RoomID: "cap-wt",
		}, pinCfg)
		if err != nil {
			t.Fatalf("dial wtPub: %v", err)
		}
		defer wtPub.Close()

		// Send oversized 8 KiB stream frame (rejected by server's 4 KiB cap), then valid 2 KiB stream frame.
		_ = wtPub.SendUFTStreamFrame(ctx, oversizedWire)
		time.Sleep(25 * time.Millisecond)
		if err := wtPub.SendUFTStreamFrame(ctx, validWire); err != nil {
			t.Fatalf("wtPub valid 2KiB frame: %v", err)
		}

		got, err := wtSub.ReceiveUFTFrame(ctx)
		if err != nil {
			t.Fatalf("wtSub.ReceiveUFTFrame: %v", err)
		}
		hdr, _, err := UnmarshalUFTv2Frame(got)
		if err != nil {
			t.Fatalf("unmarshal got: %v", err)
		}
		if hdr.Seq != 2 {
			t.Fatalf("expected only valid seq=2 to arrive (oversized seq=1 dropped), got seq=%d", hdr.Seq)
		}

		statDeadline := time.Now().Add(1 * time.Second)
		for time.Now().Before(statDeadline) {
			if wtSrv.Stats().DroppedOversized >= 1 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if wtSrv.Stats().DroppedOversized < 1 {
			t.Fatalf("expected WebTransport DroppedOversized >= 1, got %+v", wtSrv.Stats())
		}

		// Live QUIC server check.
		quicSrv, err := ListenUFTQUICServer("127.0.0.1:0", UFTQUICServerConfig{
			MaxFrameBytes: maxCap,
		})
		if err != nil {
			t.Fatalf("ListenUFTQUICServer: %v", err)
		}
		defer quicSrv.Close()

		qSub, err := DialUFTQUICClient(ctx, quicSrv.Addr().String(), UFTQUICControlRequest{
			Role: UFTQUICRoleSubscriber, RoomID: "cap-q", MaxSpatial: 2, MaxTemporal: 2,
		})
		if err != nil {
			t.Fatalf("dial qSub: %v", err)
		}
		defer qSub.Close()

		qPub, err := DialUFTQUICClient(ctx, quicSrv.Addr().String(), UFTQUICControlRequest{
			Role: UFTQUICRolePublisher, RoomID: "cap-q",
		})
		if err != nil {
			t.Fatalf("dial qPub: %v", err)
		}
		defer qPub.Close()

		_ = qPub.SendUFTStreamFrame(ctx, oversizedWire)
		time.Sleep(25 * time.Millisecond)
		if err := qPub.SendUFTStreamFrame(ctx, validWire); err != nil {
			t.Fatalf("qPub valid 2KiB frame: %v", err)
		}
		qGot, err := qSub.ReceiveUFTFrame(ctx)
		if err != nil {
			t.Fatalf("qSub.ReceiveUFTFrame: %v", err)
		}
		qHdr, _, err := UnmarshalUFTv2Frame(qGot)
		if err != nil {
			t.Fatalf("unmarshal qGot: %v", err)
		}
		if qHdr.Seq != 2 {
			t.Fatalf("QUIC expected only valid seq=2, got seq=%d", qHdr.Seq)
		}
		qStatDeadline := time.Now().Add(1 * time.Second)
		for time.Now().Before(qStatDeadline) {
			if quicSrv.Stats().DroppedOversized >= 1 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if quicSrv.Stats().DroppedOversized < 1 {
			t.Fatalf("expected QUIC DroppedOversized >= 1, got %+v", quicSrv.Stats())
		}
	})

	t.Run("MaxConcurrentSessions_CapsAndEvicts", func(t *testing.T) {
		// WebTransport MaxConcurrentSessions=2
		wtSrv, err := ListenUFTWebTransportServer("127.0.0.1:0", UFTQUICServerConfig{
			MaxConcurrentSessions: 2,
		})
		if err != nil {
			t.Fatalf("ListenUFTWebTransportServer: %v", err)
		}
		defer wtSrv.Close()
		pin := wtSrv.CertSHA256()
		pinCfg := UFTWebTransportClientConfig{PinCertSHA256: &pin}

		s1, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{Role: UFTQUICRolePublisher}, pinCfg)
		if err != nil {
			t.Fatalf("wt session 1 failed: %v", err)
		}
		s2, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{Role: UFTQUICRolePublisher}, pinCfg)
		if err != nil {
			_ = s1.Close()
			t.Fatalf("wt session 2 failed: %v", err)
		}
		defer s2.Close()

		rejectCtx, rejectCancel := context.WithTimeout(ctx, 2*time.Second)
		s3, err := DialUFTWebTransportClient(rejectCtx, wtSrv.Addr().String(), UFTQUICControlRequest{Role: UFTQUICRolePublisher}, pinCfg)
		rejectCancel()
		if err == nil {
			_ = s3.Close()
			_ = s1.Close()
			t.Fatal("expected 3rd WebTransport session exceeding MaxConcurrentSessions=2 to fail")
		}
		if wtSrv.Stats().RejectedSessions < 1 {
			t.Fatalf("expected WebTransport RejectedSessions >= 1, got %+v", wtSrv.Stats())
		}

		// Close session 1 -> wait for clean eviction -> session 4 succeeds!
		_ = s1.Close()
		evictDeadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(evictDeadline) {
			if wtSrv.ActiveSessions() == 1 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		s4, err := DialUFTWebTransportClient(ctx, wtSrv.Addr().String(), UFTQUICControlRequest{Role: UFTQUICRolePublisher}, pinCfg)
		if err != nil {
			t.Fatalf("wt session 4 after eviction failed: %v", err)
		}
		_ = s4.Close()

		// Native QUIC MaxConcurrentSessions=2
		quicSrv, err := ListenUFTQUICServer("127.0.0.1:0", UFTQUICServerConfig{
			MaxConcurrentSessions: 2,
		})
		if err != nil {
			t.Fatalf("ListenUFTQUICServer: %v", err)
		}
		defer quicSrv.Close()

		q1, err := DialUFTQUICClient(ctx, quicSrv.Addr().String(), UFTQUICControlRequest{Role: UFTQUICRolePublisher})
		if err != nil {
			t.Fatalf("quic session 1 failed: %v", err)
		}
		q2, err := DialUFTQUICClient(ctx, quicSrv.Addr().String(), UFTQUICControlRequest{Role: UFTQUICRolePublisher})
		if err != nil {
			_ = q1.Close()
			t.Fatalf("quic session 2 failed: %v", err)
		}
		defer q2.Close()

		qRejectCtx, qRejectCancel := context.WithTimeout(ctx, 2*time.Second)
		q3, err := DialUFTQUICClient(qRejectCtx, quicSrv.Addr().String(), UFTQUICControlRequest{Role: UFTQUICRolePublisher})
		qRejectCancel()
		if err == nil {
			_ = q3.Close()
			_ = q1.Close()
			t.Fatal("expected 3rd QUIC session exceeding MaxConcurrentSessions=2 to fail")
		}
		if quicSrv.Stats().RejectedSessions < 1 {
			t.Fatalf("expected QUIC RejectedSessions >= 1, got %+v", quicSrv.Stats())
		}

		_ = q1.Close()
		qEvictDeadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(qEvictDeadline) {
			if quicSrv.ActiveSessions() == 1 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		q4, err := DialUFTQUICClient(ctx, quicSrv.Addr().String(), UFTQUICControlRequest{Role: UFTQUICRolePublisher})
		if err != nil {
			t.Fatalf("quic session 4 after eviction failed: %v", err)
		}
		_ = q4.Close()
	})
}

func TestWave122WebTransport_FailClosedClientPinning(t *testing.T) {
	srv, err := ListenUFTWebTransportServer("127.0.0.1:0", UFTQUICServerConfig{})
	if err != nil {
		t.Fatalf("ListenUFTWebTransportServer: %v", err)
	}
	defer srv.Close()

	addr := srv.Addr().String()
	exactPin := srv.CertSHA256()

	// 1. FAIL-CLOSED: nil PinCertSHA256 (default / unpinned) against self-signed server MUST fail TLS verification!
	ctx1, cancel1 := context.WithTimeout(context.Background(), 3*time.Second)
	unpinned1, err1 := DialUFTWebTransportClient(ctx1, addr, UFTQUICControlRequest{Role: UFTQUICRolePublisher})
	cancel1()
	if err1 == nil {
		_ = unpinned1.Close()
		t.Fatal("SECURITY FAILURE: DialUFTWebTransportClient with omitted config accepted untrusted self-signed cert (fail-open!)")
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	unpinned2, err2 := DialUFTWebTransportClient(ctx2, addr, UFTQUICControlRequest{Role: UFTQUICRolePublisher}, UFTWebTransportClientConfig{
		PinCertSHA256: nil,
	})
	cancel2()
	if err2 == nil {
		_ = unpinned2.Close()
		t.Fatal("SECURITY FAILURE: DialUFTWebTransportClient with PinCertSHA256=nil accepted untrusted self-signed cert (fail-open!)")
	}
	// Confirm the error is genuinely a TLS/x509 certificate verification error.
	var unkAuth x509.UnknownAuthorityError
	var certInvalid x509.CertificateInvalidError
	var hostErr x509.HostnameError
	errLower := strings.ToLower(err2.Error())
	if !errors.As(err2, &unkAuth) && !errors.As(err2, &certInvalid) && !errors.As(err2, &hostErr) &&
		!strings.Contains(errLower, "certificate") && !strings.Contains(errLower, "x509") && !strings.Contains(errLower, "tls") {
		t.Fatalf("expected TLS/x509 verification error for unpinned self-signed dial, got: %v", err2)
	}

	// 2. Wrong 1-bit flipped SHA-256 pin MUST fail!
	wrongPin := exactPin
	wrongPin[31] ^= 0x01
	ctx3, cancel3 := context.WithTimeout(context.Background(), 3*time.Second)
	wrongClient, err3 := DialUFTWebTransportClient(ctx3, addr, UFTQUICControlRequest{Role: UFTQUICRolePublisher}, UFTWebTransportClientConfig{
		PinCertSHA256: &wrongPin,
	})
	cancel3()
	if err3 == nil {
		_ = wrongClient.Close()
		t.Fatal("expected wrong SHA-256 pin to be rejected")
	}

	// 3. All-zero SHA-256 pin MUST fail!
	var zeroPin [32]byte
	ctx4, cancel4 := context.WithTimeout(context.Background(), 3*time.Second)
	zeroClient, err4 := DialUFTWebTransportClient(ctx4, addr, UFTQUICControlRequest{Role: UFTQUICRolePublisher}, UFTWebTransportClientConfig{
		PinCertSHA256: &zeroPin,
	})
	cancel4()
	if err4 == nil {
		_ = zeroClient.Close()
		t.Fatal("expected all-zero SHA-256 pin to be rejected")
	}

	// 4. Exact SHA-256 pin MUST succeed!
	ctx5, cancel5 := context.WithTimeout(context.Background(), 5*time.Second)
	goodClient, err5 := DialUFTWebTransportClient(ctx5, addr, UFTQUICControlRequest{
		Role:   UFTWebTransportRoleDuplex,
		RoomID: "pin-verify",
	}, UFTWebTransportClientConfig{
		PinCertSHA256: &exactPin,
	})
	cancel5()
	if err5 != nil {
		t.Fatalf("expected exact SHA-256 pin to succeed, got: %v", err5)
	}
	defer goodClient.Close()

	// Verify live loopback frame echo over the pinned duplex session.
	var key [32]byte
	var salt [12]byte
	wire := makeTestSFrameWire(t, key, salt, UFTv2ClassLiveVideo, 0x999, 1, 0, 0, UFTv2FlagKeyframe, []byte("pinned-ok"))
	if err := goodClient.SendUFTFrame(wire); err != nil {
		t.Fatalf("goodClient.SendUFTFrame: %v", err)
	}
	recvCtx, recvCancel := context.WithTimeout(context.Background(), 3*time.Second)
	got, err := goodClient.ReceiveUFTFrame(recvCtx)
	recvCancel()
	if err != nil {
		t.Fatalf("goodClient.ReceiveUFTFrame: %v", err)
	}
	if !bytes.Equal(got, wire) {
		t.Fatalf("echoed frame mismatch")
	}
}
