package qveil

import (
	"bytes"
	"encoding/json"
	"net"
	"testing"
)

func TestOverlayNodeBlindPassAdmissionAndClearnetBlock(t *testing.T) {
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	vv, err := NewVoucherVerifier("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatalf("NewVoucherVerifier: %v", err)
	}

	// Start a mock allowlisted next-hop overlay relay (echoes opaque encrypted bytes)
	nextLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen next hop: %v", err)
	}
	defer nextLn.Close()
	go func() {
		c, err := nextLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 128)
		n, err := c.Read(buf)
		if err == nil && n > 0 {
			_, _ = c.Write(buf[:n])
		}
	}()

	node, err := StartOverlayNode(OverlayNodeConfig{
		ListenAddr:      "127.0.0.1:0",
		PadCells:        true,
		VoucherVerifier: vv,
		AllowedNextHops: map[string]struct{}{
			nextLn.Addr().String(): {},
		},
	})
	if err != nil {
		t.Fatalf("StartOverlayNode: %v", err)
	}
	defer node.Close()

	clientID, _ := GenerateScopedIdentity("ephemeral_client")

	// Mint 1 real RFC 9474 blind membership pass
	req, pending, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatalf("NewBlindedVoucherRequest: %v", err)
	}
	bsig, err := issuer.BlindSign(req)
	if err != nil {
		t.Fatalf("BlindSign: %v", err)
	}
	voucher, err := pending.Finalize(bsig)
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	rawV, _ := json.Marshal(voucher)

	// 1. Reject dial without blind pass
	c1, err := net.Dial("tcp", node.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial 1: %v", err)
	}
	s1, err := HandshakeInitiator(c1, clientID, true)
	if err != nil {
		t.Fatalf("hs 1: %v", err)
	}
	_ = s1.SendFrame(MsgGuardDialExit, 0, []byte(nextLn.Addr().String()))
	mt, _, _, _, err := s1.RecvFrame()
	if err != nil || mt != MsgVoucherRejected {
		t.Fatalf("expected MsgVoucherRejected without pass, got mt=%d err=%v", mt, err)
	}
	_ = s1.Close()

	// 2. Reject clearnet / unallowlisted target EVEN WITH valid blind pass!
	c2, err := net.Dial("tcp", node.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial 2: %v", err)
	}
	s2, err := HandshakeInitiator(c2, clientID, true)
	if err != nil {
		t.Fatalf("hs 2: %v", err)
	}
	_ = s2.SendFrame(MsgVoucherPresent, 0, rawV)
	mt, _, _, _, err = s2.RecvFrame()
	if err != nil || mt != MsgVoucherAccepted {
		t.Fatalf("expected MsgVoucherAccepted, got mt=%d err=%v", mt, err)
	}
	_ = s2.SendFrame(MsgGuardDialExit, 0, []byte("example.com:443"))
	mt, _, _, _, err = s2.RecvFrame()
	if err != nil || mt != MsgVoucherRejected {
		t.Fatalf("expected MsgVoucherRejected for clearnet target, got mt=%d err=%v", mt, err)
	}
	_ = s2.Close()
	if node.ClearnetBlocked.Load() != 1 {
		t.Fatalf("expected ClearnetBlocked == 1, got %d", node.ClearnetBlocked.Load())
	}

	// 3. Valid blind pass + allowlisted next-hop succeeds and splices opaque bytes
	c3, err := net.Dial("tcp", node.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial 3: %v", err)
	}
	s3, err := HandshakeInitiator(c3, clientID, true)
	if err != nil {
		t.Fatalf("hs 3: %v", err)
	}
	_ = s3.SendFrame(MsgVoucherPresent, 0, rawV)
	mt, _, _, _, err = s3.RecvFrame()
	if err != nil || mt != MsgVoucherAccepted {
		t.Fatalf("expected MsgVoucherAccepted on valid pass, got mt=%d err=%v", mt, err)
	}
	_ = s3.SendFrame(MsgGuardDialExit, 0, []byte(nextLn.Addr().String()))
	mt, _, _, _, err = s3.RecvFrame()
	if err != nil || mt != MsgGuardExitReady {
		t.Fatalf("expected MsgGuardExitReady, got mt=%d err=%v", mt, err)
	}
	want := []byte("opaque-encrypted-inner-qip01-payload")
	_ = s3.SendFrame(MsgGuardTunnelRaw, 0, want)
	mt, _, got, _, err := s3.RecvFrame()
	if err != nil || mt != MsgGuardTunnelRaw || !bytes.Equal(got, want) {
		t.Fatalf("unexpected tunnel echo: mt=%d got=%q err=%v", mt, string(got), err)
	}
	_ = s3.Close()
	if node.CircuitsRelayed.Load() != 1 {
		t.Fatalf("expected CircuitsRelayed == 1, got %d", node.CircuitsRelayed.Load())
	}
}
