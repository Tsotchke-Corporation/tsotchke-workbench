package qveil

import (
	"bytes"
	"net"
	"testing"
)

func TestPureNonLatticeHandshakeRoundTrip(t *testing.T) {
	initID, err := GenerateScopedIdentity("ephemeral_client")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(init): %v", err)
	}
	respID, err := GenerateScopedIdentity("guard_relay")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(resp): %v", err)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	type hsRes struct {
		sess *Session
		err  error
	}
	ch := make(chan hsRes, 1)
	go func() {
		s, err := HandshakeResponder(c2, respID, true)
		ch <- hsRes{sess: s, err: err}
	}()

	initSess, err := HandshakeInitiatorPureNonLattice(c1, initID, true)
	if err != nil {
		t.Fatalf("HandshakeInitiatorPureNonLattice failed: %v", err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatalf("HandshakeResponder(pure-non-lattice) failed: %v", r.err)
	}
	respSess := r.sess

	if !initSess.PureNonLattice || !respSess.PureNonLattice {
		t.Fatalf("expected PureNonLattice=true on both sides, got init=%v resp=%v", initSess.PureNonLattice, respSess.PureNonLattice)
	}
	if !bytes.Equal(initSess.Transcript, respSess.Transcript) {
		t.Fatalf("transcript mismatch between initiator and responder")
	}

	payload := []byte("zero-lattice-zero-ecc-hqc256-slhdsa-verified")
	errCh := make(chan error, 1)
	go func() {
		errCh <- initSess.SendFrame(0x01, 42, payload)
	}()

	msgType, streamID, got, _, err := respSess.RecvFrame()
	if err != nil {
		t.Fatalf("RecvFrame failed: %v", err)
	}
	if sendErr := <-errCh; sendErr != nil {
		t.Fatalf("SendFrame failed: %v", sendErr)
	}
	if msgType != 0x01 || streamID != 42 || !bytes.Equal(got, payload) {
		t.Fatalf("unexpected frame: type=%d stream=%d payload=%q", msgType, streamID, string(got))
	}
}
