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

	// Verify Pure Non-Lattice SPQR epoch rekey (pure HQC-256, zero lattice, zero ECC)
	postPayload := []byte("post-pure-non-lattice-spqr-rekey-ok")
	respDone := make(chan error, 1)
	go func() {
		// Responder processes MsgRekeyInit -> sends MsgRekeyResp -> receives postPayload on epoch 1
		mt, sid, got2, _, err := respSess.RecvFrame()
		if err != nil {
			respDone <- err
			return
		}
		if mt != 0x01 || sid != 43 || !bytes.Equal(got2, postPayload) {
			respDone <- err
			return
		}
		respDone <- respSess.SendFrame(0x01, 44, []byte("ack"))
	}()

	initRxDone := make(chan error, 1)
	go func() {
		// Initiator processes MsgRekeyResp (advancing to epoch 1) and waits for responder's epoch-1 ack
		_, _, _, _, err := initSess.RecvFrame()
		initRxDone <- err
	}()

	if err := initSess.InitiateRekey(); err != nil {
		t.Fatalf("InitiateRekey(pure-non-lattice) failed: %v", err)
	}
	// Wait briefly for MsgRekeyResp to advance initiator's epoch before sending postPayload
	for initSess.rekeyCount.Load() == 0 {
		// spin-yield until RecvFrame goroutine processes MsgRekeyResp
	}
	if err := initSess.SendFrame(0x01, 43, postPayload); err != nil {
		t.Fatalf("SendFrame post-rekey failed: %v", err)
	}
	if err := <-respDone; err != nil {
		t.Fatalf("responder post-rekey failed: %v", err)
	}
	if err := <-initRxDone; err != nil {
		t.Fatalf("initiator post-rekey ack failed: %v", err)
	}
	_ = initSess.Close()
	_ = respSess.Close()
}
