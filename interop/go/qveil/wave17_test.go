package qveil

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

func TestL3TCPOutOfOrderReassemblyAndWindowControl(t *testing.T) {
	f := &l3TCPFlow{clientNextSeq: 1000}

	// Arrive out of order: [1010..1015] ("WORLD"), then [1005..1010] ("_____"), then [1000..1005] ("HELLO")
	if got := f.insertAndDrainOOO(1010, []byte("WORLD")); len(got) != 0 {
		t.Fatalf("expected buffered OOO, got %q", got)
	}
	if win := f.advertisedWindow(); win >= 65535 {
		t.Fatalf("expected reduced advertised window while OOO buffered, got %d", win)
	}
	if got := f.insertAndDrainOOO(1005, []byte("_____")); len(got) != 0 {
		t.Fatalf("expected buffered OOO, got %q", got)
	}
	// Duplicate retransmit of [1000..1003] partial overlap after arrival: deliver [1000..1005] -> drains all 15 bytes!
	got := f.insertAndDrainOOO(1000, []byte("HELLO"))
	if !bytes.Equal(got, []byte("HELLO_____WORLD")) {
		t.Fatalf("expected reassembled %q, got %q", "HELLO_____WORLD", got)
	}
	if f.clientNextSeq != 1015 || f.oooBytes != 0 {
		t.Fatalf("expected nextSeq=1015 oooBytes=0, got nextSeq=%d oooBytes=%d", f.clientNextSeq, f.oooBytes)
	}
	// Pure duplicate retransmit must be ignored
	if dup := f.insertAndDrainOOO(1000, []byte("HELLO")); len(dup) != 0 {
		t.Fatalf("expected empty on duplicate retransmit, got %q", dup)
	}
	// Partial-overlap retransmit [1012..1018] ("RLD!!!") must deliver only new tail "!!!"
	tail := f.insertAndDrainOOO(1012, []byte("RLD!!!"))
	if !bytes.Equal(tail, []byte("!!!")) || f.clientNextSeq != 1018 {
		t.Fatalf("expected partial-overlap tail %q nextSeq=1018, got %q nextSeq=%d", "!!!", tail, f.clientNextSeq)
	}
}

func TestOverlayGossipTableBlindPassAndAntiEclipse(t *testing.T) {
	epoch := "2026-12"
	iss, err := NewVoucherIssuer(epoch, 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	vv, err := NewVoucherVerifier(epoch, iss.PublicKey())
	if err != nil {
		t.Fatalf("NewVoucherVerifier: %v", err)
	}
	table := NewOverlayPeerTable(vv)
	now := time.Now().UTC()

	mintPass := func() *AccessVoucher {
		bm, pending, err := NewBlindedVoucherRequest(epoch, iss.PublicKey())
		if err != nil {
			t.Fatalf("NewBlindedVoucherRequest: %v", err)
		}
		sig, err := iss.BlindSign(bm)
		if err != nil {
			t.Fatalf("BlindSign: %v", err)
		}
		v, err := pending.Finalize(sig)
		if err != nil {
			t.Fatalf("Finalize: %v", err)
		}
		return v
	}

	// Admit 8 distinct peers in the same IPv4 /16 (203.0.x.x) -> all 8 succeed
	for i := 1; i <= OverlayMaxPeersPerPrefix; i++ {
		id, _ := GenerateScopedIdentity("overlay_middle")
		ann, err := SignOverlayPeerAnnouncement(id, fmt.Sprintf("203.0.1.%d:8443", i), "CH", uint32(1000+i), mintPass())
		if err != nil {
			t.Fatalf("SignOverlayPeerAnnouncement: %v", err)
		}
		if err := table.Admit(ann, now); err != nil {
			t.Fatalf("Admit peer %d failed: %v", i, err)
		}
	}

	// 9th peer in the SAME IPv4 /16 MUST be rejected by anti-eclipse subnet cap!
	id9, _ := GenerateScopedIdentity("overlay_middle")
	ann9, _ := SignOverlayPeerAnnouncement(id9, "203.0.2.9:8443", "CH", 9999, mintPass())
	if err := table.Admit(ann9, now); err == nil {
		t.Fatalf("expected anti-eclipse /16 rejection for 9th peer in 203.0.0.0/16")
	}

	// Peer with forged voucher MUST be rejected
	idBad, _ := GenerateScopedIdentity("overlay_middle")
	forged := &AccessVoucher{Epoch: epoch, PreparedMessage: []byte("fake"), Signature: []byte("forged")}
	annBad, _ := SignOverlayPeerAnnouncement(idBad, "198.51.100.5:8443", "IS", 4444, forged)
	if err := table.Admit(annBad, now); err == nil {
		t.Fatalf("expected forged blind voucher to be rejected")
	}

	batch := table.SampleGossipBatch(now)
	if len(batch) != OverlayMaxPeersPerPrefix {
		t.Fatalf("expected %d peers in gossip batch, got %d", OverlayMaxPeersPerPrefix, len(batch))
	}
}

func TestLoopixPoissonCoverEngine(t *testing.T) {
	eng := StartLoopixCoverEngine(10*time.Millisecond, func() error { return nil })
	deadline := time.Now().Add(1500 * time.Millisecond)
	for eng.CoverSent.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	eng.Stop()
	if eng.CoverSent.Load() < 2 {
		t.Fatalf("expected >=2 Poisson cover packets emitted, got %d", eng.CoverSent.Load())
	}
}
