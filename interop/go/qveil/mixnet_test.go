package qveil

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestPQMixnet3HopPoissonReplayAndTamperDefense(t *testing.T) {
	var mu sync.Mutex
	delivered := make(map[string]bool)
	doneCh := make(chan struct{}, 10)

	mix3, err := StartMixNode("127.0.0.1:0", func(payload []byte) {
		mu.Lock()
		delivered[string(payload)] = true
		mu.Unlock()
		doneCh <- struct{}{}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mix3.Close()

	mix2, err := StartMixNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mix2.Close()

	mix1, err := StartMixNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mix1.Close()

	route := []MixHopSpec{
		{Node: mix1.Public(), DelayMs: 5},
		{Node: mix2.Public(), DelayMs: 5},
		{Node: mix3.Public(), DelayMs: 5},
	}

	// 1. Send 8 concurrent anonymous payloads through 3-hop PQ-Sphinx Mixnet (ML-KEM-1024 + X25519)
	var firstPacket []byte
	for i := 0; i < 8; i++ {
		msg := fmt.Sprintf("qveil-anonymous-mix-payload-%d", i)
		hops := []MixHopSpec{
			{Node: mix1.Public(), DelayMs: SamplePoissonDelayMs(10)},
			{Node: mix2.Public(), DelayMs: SamplePoissonDelayMs(10)},
			{Node: mix3.Public(), DelayMs: SamplePoissonDelayMs(10)},
		}
		pkt, err := BuildPQMixPacket(hops, []byte(msg))
		if err != nil {
			t.Fatalf("BuildPQMixPacket #%d: %v", i, err)
		}
		if len(pkt) != PQMixWireSize {
			t.Fatalf("expected constant %d-byte wire packet, got %d", PQMixWireSize, len(pkt))
		}
		if i == 0 {
			firstPacket = append([]byte(nil), pkt...)
		}
		if err := SendPQMixPacket(mix1.Listener.Addr().String(), pkt); err != nil {
			t.Fatalf("SendPQMixPacket #%d: %v", i, err)
		}
	}

	// Wait for all 8 messages to be delivered across 3 hops
	timeout := time.After(5 * time.Second)
	for i := 0; i < 8; i++ {
		select {
		case <-doneCh:
		case <-timeout:
			t.Fatalf("timed out waiting for mixnet deliveries (%d/8 received)", i)
		}
	}
	mu.Lock()
	for i := 0; i < 8; i++ {
		want := fmt.Sprintf("qveil-anonymous-mix-payload-%d", i)
		if !delivered[want] {
			mu.Unlock()
			t.Fatalf("missing delivered payload %q", want)
		}
	}
	mu.Unlock()

	// 2. Replay Attack: re-submitting captured packet #0 to Mix1 MUST fail closed!
	if err := mix1.ProcessPacket(firstPacket); err == nil {
		t.Fatal("SECURITY FAILURE: replayed PQ-Sphinx mix packet was accepted!")
	}
	if mix1.ReplaysBlocked.Load() < 1 {
		t.Fatal("expected ReplaysBlocked counter >= 1")
	}

	// 3. Bit-Flip / Tagging Attack: flipping 1 bit in a fresh packet MUST fail AEAD auth!
	freshPkt, err := BuildPQMixPacket(route, []byte("tamper-target"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(freshPkt)
	tampered[1610] ^= 0x01
	if err := mix1.ProcessPacket(tampered); err == nil {
		t.Fatal("SECURITY FAILURE: bit-flipped PQ-Sphinx mix packet was accepted!")
	}

	t.Logf("[3-HOP ZERO-LATTICE-SPOF PQ-SPHINX MIXNET PASS] 8/8 anonymous messages delivered (constant %d B, HQC-256+ML-KEM-1024+X25519, Poisson mixing), replay blocked (%d), bit-flip blocked!",
		PQMixWireSize, mix1.ReplaysBlocked.Load())
}
