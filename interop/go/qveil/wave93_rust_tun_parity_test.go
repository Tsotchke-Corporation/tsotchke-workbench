package qveil

import (
	"bytes"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestWave93_RustTun_AvailabilityAndStubSafety(t *testing.T) {
	if !RustTunAvailable() {
		if ver := RustTunABIVersion(); ver != 0 {
			t.Fatalf("expected ABI version 0 in pure-Go stub mode, got 0x%08x", ver)
		}
		var psk, hkey [32]byte
		peer, err := NewRustTunPeer(1, 2, psk, hkey)
		if !errors.Is(err, ErrRustTunUnavailable) || peer != nil {
			t.Fatalf("expected ErrRustTunUnavailable in pure-Go stub mode, got peer=%v err=%v", peer, err)
		}
		t.Log("pure-Go stub mode verified: RustTunAvailable() == false, zero CGo dependency")
		return
	}

	ver := RustTunABIVersion()
	if ver != 0x00020002 {
		t.Fatalf("unexpected Rust qveil-tun ABI version: got 0x%08x, want 0x00020002", ver)
	}
	t.Logf("native Rust qveil-tun FFI linked: ABI version 0x%08x", ver)
}

func TestWave93_RustTun_SealOpenRekeyReplayTamper(t *testing.T) {
	if !RustTunAvailable() {
		t.Skip("pure-Go build (RustTunAvailable()==false); run with CGO_ENABLED=1 -tags qveil_rust_tun to exercise Rust FFI")
	}

	var psk1, psk2, hkey [32]byte
	if _, err := rand.Read(psk1[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(psk2[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(hkey[:]); err != nil {
		t.Fatal(err)
	}

	tx, err := NewRustTunPeer(100, 200, psk1, hkey)
	if err != nil {
		t.Fatalf("NewRustTunPeer(tx) failed: %v", err)
	}
	defer tx.Close()

	rx, err := NewRustTunPeer(200, 100, psk1, hkey)
	if err != nil {
		t.Fatalf("NewRustTunPeer(rx) failed: %v", err)
	}
	defer rx.Close()

	// 1. Seal a 1280-byte IPv4 L3 packet under epoch 1
	pkt1 := make([]byte, 1280)
	pkt1[0] = 0x45
	if _, err := rand.Read(pkt1[1:]); err != nil {
		t.Fatal(err)
	}
	wire1, err := tx.Seal(pkt1)
	if err != nil {
		t.Fatalf("Seal(pkt1) failed: %v", err)
	}
	if len(wire1) <= len(pkt1) {
		t.Fatalf("expected wire length > plaintext length, got %d <= %d", len(wire1), len(pkt1))
	}
	// HeaderProtector must mask the cleartext WireGuard/QVeil message type header
	if bytes.Equal(wire1[:4], []byte{0x04, 0x00, 0x00, 0x00}) {
		t.Fatalf("wire packet leaked cleartext transport header")
	}

	// 2. Zero-drop PQ PSK rekey: rotate receiver to epoch 2 BEFORE receiving in-flight epoch-1 packet!
	ep, err := rx.RotatePQPSK(psk2)
	if err != nil {
		t.Fatalf("rx.RotatePQPSK failed: %v", err)
	}
	if ep != 2 {
		t.Fatalf("expected epoch 2 after first rotation, got %d", ep)
	}

	plain1, err := rx.Open(wire1)
	if err != nil {
		t.Fatalf("zero-drop rekey failed: in-flight epoch-1 packet rejected after rx rotation: %v", err)
	}
	if !bytes.Equal(plain1, pkt1) {
		t.Fatalf("decrypted epoch-1 packet mismatch")
	}

	// 3. Exact replay MUST be rejected
	if _, err := rx.Open(wire1); !errors.Is(err, ErrRustTunAuthFailed) {
		t.Fatalf("expected replay rejection (ErrRustTunAuthFailed), got %v", err)
	}

	// 4. Bit-flip tamper MUST be rejected (both ciphertext and header regions)
	for _, offset := range []int{0, 8, len(wire1) / 2, len(wire1) - 1} {
		tampered := append([]byte(nil), wire1...)
		tampered[offset] ^= 0x01
		if _, err := rx.Open(tampered); !errors.Is(err, ErrRustTunAuthFailed) {
			t.Fatalf("expected tamper rejection at byte %d, got %v", offset, err)
		}
	}

	// 5. Rotate transmitter to epoch 2 and verify new epoch traffic succeeds
	txEp, err := tx.RotatePQPSK(psk2)
	if err != nil || txEp != 2 {
		t.Fatalf("tx.RotatePQPSK failed: epoch=%d err=%v", txEp, err)
	}
	pkt2 := make([]byte, 1280)
	pkt2[0] = 0x45
	if _, err := rand.Read(pkt2[1:]); err != nil {
		t.Fatal(err)
	}
	wire2, err := tx.Seal(pkt2)
	if err != nil {
		t.Fatalf("Seal(pkt2) failed: %v", err)
	}
	plain2, err := rx.Open(wire2)
	if err != nil {
		t.Fatalf("Open(wire2) under epoch 2 failed: %v", err)
	}
	if !bytes.Equal(plain2, pkt2) {
		t.Fatalf("decrypted epoch-2 packet mismatch")
	}

	// 6. Wrong receiver_index peer must reject wire2
	wrongRx, err := NewRustTunPeer(999, 100, psk2, hkey)
	if err != nil {
		t.Fatalf("NewRustTunPeer(wrongRx) failed: %v", err)
	}
	defer wrongRx.Close()
	if _, err := wrongRx.Open(wire2); !errors.Is(err, ErrRustTunAuthFailed) {
		t.Fatalf("expected wrong receiver_index rejection, got %v", err)
	}

	// 7. Concurrent Seal/Open under -race detector + clean Close
	var wg sync.WaitGroup
	const workers = 4
	const perWorker = 250
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := make([]byte, 1280)
			payload[0] = 0x45
			payload[1] = byte(id)
			wireBuf := make([]byte, 2048)
			plainBuf := make([]byte, 2048)
			for i := 0; i < perWorker; i++ {
				payload[2] = byte(i)
				wire, err := tx.SealInto(wireBuf, payload)
				if err != nil {
					t.Errorf("concurrent SealInto failed: %v", err)
					return
				}
				plain, err := rx.OpenInto(plainBuf, wire)
				if err != nil {
					t.Errorf("concurrent OpenInto failed: %v", err)
					return
				}
				if !bytes.Equal(plain, payload) {
					t.Errorf("concurrent payload mismatch")
					return
				}
			}
		}(w)
	}
	wg.Wait()

	// 8. Double Close must be safe, and subsequent operations must return ErrRustTunClosed
	if err := tx.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := tx.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	if _, err := tx.Seal(pkt1); !errors.Is(err, ErrRustTunClosed) {
		t.Fatalf("expected ErrRustTunClosed after Close, got %v", err)
	}
}

func TestWave93_RustTun_ThroughputBenchmark(t *testing.T) {
	if !RustTunAvailable() {
		t.Skip("pure-Go build (RustTunAvailable()==false); run with CGO_ENABLED=1 -tags qveil_rust_tun to benchmark Rust FFI")
	}

	var psk, hkey [32]byte
	for i := range psk {
		psk[i] = 0x77
		hkey[i] = 0x99
	}

	tx, err := NewRustTunPeer(1, 2, psk, hkey)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()

	rx, err := NewRustTunPeer(2, 1, psk, hkey)
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()

	pkt := make([]byte, 1280)
	pkt[0] = 0x45
	wireBuf := make([]byte, 2048)
	plainBuf := make([]byte, 2048)

	const count = 20_000 // 25.6 MB
	start := time.Now()
	for i := 0; i < count; i++ {
		wire, err := tx.SealInto(wireBuf, pkt)
		if err != nil {
			t.Fatalf("SealInto failed at %d: %v", i, err)
		}
		plain, err := rx.OpenInto(plainBuf, wire)
		if err != nil {
			t.Fatalf("OpenInto failed at %d: %v", i, err)
		}
		if len(plain) != len(pkt) {
			t.Fatalf("unexpected plain len %d != %d", len(plain), len(pkt))
		}
	}
	elapsed := time.Since(start)
	mbps := (float64(count) * float64(len(pkt)) * 8.0) / (elapsed.Seconds() * 1_000_000.0)
	pps := float64(count) / elapsed.Seconds()
	t.Logf("[Go->Rust C-ABI qveil-tun] %dx 1280B seal+open in %v = %.1f Mbps (%.0f pkt/s)",
		count, elapsed, mbps, pps)
}
