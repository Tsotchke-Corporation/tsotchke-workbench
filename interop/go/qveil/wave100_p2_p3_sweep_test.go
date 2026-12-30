package qveil

import (
	"context"
	"runtime"
	"testing"
	"time"
)

func TestWave100WhisperGroupReplayProtection(t *testing.T) {
	alice, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}
	grp, err := NewWhisperGroupChannel("wave100-ops", []string{alice.Identity.IDHex, bob.Identity.IDHex})
	if err != nil {
		t.Fatal(err)
	}

	n0, ct0, ep0, num0, err := grp.SealGroupMessage(alice.Identity.IDHex, []byte("alice-0"))
	if err != nil {
		t.Fatal(err)
	}
	n1, ct1, ep1, num1, err := grp.SealGroupMessage(alice.Identity.IDHex, []byte("alice-1"))
	if err != nil {
		t.Fatal(err)
	}
	n2, ct2, ep2, num2, err := grp.SealGroupMessage(bob.Identity.IDHex, []byte("bob-2"))
	if err != nil {
		t.Fatal(err)
	}

	// Opening Alice msg 0 succeeds once, then replay MUST fail closed.
	pt, err := grp.OpenGroupMessage(alice.Identity.IDHex, ep0, num0, n0, ct0)
	if err != nil || string(pt) != "alice-0" {
		t.Fatalf("first OpenGroupMessage(alice-0) failed: pt=%q err=%v", string(pt), err)
	}
	if _, err := grp.OpenGroupMessage(alice.Identity.IDHex, ep0, num0, n0, ct0); err == nil {
		t.Fatal("SECURITY FAILURE: replayed group message alice-0 was accepted")
	}

	// Per-sender tracking: Bob's message opens independently and rejects replay.
	pt, err = grp.OpenGroupMessage(bob.Identity.IDHex, ep2, num2, n2, ct2)
	if err != nil || string(pt) != "bob-2" {
		t.Fatalf("first OpenGroupMessage(bob-2) failed: pt=%q err=%v", string(pt), err)
	}
	if _, err := grp.OpenGroupMessage(bob.Identity.IDHex, ep2, num2, n2, ct2); err == nil {
		t.Fatal("SECURITY FAILURE: replayed group message bob-2 was accepted")
	}

	// Tampered ciphertext with a higher msgNum must fail AEAD without advancing Alice's watermark.
	tampered := append([]byte(nil), ct1...)
	tampered[0] ^= 0xff
	if _, err := grp.OpenGroupMessage(alice.Identity.IDHex, ep1, 99, n1, tampered); err == nil {
		t.Fatal("SECURITY FAILURE: tampered group ciphertext was accepted")
	}

	// Alice msg 1 still opens once after the failed tampered attempt, then rejects replay of 1 and 0.
	pt, err = grp.OpenGroupMessage(alice.Identity.IDHex, ep1, num1, n1, ct1)
	if err != nil || string(pt) != "alice-1" {
		t.Fatalf("OpenGroupMessage(alice-1) failed after tampered probe: pt=%q err=%v", string(pt), err)
	}
	if _, err := grp.OpenGroupMessage(alice.Identity.IDHex, ep1, num1, n1, ct1); err == nil {
		t.Fatal("SECURITY FAILURE: replayed group message alice-1 was accepted")
	}
	if _, err := grp.OpenGroupMessage(alice.Identity.IDHex, ep0, num0, n0, ct0); err == nil {
		t.Fatal("SECURITY FAILURE: older group message alice-0 was accepted")
	}

	// Epoch rekey resets MsgNum to 0 and clears per-sender replay state for the new epoch.
	if _, newEp, err := grp.RemoveMemberAndRekey(bob.Identity.IDHex); err != nil || newEp != 2 {
		t.Fatalf("RemoveMemberAndRekey failed: epoch=%d err=%v", newEp, err)
	}
	n3, ct3, ep3, num3, err := grp.SealGroupMessage(alice.Identity.IDHex, []byte("alice-ep2-0"))
	if err != nil {
		t.Fatal(err)
	}
	if num3 != 0 || ep3 != 2 {
		t.Fatalf("expected epoch=2 msgNum=0 after rekey, got epoch=%d msgNum=%d", ep3, num3)
	}
	pt, err = grp.OpenGroupMessage(alice.Identity.IDHex, ep3, num3, n3, ct3)
	if err != nil || string(pt) != "alice-ep2-0" {
		t.Fatalf("OpenGroupMessage(alice-ep2-0) failed: pt=%q err=%v", string(pt), err)
	}
	if _, err := grp.OpenGroupMessage(alice.Identity.IDHex, ep3, num3, n3, ct3); err == nil {
		t.Fatal("SECURITY FAILURE: replayed epoch-2 group message was accepted")
	}
	if _, err := grp.OpenGroupMessage(alice.Identity.IDHex, ep0, num0, n0, ct0); err == nil {
		t.Fatal("SECURITY FAILURE: replayed epoch-1 group message was accepted after rekey")
	}
}

func signedTestPreKeyBundle(t *testing.T, role string, issuedUnix int64) WhisperPreKeyBundle {
	t.Helper()
	id, err := GenerateScopedIdentity(role)
	if err != nil {
		t.Fatal(err)
	}
	kem, err := GenerateHybridKEMKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pub := id.Public()
	kemPub := kem.Public()
	signMsg := whisperBundleSignBytes("QVEIL-WHISPER-V1", pub.IDHex, kemPub, issuedUnix)
	return WhisperPreKeyBundle{
		Version:    "QVEIL-WHISPER-V1",
		Identity:   pub,
		KEMPub:     kemPub,
		IssuedUnix: issuedUnix,
		Sigs:       id.DualSign(signMsg),
	}
}

func TestWave100VerifyPreKeyBundleFreshnessAndRole(t *testing.T) {
	now := time.Now().UTC()

	// Fresh validly signed whisper_user bundle passes.
	fresh := signedTestPreKeyBundle(t, "whisper_user", now.Unix())
	if err := VerifyPreKeyBundle(fresh); err != nil {
		t.Fatalf("fresh valid PreKeyBundle rejected: %v", err)
	}

	// Stale (>31 days old) validly signed bundle MUST fail closed.
	stale := signedTestPreKeyBundle(t, "whisper_user", now.Add(-31*24*time.Hour).Unix())
	if err := VerifyPreKeyBundle(stale); err == nil {
		t.Fatal("SECURITY FAILURE: stale (>31d) PreKeyBundle was accepted")
	}

	// Far-future (>10 min ahead) validly signed bundle MUST fail closed.
	future := signedTestPreKeyBundle(t, "whisper_user", now.Add(10*time.Minute).Unix())
	if err := VerifyPreKeyBundle(future); err == nil {
		t.Fatal("SECURITY FAILURE: far-future (>10m) PreKeyBundle was accepted")
	}

	// Zero timestamp validly signed bundle MUST fail closed.
	zeroTS := signedTestPreKeyBundle(t, "whisper_user", 0)
	if err := VerifyPreKeyBundle(zeroTS); err == nil {
		t.Fatal("SECURITY FAILURE: zero-timestamp PreKeyBundle was accepted")
	}

	// Wrong role validly signed bundle MUST fail closed.
	wrongRole := signedTestPreKeyBundle(t, "guard_relay", now.Unix())
	if err := VerifyPreKeyBundle(wrongRole); err == nil {
		t.Fatal("SECURITY FAILURE: non-whisper_user PreKeyBundle was accepted")
	}

	// Empty role MUST fail closed.
	emptyRole := fresh
	emptyRole.Identity.Role = ""
	if err := VerifyPreKeyBundle(emptyRole); err == nil {
		t.Fatal("SECURITY FAILURE: empty-role PreKeyBundle was accepted")
	}
}

func TestWave100ThreeHopQuicSleepWakeWatchdogLifecycle(t *testing.T) {
	guard, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatalf("StartGuardQuic: %v", err)
	}
	defer guard.Close()

	middle, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatalf("StartGuardQuic middle: %v", err)
	}
	defer middle.Close()

	exitNode, err := StartExitQuic("127.0.0.1:0", ExitPolicy{AllowLoopback: true, BlockSMTPPort25: true}, true)
	if err != nil {
		t.Fatalf("StartExitQuic: %v", err)
	}
	defer exitNode.Close()

	time.Sleep(50 * time.Millisecond)
	goroutinesBefore := runtime.NumGoroutine()

	vpn, err := StartClient3HopSOCKS5Quic(
		context.Background(),
		"127.0.0.1:0",
		guard.Addr,
		middle.Addr,
		exitNode.Addr,
		ThreeHopOptions{
			PadCells:          true,
			PinnedGuardIDHex:  guard.Identity.IDHex,
			PinnedMiddleIDHex: middle.Identity.IDHex,
			PinnedExitIDHex:   exitNode.Identity.IDHex,
		},
	)
	if err != nil {
		t.Fatalf("StartClient3HopSOCKS5Quic: %v", err)
	}

	// Wait for rxLoop's initial MsgPing -> MsgPong probe to confirm liveness watchdog path is active.
	pongDeadline := time.Now().Add(3 * time.Second)
	for !vpn.peerSupportsPong.Load() && time.Now().Before(pongDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !vpn.peerSupportsPong.Load() {
		_ = vpn.Close()
		t.Fatal("3-hop QUIC ClientVPN did not receive MsgPong from Exit")
	}

	// Close client and verify watchdog + rxLoop + SOCKS accept shut down cleanly with no leak.
	if err := vpn.Close(); err != nil {
		t.Fatalf("vpn.Close: %v", err)
	}
	if vpn.alive.Load() {
		t.Fatal("expected vpn.alive to be false after Close")
	}

	leakDeadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > goroutinesBefore && time.Now().Before(leakDeadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > goroutinesBefore {
		t.Fatalf("goroutine leak after 3-hop QUIC Close: before=%d after=%d", goroutinesBefore, after)
	}
}
