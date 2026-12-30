package qveil

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustRandomRootSecret(t *testing.T) []byte {
	t.Helper()
	sec := make([]byte, 32)
	if _, err := rand.Read(sec); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return sec
}

func TestWave102MultiDeviceLinkAndSnapshotRestore(t *testing.T) {
	accountID := "acct-alice-9f8e7d6c5b4a3210"
	rootSecret := mustRandomRootSecret(t)

	devA, err := NewWhisperSyncEngine(accountID, "dev-a-macbook", "Alice MacBook Pro", "macos", rootSecret)
	if err != nil {
		t.Fatalf("NewWhisperSyncEngine(A): %v", err)
	}
	defer devA.Close()

	contactsPayload := json.RawMessage(`[{"idHex":"bob1234","displayName":"Bob","verified":true,"safetyNumber":"12345 67890"}]`)
	messagesPayload := json.RawMessage(`{"bob1234":[{"id":"m1","peerIdHex":"bob1234","direction":"out","body":"Post-quantum hello!"}]}`)
	groupsPayload := json.RawMessage(`[{"groupId":"grp-ops","name":"Ops Room","members":["alice","bob"]}]`)
	sessionsPayload := json.RawMessage(`{"bob1234":{"epoch":3,"ratchetStep":42}}`)

	snap := WhisperSyncSnapshot{
		ContactsJSON: contactsPayload,
		MessagesJSON: messagesPayload,
		GroupsJSON:   groupsPayload,
		SessionsJSON: sessionsPayload,
	}

	const pairingPIN = "482917"
	token, err := devA.CreateLinkBundle(pairingPIN, snap, DefaultLinkBundleTTL)
	if err != nil {
		t.Fatalf("CreateLinkBundle: %v", err)
	}
	if !strings.HasPrefix(token, LinkBundlePrefix) {
		t.Fatalf("token missing prefix %q: got %q", LinkBundlePrefix, token[:min(24, len(token))])
	}

	meta, err := ParseDeviceLinkBundle(token)
	if err != nil {
		t.Fatalf("ParseDeviceLinkBundle: %v", err)
	}
	if meta.AccountID != accountID || meta.IssuerDeviceID != "dev-a-macbook" || meta.SyncEpoch != 0 {
		t.Fatalf("unexpected bundle metadata: %+v", meta)
	}

	// Wrong 6-digit pairing passcode MUST fail closed.
	if _, _, err := RedeemLinkBundle(token, "000000", "dev-b-linux", "Alice ThinkPad", "linux"); err == nil {
		t.Fatalf("expected wrong passcode to fail closed")
	}

	// Tampered token MUST fail closed.
	tampered := token[:len(token)-4] + "AAAA"
	if tampered == token {
		tampered = token[:len(token)-4] + "BBBB"
	}
	if _, _, err := RedeemLinkBundle(tampered, pairingPIN, "dev-b-linux", "Alice ThinkPad", "linux"); err == nil {
		t.Fatalf("expected tampered link bundle to fail closed")
	}

	// Device B (Linux) redeems with correct 6-digit PIN and restores full snapshot + device list.
	devB, restoredSnap, err := RedeemLinkBundle(token, pairingPIN, "dev-b-linux", "Alice ThinkPad", "linux")
	if err != nil {
		t.Fatalf("RedeemLinkBundle(B): %v", err)
	}
	defer devB.Close()

	if devB.AccountID() != accountID || devB.DeviceID() != "dev-b-linux" || devB.SyncEpoch() != 0 {
		t.Fatalf("unexpected devB identity: account=%q device=%q epoch=%d", devB.AccountID(), devB.DeviceID(), devB.SyncEpoch())
	}
	if devB.RootPublicKeyHex() != devA.RootPublicKeyHex() {
		t.Fatalf("root public key mismatch between Device A and Device B")
	}

	if !bytes.Equal(restoredSnap.ContactsJSON, contactsPayload) {
		t.Fatalf("contacts snapshot mismatch:\ngot:  %s\nwant: %s", restoredSnap.ContactsJSON, contactsPayload)
	}
	if !bytes.Equal(restoredSnap.MessagesJSON, messagesPayload) {
		t.Fatalf("messages snapshot mismatch:\ngot:  %s\nwant: %s", restoredSnap.MessagesJSON, messagesPayload)
	}
	if !bytes.Equal(restoredSnap.GroupsJSON, groupsPayload) {
		t.Fatalf("groups snapshot mismatch:\ngot:  %s\nwant: %s", restoredSnap.GroupsJSON, groupsPayload)
	}
	if !bytes.Equal(restoredSnap.SessionsJSON, sessionsPayload) {
		t.Fatalf("sessions snapshot mismatch:\ngot:  %s\nwant: %s", restoredSnap.SessionsJSON, sessionsPayload)
	}

	devices := devB.ListDevices()
	if len(devices) != 2 {
		t.Fatalf("expected 2 linked devices, got %d: %+v", len(devices), devices)
	}
	foundA, foundB := false, false
	for _, d := range devices {
		if err := devA.VerifyDeviceCertificate(d); err != nil {
			t.Fatalf("Device A failed to verify certificate for %q: %v", d.DeviceID, err)
		}
		if err := devB.VerifyDeviceCertificate(d); err != nil {
			t.Fatalf("Device B failed to verify certificate for %q: %v", d.DeviceID, err)
		}
		switch d.DeviceID {
		case "dev-a-macbook":
			foundA = true
			if d.Platform != "macos" {
				t.Fatalf("expected dev-a platform macos, got %q", d.Platform)
			}
		case "dev-b-linux":
			foundB = true
			if d.Platform != "linux" {
				t.Fatalf("expected dev-b platform linux, got %q", d.Platform)
			}
		}
	}
	if !foundA || !foundB {
		t.Fatalf("expected both dev-a-macbook and dev-b-linux in device list, got %+v", devices)
	}

	// Verify ExportSyncState / RestoreSyncState persistence roundtrip.
	exported, err := devB.ExportSyncState()
	if err != nil {
		t.Fatalf("ExportSyncState: %v", err)
	}
	devBRestored, err := RestoreSyncState(exported)
	if err != nil {
		t.Fatalf("RestoreSyncState: %v", err)
	}
	defer devBRestored.Close()

	if devBRestored.SyncMailboxID() != devB.SyncMailboxID() {
		t.Fatalf("restored engine mailbox mismatch: got %q want %q", devBRestored.SyncMailboxID(), devB.SyncMailboxID())
	}
	if len(devBRestored.ListDevices()) != 2 {
		t.Fatalf("restored engine expected 2 devices, got %d", len(devBRestored.ListDevices()))
	}

	// Verify expired link bundle fails closed with ErrLinkBundleExpired.
	shortToken, err := devA.CreateLinkBundle(pairingPIN, snap, 1*time.Second)
	if err != nil {
		t.Fatalf("CreateLinkBundle(short): %v", err)
	}
	time.Sleep(1100 * time.Millisecond)
	if _, _, err := RedeemLinkBundle(shortToken, pairingPIN, "dev-c-android", "Pixel", "android"); !errors.Is(err, ErrLinkBundleExpired) {
		t.Fatalf("expected ErrLinkBundleExpired, got %v", err)
	}
}

func TestWave102CrossDeviceEncryptedDeltaSyncAndDedup(t *testing.T) {
	accountID := "acct-carol-deadbeef01020304"
	rootSecret := mustRandomRootSecret(t)

	devA, err := NewWhisperSyncEngine(accountID, "dev-a-mac", "Carol Mac", "macos", rootSecret)
	if err != nil {
		t.Fatalf("NewWhisperSyncEngine(A): %v", err)
	}
	defer devA.Close()

	token, err := devA.CreateLinkBundle("739105", WhisperSyncSnapshot{}, DefaultLinkBundleTTL)
	if err != nil {
		t.Fatalf("CreateLinkBundle: %v", err)
	}
	devB, _, err := RedeemLinkBundle(token, "739105", "dev-b-linux", "Carol Linux", "linux")
	if err != nil {
		t.Fatalf("RedeemLinkBundle: %v", err)
	}
	defer devB.Close()

	// Both devices MUST derive the exact same opaque 64-hex SyncMailboxID that does not leak accountID.
	mboxA := devA.SyncMailboxID()
	mboxB := devB.SyncMailboxID()
	if mboxA != mboxB {
		t.Fatalf("SyncMailboxID mismatch: A=%q B=%q", mboxA, mboxB)
	}
	if len(mboxA) != 64 {
		t.Fatalf("expected 64-hex SyncMailboxID, got len=%d (%q)", len(mboxA), mboxA)
	}
	if _, err := hex.DecodeString(mboxA); err != nil {
		t.Fatalf("SyncMailboxID is not valid hex: %v", err)
	}
	if strings.Contains(strings.ToLower(mboxA), "carol") || strings.Contains(strings.ToLower(mboxA), "deadbeef") {
		t.Fatalf("SyncMailboxID leaked accountID material: %q", mboxA)
	}

	deltas := []WhisperSyncDelta{
		{
			DeltaID: "delta-msg-1",
			Kind:    SyncDeltaMessageUpsert,
			Payload: json.RawMessage(`{"id":"msg-1","peerIdHex":"peer1","body":"hello across devices"}`),
		},
		{
			DeltaID: "delta-edit-1",
			Kind:    SyncDeltaMessageEdit,
			Payload: json.RawMessage(`{"id":"msg-1","body":"hello across devices (edited)"}`),
		},
		{
			DeltaID: "delta-react-1",
			Kind:    SyncDeltaReaction,
			Payload: json.RawMessage(`{"id":"msg-1","emoji":"lock"}`),
		},
		{
			DeltaID: "delta-cursor-1",
			Kind:    SyncDeltaReadCursor,
			Payload: json.RawMessage(`{"peerIdHex":"peer1","lastReadMsgId":"msg-1"}`),
		},
	}

	for i, d := range deltas {
		sealed, err := devA.SealDelta(d)
		if err != nil {
			t.Fatalf("SealDelta[%d]: %v", i, err)
		}
		opened, err := devB.OpenDelta(sealed)
		if err != nil {
			t.Fatalf("OpenDelta[%d]: %v", i, err)
		}
		if opened.DeltaID != d.DeltaID || opened.Kind != d.Kind || opened.OriginDeviceID != "dev-a-mac" {
			t.Fatalf("opened delta[%d] mismatch: %+v", i, opened)
		}
		if !bytes.Equal(opened.Payload, d.Payload) {
			t.Fatalf("opened payload[%d] mismatch: got %s want %s", i, opened.Payload, d.Payload)
		}

		// Replaying the exact same sealed delta MUST be deduplicated idempotently.
		if _, err := devB.OpenDelta(sealed); !errors.Is(err, ErrDuplicateSyncDelta) {
			t.Fatalf("expected ErrDuplicateSyncDelta on replay[%d], got %v", i, err)
		}
		if !devB.HasSeenDelta(d.DeltaID) {
			t.Fatalf("expected HasSeenDelta(%q) == true", d.DeltaID)
		}

		// Re-sealing with a fresh nonce but the same DeltaID MUST also be deduplicated.
		resealed, err := devA.SealDelta(d)
		if err != nil {
			t.Fatalf("re-SealDelta[%d]: %v", i, err)
		}
		if _, err := devB.OpenDelta(resealed); !errors.Is(err, ErrDuplicateSyncDelta) {
			t.Fatalf("expected ErrDuplicateSyncDelta on resealed duplicate[%d], got %v", i, err)
		}
	}

	// Bidirectional sync: Device B -> Device A.
	sealedFromB, err := devB.SealDelta(WhisperSyncDelta{
		DeltaID: "delta-from-b-1",
		Kind:    SyncDeltaReadCursor,
		Payload: json.RawMessage(`{"peerIdHex":"peer1","lastReadMsgId":"msg-1"}`),
	})
	if err != nil {
		t.Fatalf("devB.SealDelta: %v", err)
	}
	openedOnA, err := devA.OpenDelta(sealedFromB)
	if err != nil {
		t.Fatalf("devA.OpenDelta: %v", err)
	}
	if openedOnA.OriginDeviceID != "dev-b-linux" {
		t.Fatalf("expected origin dev-b-linux, got %q", openedOnA.OriginDeviceID)
	}

	// Tampered ciphertext MUST be rejected fail-closed.
	tampered := append([]byte(nil), sealedFromB...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := devA.OpenDelta(tampered); err == nil {
		t.Fatalf("expected tampered ciphertext to fail closed")
	}

	// Concurrent race safety check across SealDelta, OpenDelta, SyncMailboxID, ListDevices.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for n := 0; n < 10; n++ {
				ct, err := devA.SealDelta(WhisperSyncDelta{
					Kind:    SyncDeltaMessageUpsert,
					Payload: json.RawMessage(`{"body":"concurrent"}`),
				})
				if err != nil {
					t.Errorf("concurrent SealDelta: %v", err)
					return
				}
				if _, err := devB.OpenDelta(ct); err != nil {
					t.Errorf("concurrent OpenDelta: %v", err)
					return
				}
				_ = devA.SyncMailboxID()
				_ = devB.ListDevices()
			}
		}(g)
	}
	wg.Wait()
}

func TestWave102DeviceRevocationForwardSecrecy(t *testing.T) {
	accountID := "acct-dave-1122334455667788"
	rootSecret := mustRandomRootSecret(t)

	devA, err := NewWhisperSyncEngine(accountID, "dev-a-macbook", "Dave MacBook", "macos", rootSecret)
	if err != nil {
		t.Fatalf("NewWhisperSyncEngine(A): %v", err)
	}
	defer devA.Close()

	token, err := devA.CreateLinkBundle("614289", WhisperSyncSnapshot{}, DefaultLinkBundleTTL)
	if err != nil {
		t.Fatalf("CreateLinkBundle: %v", err)
	}
	devB, _, err := RedeemLinkBundle(token, "614289", "dev-b-linux", "Dave Stolen Laptop", "linux")
	if err != nil {
		t.Fatalf("RedeemLinkBundle(B): %v", err)
	}
	defer devB.Close()

	// Register Device B's root-signed certificate on Device A.
	for _, d := range devB.ListDevices() {
		if d.DeviceID == "dev-b-linux" {
			if err := devA.RegisterDevice(d); err != nil {
				t.Fatalf("devA.RegisterDevice(B): %v", err)
			}
		}
	}

	// Pre-revocation (epoch 0): Device B can decrypt Device A's deltas.
	preDelta, err := devA.SealDelta(WhisperSyncDelta{
		DeltaID: "pre-revoke-1",
		Kind:    SyncDeltaMessageUpsert,
		Payload: json.RawMessage(`{"body":"before revocation"}`),
	})
	if err != nil {
		t.Fatalf("SealDelta(pre): %v", err)
	}
	if _, err := devB.OpenDelta(preDelta); err != nil {
		t.Fatalf("devB.OpenDelta(pre) should succeed: %v", err)
	}

	oldMailbox := devA.SyncMailboxID()

	// Device A revokes Device B -> SyncEpoch ratchets to 1 with fresh forward-secret key.
	newEpoch, err := devA.RevokeDevice("dev-b-linux")
	if err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if newEpoch != 1 || devA.SyncEpoch() != 1 {
		t.Fatalf("expected syncEpoch=1 after revocation, got newEpoch=%d engine=%d", newEpoch, devA.SyncEpoch())
	}
	if devA.SyncMailboxID() == oldMailbox {
		t.Fatalf("SyncMailboxID did not rotate after device revocation")
	}

	// Verify Device B is marked Revoked in Device A's device list.
	revokedMarked := false
	for _, d := range devA.ListDevices() {
		if d.DeviceID == "dev-b-linux" && d.Revoked {
			revokedMarked = true
		}
	}
	if !revokedMarked {
		t.Fatalf("expected dev-b-linux to be marked Revoked=true")
	}

	// Future delta sealed by Device A at epoch 1 MUST NOT be decryptable by revoked Device B.
	postDelta, err := devA.SealDelta(WhisperSyncDelta{
		DeltaID: "post-revoke-secret",
		Kind:    SyncDeltaMessageUpsert,
		Payload: json.RawMessage(`{"body":"top-secret post-revocation message"}`),
	})
	if err != nil {
		t.Fatalf("SealDelta(post): %v", err)
	}
	if _, err := devB.OpenDelta(postDelta); !errors.Is(err, ErrSyncEpochMismatch) {
		t.Fatalf("expected revoked Device B to fail with ErrSyncEpochMismatch, got %v", err)
	}

	// Even if an attacker rewrites the wire header epoch from 1 -> 0 to bypass the epoch check,
	// AEAD decryption under Device B's epoch-0 key MUST still fail closed!
	forgedHeader := append([]byte(nil), postDelta...)
	binary.BigEndian.PutUint64(forgedHeader[len(syncDeltaMagic):syncDeltaHeaderLen], 0)
	if _, err := devB.OpenDelta(forgedHeader); err == nil {
		t.Fatalf("expected forged-epoch delta to fail AEAD authentication on revoked Device B")
	}

	// A newly linked Device C at epoch 1 CAN decrypt Device A's epoch-1 deltas cleanly.
	tokenC, err := devA.CreateLinkBundle("951753", WhisperSyncSnapshot{}, DefaultLinkBundleTTL)
	if err != nil {
		t.Fatalf("CreateLinkBundle(C): %v", err)
	}
	devC, _, err := RedeemLinkBundle(tokenC, "951753", "dev-c-ios", "Dave iPhone", "ios")
	if err != nil {
		t.Fatalf("RedeemLinkBundle(C): %v", err)
	}
	defer devC.Close()

	if devC.SyncEpoch() != 1 || devC.SyncMailboxID() != devA.SyncMailboxID() {
		t.Fatalf("devC did not inherit epoch 1 mailbox: epoch=%d mboxC=%q mboxA=%q", devC.SyncEpoch(), devC.SyncMailboxID(), devA.SyncMailboxID())
	}
	openedOnC, err := devC.OpenDelta(postDelta)
	if err != nil {
		t.Fatalf("devC.OpenDelta(post): %v", err)
	}
	if openedOnC.DeltaID != "post-revoke-secret" {
		t.Fatalf("unexpected delta on Device C: %+v", openedOnC)
	}
}
