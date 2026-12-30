package qveil

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWave101WhisperStoreAndSafetyNumber(t *testing.T) {
	alice, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Symmetric 12-group 5-digit safety number
	snAB := ComputeSafetyNumber(alice.Identity.IDHex, bob.Identity.IDHex)
	snBA := ComputeSafetyNumber(bob.Identity.IDHex, alice.Identity.IDHex)
	if snAB != snBA {
		t.Fatalf("safety number asymmetry: %q != %q", snAB, snBA)
	}
	groups := strings.Split(snAB, " ")
	if len(groups) != 12 {
		t.Fatalf("expected 12 groups in safety number, got %d (%q)", len(groups), snAB)
	}
	for _, g := range groups {
		if len(g) != 5 {
			t.Fatalf("expected 5-digit group, got %q", g)
		}
		for i := 0; i < len(g); i++ {
			if g[i] < '0' || g[i] > '9' {
				t.Fatalf("non-digit in safety number group %q", g)
			}
		}
	}
	carol, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}
	if ComputeSafetyNumber(alice.Identity.IDHex, carol.Identity.IDHex) == snAB {
		t.Fatal("distinct peer pairs collided on safety number")
	}

	// 2. Encrypted WhisperStore save / reload / wrong passphrase / tamper / permissions
	storePath := filepath.Join(t.TempDir(), "whisper.store.enc")
	passphrase := "correct-horse-battery-staple"
	store, err := NewWhisperStore(storePath, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.UpsertContact(WhisperContact{
		IDHex:        bob.Identity.IDHex,
		DisplayName:  "Bob Secret Alias",
		Bundle:       bob.Bundle,
		SafetyNumber: snAB,
		Verified:     true,
		AddedAtUnix:  now.Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertGroup(WhisperGroupRecord{
		GroupID: "ops-room-101",
		Name:    "Ops Room",
		Members: []string{alice.Identity.IDHex, bob.Identity.IDHex},
	}); err != nil {
		t.Fatal(err)
	}
	secretBody := "top-secret-quantum-payload-never-in-plaintext"
	if err := store.AppendMessage(WhisperMessageRecord{
		ID:            "msg-persist",
		PeerIDHex:     bob.Identity.IDHex,
		Direction:     "out",
		Body:          secretBody,
		Epoch:         0,
		MsgNum:        0,
		TimestampUnix: now.Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendMessage(WhisperMessageRecord{
		ID:            "msg-expired",
		PeerIDHex:     bob.Identity.IDHex,
		Direction:     "in",
		Body:          "burn-after-reading",
		Epoch:         0,
		MsgNum:        1,
		TimestampUnix: now.Add(-2 * time.Minute).Unix(),
		ExpiresAtUnix: now.Add(-1 * time.Second).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendMessage(WhisperMessageRecord{
		ID:            "msg-future",
		PeerIDHex:     bob.Identity.IDHex,
		Direction:     "in",
		Body:          "expires-later",
		Epoch:         0,
		MsgNum:        2,
		TimestampUnix: now.Unix(),
		ExpiresAtUnix: now.Add(10 * time.Minute).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(); err != nil {
		t.Fatal(err)
	}
	store.Close()

	info, err := os.Stat(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 store perms, got %o", info.Mode().Perm())
	}
	rawDisk, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawDisk, []byte(secretBody)) || bytes.Contains(rawDisk, []byte("Bob Secret Alias")) {
		t.Fatal("SECURITY FAILURE: plaintext leaked into encrypted WhisperStore file!")
	}

	// Wrong passphrase MUST fail closed
	if _, err := OpenWhisperStore(storePath, "wrong-passphrase-123"); err == nil {
		t.Fatal("SECURITY FAILURE: wrong passphrase decrypted WhisperStore!")
	}

	// Tampered ciphertext MUST fail closed
	tamperedPath := filepath.Join(t.TempDir(), "tampered.store.enc")
	tampered := bytes.Clone(rawDisk)
	tampered[len(tampered)-1] ^= 0x5a
	if err := os.WriteFile(tamperedPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWhisperStore(tamperedPath, passphrase); err == nil {
		t.Fatal("SECURITY FAILURE: tampered WhisperStore was accepted!")
	}

	// Reload and verify contents + disappearing message expiry pruning
	reloaded, err := OpenWhisperStore(storePath, passphrase)
	if err != nil {
		t.Fatalf("OpenWhisperStore failed: %v", err)
	}
	defer reloaded.Close()

	c, ok := reloaded.GetContact(bob.Identity.IDHex)
	if !ok || c.DisplayName != "Bob Secret Alias" || !c.Verified || c.SafetyNumber != snAB {
		t.Fatalf("contact mismatch after reload: ok=%v contact=%+v", ok, c)
	}
	grps := reloaded.ListGroups()
	if len(grps) != 1 || grps[0].GroupID != "ops-room-101" || len(grps[0].Members) != 2 {
		t.Fatalf("group mismatch after reload: %+v", grps)
	}
	if pruned := reloaded.PruneExpired(now); pruned != 1 {
		t.Fatalf("expected 1 expired message pruned, got %d", pruned)
	}
	msgs, _ := reloaded.Messages(bob.Identity.IDHex, now)
	if len(msgs) != 2 || msgs[0].ID != "msg-persist" || msgs[1].ID != "msg-future" {
		t.Fatalf("unexpected messages after prune: %+v", msgs)
	}
}

func startSSECollector(t *testing.T, url, token string) (<-chan WhisperEvent, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("X-QVeil-Token", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("SSE connect failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		_ = resp.Body.Close()
		cancel()
		t.Fatalf("unexpected SSE response: status=%d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	ch := make(chan WhisperEvent, 32)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer resp.Body.Close()
		defer close(ch)
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 16*1024), 256*1024)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			var ev WhisperEvent
			if json.Unmarshal([]byte(payload), &ev) == nil {
				ch <- ev
			}
		}
	}()
	return ch, func() {
		cancel()
		<-done
	}
}

func waitForSSEMessage(t *testing.T, ch <-chan WhisperEvent, wantBody string) WhisperEvent {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("SSE stream closed before receiving message %q", wantBody)
			}
			if ev.Type == "message" && ev.Message != nil && ev.Message.Body == wantBody {
				return ev
			}
		case <-deadline:
			t.Fatalf("timed out waiting for SSE message %q", wantBody)
		}
	}
}

func postWhisperJSON(t *testing.T, url, token string, body any) *http.Response {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-QVeil-Token", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestWave101WhisperServiceE2EAndSSE(t *testing.T) {
	// Real RAM-only Whisper dead-drop relay with authenticated burn-on-fetch.
	dd := NewWhisperDeadDropServer(time.Hour)
	dd.BurnSecret = []byte("wave101-test-burn-secret")
	ddSrv := httptest.NewServer(dd.Handler())
	defer ddSrv.Close()

	alicePass := "alice-store-passphrase!"
	bobPass := "bob-store-passphrase!"
	aliceStorePath := filepath.Join(t.TempDir(), "alice.store")
	bobStorePath := filepath.Join(t.TempDir(), "bob.store")

	aliceStore, err := NewWhisperStore(aliceStorePath, alicePass)
	if err != nil {
		t.Fatal(err)
	}
	bobStore, err := NewWhisperStore(bobStorePath, bobPass)
	if err != nil {
		t.Fatal(err)
	}

	aliceSvc, err := NewWhisperAppService(WhisperServiceConfig{
		Store:             aliceStore,
		DisplayName:       "Alice",
		RelayURL:          ddSrv.URL,
		BurnSecret:        dd.BurnSecret,
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer aliceSvc.Close()

	bobSvc, err := NewWhisperAppService(WhisperServiceConfig{
		Store:             bobStore,
		DisplayName:       "Bob",
		RelayURL:          ddSrv.URL,
		BurnSecret:        dd.BurnSecret,
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bobSvc.Close()

	aliceSrv := httptest.NewServer(aliceSvc.Handler())
	defer aliceSrv.Close()
	bobSrv := httptest.NewServer(bobSvc.Handler())
	defer bobSrv.Close()

	// Security checks: DNS rebinding Host block, CSRF enforcement, profile never leaks csrfToken
	rebindReq, _ := http.NewRequest(http.MethodGet, aliceSrv.URL+"/api/whisper/profile", nil)
	rebindReq.Host = "evil.attacker.invalid"
	rebindResp, err := http.DefaultClient.Do(rebindReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = rebindResp.Body.Close()
	if rebindResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for DNS rebinding Host header, got %d", rebindResp.StatusCode)
	}

	noCSRF := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/poll", "", map[string]any{})
	_ = noCSRF.Body.Close()
	if noCSRF.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without X-QVeil-Token, got %d", noCSRF.StatusCode)
	}

	profReq, _ := http.NewRequest(http.MethodGet, aliceSrv.URL+"/api/whisper/profile", nil)
	profReq.Header.Set("X-QVeil-Token", aliceSvc.AuthToken())
	profResp, err := http.DefaultClient.Do(profReq)
	if err != nil {
		t.Fatal(err)
	}
	profRaw, _ := io.ReadAll(profResp.Body)
	_ = profResp.Body.Close()
	if profResp.StatusCode != http.StatusOK {
		t.Fatalf("profile status %d: %s", profResp.StatusCode, string(profRaw))
	}
	if strings.Contains(string(profRaw), "csrfToken") || strings.Contains(string(profRaw), aliceSvc.AuthToken()) {
		t.Fatalf("SECURITY FAILURE: profile leaked CSRF token: %s", string(profRaw))
	}

	// Mounted DesktopController VPN Shield endpoint responds 200 OK when authenticated
	statusReq, _ := http.NewRequest(http.MethodGet, aliceSrv.URL+"/api/status", nil)
	statusReq.Header.Set("X-QVeil-Token", aliceSvc.AuthToken())
	statusResp, err := http.DefaultClient.Do(statusReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = statusResp.Body.Close()
	if statusResp.StatusCode != http.StatusOK {
		t.Fatalf("expected mounted /api/status 200 OK, got %d", statusResp.StatusCode)
	}

	// Connect SSE subscribers for both Alice & Bob before exchanging messages
	aliceSSE, stopAliceSSE := startSSECollector(t, aliceSrv.URL+"/api/whisper/events", aliceSvc.AuthToken())
	defer stopAliceSSE()
	bobSSE, stopBobSSE := startSSECollector(t, bobSrv.URL+"/api/whisper/events", bobSvc.AuthToken())
	defer stopBobSSE()

	// Ensure initial vpn_status event arrives immediately on Bob's SSE stream
	select {
	case ev := <-bobSSE:
		if ev.Type != "vpn_status" || ev.VPNConnected == nil || *ev.VPNConnected {
			t.Fatalf("unexpected initial SSE event: %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initial vpn_status SSE event")
	}

	// Tampered bundle MUST be rejected when adding contact
	badBundle := bobSvc.Profile().Bundle
	badBundle.KEMPub.HQCPub = bytes.Clone(badBundle.KEMPub.HQCPub)
	badBundle.KEMPub.HQCPub[0] ^= 0xff
	badResp := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/contacts", aliceSvc.AuthToken(), map[string]any{
		"displayName": "Fake Bob",
		"bundle":      badBundle,
	})
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for tampered PreKeyBundle, got %d", badResp.StatusCode)
	}

	// Alice adds Bob's valid PreKeyBundle and verifies safety number
	addResp := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/contacts", aliceSvc.AuthToken(), map[string]any{
		"displayName": "Bob",
		"bundle":      bobSvc.Profile().Bundle,
	})
	if addResp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(addResp.Body)
		_ = addResp.Body.Close()
		t.Fatalf("add contact failed (%d): %s", addResp.StatusCode, string(msg))
	}
	var addedContact WhisperContact
	if err := json.NewDecoder(addResp.Body).Decode(&addedContact); err != nil {
		_ = addResp.Body.Close()
		t.Fatal(err)
	}
	_ = addResp.Body.Close()
	expectedSN := ComputeSafetyNumber(bobSvc.Profile().Identity.IDHex, aliceSvc.Profile().Identity.IDHex)
	if addedContact.SafetyNumber != expectedSN || addedContact.Verified {
		t.Fatalf("unexpected contact state: %+v", addedContact)
	}

	verifyResp := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/contacts/verify", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobSvc.Profile().Identity.IDHex,
		"verified":  true,
	})
	if verifyResp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(verifyResp.Body)
		_ = verifyResp.Body.Close()
		t.Fatalf("verify contact failed (%d): %s", verifyResp.StatusCode, string(msg))
	}
	var verifiedContact WhisperContact
	_ = json.NewDecoder(verifyResp.Body).Decode(&verifiedContact)
	_ = verifyResp.Body.Close()
	if !verifiedContact.Verified {
		t.Fatal("expected contact to be marked verified")
	}

	// Alice sends 2 messages to Bob (msg 1 epoch 0, msg 2 with ratchet: true -> epoch 1)
	send1 := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/send", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobSvc.Profile().Identity.IDHex,
		"body":      "hello bob msg 1",
		"ratchet":   false,
	})
	if send1.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(send1.Body)
		_ = send1.Body.Close()
		t.Fatalf("alice send1 failed (%d): %s", send1.StatusCode, string(msg))
	}
	_ = send1.Body.Close()

	send2 := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/send", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex":         bobSvc.Profile().Identity.IDHex,
		"body":              "hello bob msg 2 ratcheted",
		"attachmentRootHex": "deadbeef",
		"attachmentName":    "notes.pdf",
		"ratchet":           true,
	})
	if send2.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(send2.Body)
		_ = send2.Body.Close()
		t.Fatalf("alice send2 failed (%d): %s", send2.StatusCode, string(msg))
	}
	var send2Out struct {
		Epoch uint64 `json:"epoch"`
	}
	_ = json.NewDecoder(send2.Body).Decode(&send2Out)
	_ = send2.Body.Close()
	if send2Out.Epoch != 1 {
		t.Fatalf("expected msg 2 epoch=1, got %d", send2Out.Epoch)
	}

	// Bob polls via HTTP POST /api/whisper/poll and receives both messages + live SSE events
	bobPoll := postWhisperJSON(t, bobSrv.URL+"/api/whisper/poll", bobSvc.AuthToken(), map[string]any{})
	if bobPoll.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(bobPoll.Body)
		_ = bobPoll.Body.Close()
		t.Fatalf("bob poll failed (%d): %s", bobPoll.StatusCode, string(msg))
	}
	var bobPollOut struct {
		Messages []WhisperMessageRecord `json:"messages"`
		Count    int                    `json:"count"`
	}
	if err := json.NewDecoder(bobPoll.Body).Decode(&bobPollOut); err != nil {
		_ = bobPoll.Body.Close()
		t.Fatal(err)
	}
	_ = bobPoll.Body.Close()
	if bobPollOut.Count != 2 ||
		bobPollOut.Messages[0].Body != "hello bob msg 1" || bobPollOut.Messages[0].Epoch != 0 ||
		bobPollOut.Messages[1].Body != "hello bob msg 2 ratcheted" || bobPollOut.Messages[1].Epoch != 1 ||
		bobPollOut.Messages[1].AttachmentRootHex != "deadbeef" || bobPollOut.Messages[1].AttachmentName != "notes.pdf" {
		t.Fatalf("unexpected bob polled messages: %+v", bobPollOut)
	}
	waitForSSEMessage(t, bobSSE, "hello bob msg 1")
	waitForSSEMessage(t, bobSSE, "hello bob msg 2 ratcheted")

	// Bob replies to Alice (using the ratcheted session learned from Alice's NextKEMPub!)
	bobReply := postWhisperJSON(t, bobSrv.URL+"/api/whisper/send", bobSvc.AuthToken(), map[string]any{
		"peerIdHex": aliceSvc.Profile().Identity.IDHex,
		"body":      "reply from bob pq ratcheted",
		"ratchet":   true,
	})
	if bobReply.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(bobReply.Body)
		_ = bobReply.Body.Close()
		t.Fatalf("bob reply failed (%d): %s", bobReply.StatusCode, string(msg))
	}
	var bobReplyOut struct {
		Epoch uint64 `json:"epoch"`
	}
	_ = json.NewDecoder(bobReply.Body).Decode(&bobReplyOut)
	_ = bobReply.Body.Close()
	if bobReplyOut.Epoch != 2 {
		t.Fatalf("expected bob reply epoch=2, got %d", bobReplyOut.Epoch)
	}

	// Alice polls and receives Bob's reply + live SSE event
	alicePoll := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/poll", aliceSvc.AuthToken(), map[string]any{})
	if alicePoll.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(alicePoll.Body)
		_ = alicePoll.Body.Close()
		t.Fatalf("alice poll failed (%d): %s", alicePoll.StatusCode, string(msg))
	}
	var alicePollOut struct {
		Messages []WhisperMessageRecord `json:"messages"`
		Count    int                    `json:"count"`
	}
	if err := json.NewDecoder(alicePoll.Body).Decode(&alicePollOut); err != nil {
		_ = alicePoll.Body.Close()
		t.Fatal(err)
	}
	_ = alicePoll.Body.Close()
	if alicePollOut.Count != 1 || alicePollOut.Messages[0].Body != "reply from bob pq ratcheted" || alicePollOut.Messages[0].Epoch != 2 {
		t.Fatalf("unexpected alice polled messages: %+v", alicePollOut)
	}
	waitForSSEMessage(t, aliceSSE, "reply from bob pq ratcheted")

	// Verify GET /api/whisper/messages?peer=... returns full thread and auto-prunes expired disappearing messages
	if err := aliceStore.AppendMessage(WhisperMessageRecord{
		ID:            "alice-expired",
		PeerIDHex:     bobSvc.Profile().Identity.IDHex,
		Direction:     "in",
		Body:          "gone",
		TimestampUnix: time.Now().UTC().Add(-10 * time.Second).Unix(),
		ExpiresAtUnix: time.Now().UTC().Add(-1 * time.Second).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	aliceMsgsReq, _ := http.NewRequest(http.MethodGet, aliceSrv.URL+"/api/whisper/messages?peer="+bobSvc.Profile().Identity.IDHex, nil)
	aliceMsgsReq.Header.Set("X-QVeil-Token", aliceSvc.AuthToken())
	aliceMsgsResp, err := http.DefaultClient.Do(aliceMsgsReq)
	if err != nil {
		t.Fatal(err)
	}
	var aliceMsgsOut struct {
		Messages []WhisperMessageRecord `json:"messages"`
		Pruned   int                    `json:"pruned"`
	}
	_ = json.NewDecoder(aliceMsgsResp.Body).Decode(&aliceMsgsOut)
	_ = aliceMsgsResp.Body.Close()
	if aliceMsgsOut.Pruned != 1 || len(aliceMsgsOut.Messages) != 3 {
		t.Fatalf("expected 3 live messages and 1 pruned, got %+v", aliceMsgsOut)
	}

	// Verify RequireVPN fail-closed behavior when VPN is disconnected
	strictSvc, err := NewWhisperAppService(WhisperServiceConfig{
		RelayURL:          ddSrv.URL,
		RequireVPN:        true,
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer strictSvc.Close()
	strictSrv := httptest.NewServer(strictSvc.Handler())
	defer strictSrv.Close()
	strictPoll := postWhisperJSON(t, strictSrv.URL+"/api/whisper/poll", strictSvc.AuthToken(), map[string]any{})
	_ = strictPoll.Body.Close()
	if strictPoll.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed when RequireVPN=true and VPN disconnected, got %d", strictPoll.StatusCode)
	}

	// Verify Bob's encrypted WhisperStore persisted all 3 decrypted messages on disk
	reloadedBob, err := OpenWhisperStore(bobStorePath, bobPass)
	if err != nil {
		t.Fatalf("reload bob store failed: %v", err)
	}
	defer reloadedBob.Close()
	persisted, _ := reloadedBob.Messages(aliceSvc.Profile().Identity.IDHex, time.Now().UTC())
	if len(persisted) != 3 {
		t.Fatalf("expected 3 persisted messages in Bob's encrypted store, got %d", len(persisted))
	}
}
