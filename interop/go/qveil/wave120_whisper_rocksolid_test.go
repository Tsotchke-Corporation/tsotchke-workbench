package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func doAuthedReq(t *testing.T, method, rawURL, token string, body any) *http.Response {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, rawURL, reader)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, rawURL, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-QVeil-Token", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, rawURL, err)
	}
	return resp
}

// ============================================================================
// TEST 1 (A-1): Full Restart Persistence (Identity, Safety Numbers, Ratchet Continuity)
// ============================================================================

func TestWave120WhisperRestartPersistence(t *testing.T) {
	dd := NewWhisperDeadDropServer(time.Hour)
	dd.BurnSecret = []byte("wave120-restart-burn-secret")
	ddSrv := httptest.NewServer(dd.Handler())
	defer ddSrv.Close()

	dir := t.TempDir()
	aliceStorePath := filepath.Join(dir, "alice-whisper-store.enc")
	bobStorePath := filepath.Join(dir, "bob-whisper-store.enc")
	const alicePass = "alice-wave120-passphrase!"
	const bobPass = "bob-wave120-passphrase!"

	// --- Boot 1: Fresh stores generate & immediately persist identities ---
	aliceStore1, err := OpenOrCreateWhisperStore(aliceStorePath, alicePass)
	if err != nil {
		t.Fatalf("alice store 1: %v", err)
	}
	bobStore1, err := OpenOrCreateWhisperStore(bobStorePath, bobPass)
	if err != nil {
		t.Fatalf("bob store 1: %v", err)
	}

	alice1, err := NewWhisperAppService(WhisperServiceConfig{
		Store:             aliceStore1,
		DisplayName:       "Alice",
		RelayURL:          ddSrv.URL,
		BurnSecret:        dd.BurnSecret,
		AllowLoopbackHTTP: true,
		DisableP2P:        true,
	})
	if err != nil {
		t.Fatalf("alice service 1: %v", err)
	}
	bob1, err := NewWhisperAppService(WhisperServiceConfig{
		Store:             bobStore1,
		DisplayName:       "Bob",
		RelayURL:          ddSrv.URL,
		BurnSecret:        dd.BurnSecret,
		AllowLoopbackHTTP: true,
		DisableP2P:        true,
	})
	if err != nil {
		t.Fatalf("bob service 1: %v", err)
	}

	origAliceID := alice1.Profile().Identity.IDHex
	origBobID := bob1.Profile().Identity.IDHex
	origSafetyNum := ComputeSafetyNumber(origAliceID, origBobID)

	aliceSrv1 := httptest.NewServer(alice1.Handler())
	bobSrv1 := httptest.NewServer(bob1.Handler())

	// Alice adds Bob, Bob adds Alice.
	resp := doAuthedReq(t, http.MethodPost, aliceSrv1.URL+"/api/whisper/contacts", alice1.AuthToken(), map[string]any{
		"displayName": "Bob",
		"bundle":      bob1.Profile().Bundle,
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("alice add bob failed (%d): %s", resp.StatusCode, string(raw))
	}
	_ = resp.Body.Close()

	resp = doAuthedReq(t, http.MethodPost, bobSrv1.URL+"/api/whisper/contacts", bob1.AuthToken(), map[string]any{
		"displayName": "Alice",
		"bundle":      alice1.Profile().Bundle,
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("bob add alice failed (%d): %s", resp.StatusCode, string(raw))
	}
	_ = resp.Body.Close()

	// Exchange bidirectional messages across PQ ratchet epochs BEFORE restart.
	resp = doAuthedReq(t, http.MethodPost, aliceSrv1.URL+"/api/whisper/send", alice1.AuthToken(), map[string]any{
		"peerIdHex": origBobID,
		"body":      "pre-restart msg 1 from Alice",
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("alice pre-restart send1 (%d): %s", resp.StatusCode, string(raw))
	}
	_ = resp.Body.Close()

	resp = doAuthedReq(t, http.MethodPost, aliceSrv1.URL+"/api/whisper/send", alice1.AuthToken(), map[string]any{
		"peerIdHex": origBobID,
		"body":      "pre-restart msg 2 ratcheted",
		"ratchet":   true,
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("alice pre-restart send2 (%d): %s", resp.StatusCode, string(raw))
	}
	_ = resp.Body.Close()

	msgs, _, err := bob1.Poll(context.Background(), "")
	if err != nil || len(msgs) != 2 {
		t.Fatalf("bob pre-restart poll: err=%v msgs=%+v", err, msgs)
	}

	resp = doAuthedReq(t, http.MethodPost, bobSrv1.URL+"/api/whisper/send", bob1.AuthToken(), map[string]any{
		"peerIdHex": origAliceID,
		"body":      "pre-restart reply from Bob",
		"ratchet":   true,
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("bob pre-restart reply (%d): %s", resp.StatusCode, string(raw))
	}
	_ = resp.Body.Close()

	msgs, _, err = alice1.Poll(context.Background(), "")
	if err != nil || len(msgs) != 1 || msgs[0].Body != "pre-restart reply from Bob" {
		t.Fatalf("alice pre-restart poll: err=%v msgs=%+v", err, msgs)
	}

	// Shut down BOTH instances completely!
	aliceSrv1.Close()
	bobSrv1.Close()
	_ = alice1.Close()
	_ = bob1.Close()

	// --- Boot 2: Reopen from same encrypted whisper-store.enc files ---
	aliceStore2, err := OpenOrCreateWhisperStore(aliceStorePath, alicePass)
	if err != nil {
		t.Fatalf("alice store 2 reopen: %v", err)
	}
	bobStore2, err := OpenOrCreateWhisperStore(bobStorePath, bobPass)
	if err != nil {
		t.Fatalf("bob store 2 reopen: %v", err)
	}

	alice2, err := NewWhisperAppService(WhisperServiceConfig{
		Store:             aliceStore2,
		RelayURL:          ddSrv.URL,
		BurnSecret:        dd.BurnSecret,
		AllowLoopbackHTTP: true,
		DisableP2P:        true,
	})
	if err != nil {
		t.Fatalf("alice service 2: %v", err)
	}
	defer alice2.Close()

	bob2, err := NewWhisperAppService(WhisperServiceConfig{
		Store:             bobStore2,
		RelayURL:          ddSrv.URL,
		BurnSecret:        dd.BurnSecret,
		AllowLoopbackHTTP: true,
		DisableP2P:        true,
	})
	if err != nil {
		t.Fatalf("bob service 2: %v", err)
	}
	defer bob2.Close()

	// 1. Verify IDENTICAL IDHex & Safety Numbers across restart.
	if alice2.Profile().Identity.IDHex != origAliceID {
		t.Fatalf("Alice IDHex changed across restart! got=%s want=%s", alice2.Profile().Identity.IDHex, origAliceID)
	}
	if bob2.Profile().Identity.IDHex != origBobID {
		t.Fatalf("Bob IDHex changed across restart! got=%s want=%s", bob2.Profile().Identity.IDHex, origBobID)
	}
	if gotSN := ComputeSafetyNumber(alice2.Profile().Identity.IDHex, bob2.Profile().Identity.IDHex); gotSN != origSafetyNum {
		t.Fatalf("Safety number changed across restart! got=%s want=%s", gotSN, origSafetyNum)
	}
	if c, ok := alice2.Store().GetContact(origBobID); !ok || c.SafetyNumber != origSafetyNum {
		t.Fatalf("Alice lost Bob contact/safety number on restart: ok=%v c=%+v", ok, c)
	}

	aliceSrv2 := httptest.NewServer(alice2.Handler())
	defer aliceSrv2.Close()
	bobSrv2 := httptest.NewServer(bob2.Handler())
	defer bobSrv2.Close()

	// 2. Continue bidirectional messaging WITHOUT resetting ratchet (non-ratchet chain step + forced PQ ratchet step!).
	resp = doAuthedReq(t, http.MethodPost, aliceSrv2.URL+"/api/whisper/send", alice2.AuthToken(), map[string]any{
		"peerIdHex": origBobID,
		"body":      "post-restart continuous chain msg from Alice",
		"ratchet":   false,
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("alice post-restart send failed (%d): %s", resp.StatusCode, string(raw))
	}
	var alicePostOut struct {
		Epoch  uint64 `json:"epoch"`
		MsgNum uint64 `json:"msgNum"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&alicePostOut)
	_ = resp.Body.Close()
	if alicePostOut.Epoch != 2 {
		t.Fatalf("expected Alice post-restart send to continue at epoch=2, got epoch=%d msgNum=%d", alicePostOut.Epoch, alicePostOut.MsgNum)
	}

	bobPolled, _, err := bob2.Poll(context.Background(), "")
	if err != nil || len(bobPolled) != 1 || bobPolled[0].Body != "post-restart continuous chain msg from Alice" {
		t.Fatalf("bob failed to decrypt Alice's post-restart ratchet message: err=%v msgs=%+v", err, bobPolled)
	}

	// Bob replies with a fresh PQ ratchet step targeting Alice's persisted activeKEM!
	resp = doAuthedReq(t, http.MethodPost, bobSrv2.URL+"/api/whisper/send", bob2.AuthToken(), map[string]any{
		"peerIdHex": origAliceID,
		"body":      "post-restart PQ-ratcheted reply from Bob",
		"ratchet":   true,
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("bob post-restart reply failed (%d): %s", resp.StatusCode, string(raw))
	}
	var bobPostOut struct {
		Epoch uint64 `json:"epoch"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&bobPostOut)
	_ = resp.Body.Close()
	if bobPostOut.Epoch != 3 {
		t.Fatalf("expected Bob post-restart ratcheted reply epoch=3, got %d", bobPostOut.Epoch)
	}

	alicePolled, _, err := alice2.Poll(context.Background(), "")
	if err != nil || len(alicePolled) != 1 || alicePolled[0].Body != "post-restart PQ-ratcheted reply from Bob" {
		t.Fatalf("alice failed to decrypt Bob's post-restart ratcheted reply: err=%v msgs=%+v", err, alicePolled)
	}
}

// ============================================================================
// TEST 2 (A-2): Full Relay-Only Delivery (Text, Files, Voice Notes, Reactions,
//               Edits, Deletes, Groups, Group Files) + Honest Offline Outbox
// ============================================================================

func TestWave120WhisperRelayOnlyFullDeliveryAndHonestOffline(t *testing.T) {
	dd := NewWhisperDeadDropServer(time.Hour)
	dd.BurnSecret = []byte("wave120-relay-only-burn")
	ddSrv := httptest.NewServer(dd.Handler())
	defer ddSrv.Close()

	dir := t.TempDir()
	aliceStorePath := filepath.Join(dir, "alice-relay.enc")
	aliceStore, err := OpenOrCreateWhisperStore(aliceStorePath, "alice-relay-pass!")
	if err != nil {
		t.Fatal(err)
	}
	bobStore, err := OpenOrCreateWhisperStore(filepath.Join(dir, "bob-relay.enc"), "bob-relay-pass!")
	if err != nil {
		t.Fatal(err)
	}

	// Keep P2P enabled on Alice/Bob, but register an UNREACHABLE P2PAddr so every call exercises P2P -> Relay fallback!
	aliceSvc, err := NewWhisperAppService(WhisperServiceConfig{
		Store:             aliceStore,
		DisplayName:       "Alice",
		RelayURL:          ddSrv.URL,
		BurnSecret:        dd.BurnSecret,
		AllowLoopbackHTTP: true,
		P2PListenAddr:     "127.0.0.1:0",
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
		P2PListenAddr:     "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bobSvc.Close()

	aliceSrv := httptest.NewServer(aliceSvc.Handler())
	defer aliceSrv.Close()
	bobSrv := httptest.NewServer(bobSvc.Handler())
	defer bobSrv.Close()

	aliceID := strings.ToLower(aliceSvc.Profile().Identity.IDHex)
	bobID := strings.ToLower(bobSvc.Profile().Identity.IDHex)

	// Pick a guaranteed closed loopback port so P2P dial fails immediately and triggers ErrWhisperP2PFallback.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	unreachableP2P := closedLn.Addr().String()
	_ = closedLn.Close()

	resp := doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/contacts", aliceSvc.AuthToken(), map[string]any{
		"displayName": "Bob",
		"p2pAddr":     unreachableP2P,
		"bundle":      bobSvc.Profile().Bundle,
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("add bob failed (%d): %s", resp.StatusCode, string(raw))
	}
	_ = resp.Body.Close()

	resp = doAuthedReq(t, http.MethodPost, bobSrv.URL+"/api/whisper/contacts", bobSvc.AuthToken(), map[string]any{
		"displayName": "Alice",
		"p2pAddr":     unreachableP2P,
		"bundle":      aliceSvc.Profile().Bundle,
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("add alice failed (%d): %s", resp.StatusCode, string(raw))
	}
	_ = resp.Body.Close()

	// 1. Text message via relay fallback
	resp = doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/send", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobID,
		"body":      "hello bob via relay-only",
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("text send failed (%d): %s", resp.StatusCode, string(raw))
	}
	var textOut struct {
		Delivered bool                 `json:"delivered"`
		Transport string               `json:"transport"`
		Message   WhisperMessageRecord `json:"message"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&textOut)
	_ = resp.Body.Close()
	if !textOut.Delivered || textOut.Transport != WhisperP2PStatusRelay {
		t.Fatalf("expected delivered via relay, got %+v", textOut)
	}
	textMsgID := textOut.Message.ID

	// Second message that we will delete later (keep textMsgID to check edit + react too)
	resp = doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/send", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobID,
		"body":      "to be deleted",
	})
	var delTargetOut struct {
		Message WhisperMessageRecord `json:"message"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&delTargetOut)
	_ = resp.Body.Close()
	delMsgID := delTargetOut.Message.ID

	// 2. Multi-chunk binary file (~35 KiB) via relay fallback
	binPayload := make([]byte, 35*1024)
	if _, err := io.ReadFull(rand.Reader, binPayload); err != nil {
		t.Fatal(err)
	}
	resp = doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/upload", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobID,
		"name":      "secret-blueprint.bin",
		"mimeType":  "application/octet-stream",
		"caption":   "Encrypted blueprint via relay",
		"dataB64":   base64.StdEncoding.EncodeToString(binPayload),
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("binary upload failed (%d): %s", resp.StatusCode, string(raw))
	}
	var binOut struct {
		Delivered  bool              `json:"delivered"`
		Transport  string            `json:"transport"`
		Attachment WhisperAttachment `json:"attachment"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&binOut)
	_ = resp.Body.Close()
	if !binOut.Delivered || binOut.Transport != WhisperP2PStatusRelay || binOut.Attachment.FileID == "" {
		t.Fatalf("unexpected binary upload response: %+v", binOut)
	}

	// 3. audio/mp4 AND audio/webm voice notes via relay fallback
	mp4Voice := append([]byte{0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p', 'M', '4', 'A', ' '}, bytes.Repeat([]byte("MP4AUDIO"), 1200)...)
	resp = doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/upload", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobID,
		"name":      "voice-note-ios.m4a",
		"mimeType":  "audio/mp4",
		"dataB64":   base64.StdEncoding.EncodeToString(mp4Voice),
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("mp4 voice upload failed (%d): %s", resp.StatusCode, string(raw))
	}
	var mp4Out struct {
		Attachment WhisperAttachment `json:"attachment"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&mp4Out)
	_ = resp.Body.Close()

	webmVoice := append([]byte{0x1A, 0x45, 0xDF, 0xA3}, bytes.Repeat([]byte("WEBMAUDIO"), 900)...)
	resp = doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/upload", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobID,
		"name":      "voice-note-chrome.webm",
		"mimeType":  "audio/webm",
		"dataB64":   base64.StdEncoding.EncodeToString(webmVoice),
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("webm voice upload failed (%d): %s", resp.StatusCode, string(raw))
	}
	var webmOut struct {
		Attachment WhisperAttachment `json:"attachment"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&webmOut)
	_ = resp.Body.Close()

	// 4. Reaction, Edit, Delete via relay fallback
	resp = doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/react", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobID,
		"msgId":     textMsgID,
		"emoji":     "🔥",
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("react failed (%d): %s", resp.StatusCode, string(raw))
	}
	_ = resp.Body.Close()

	resp = doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/edit", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobID,
		"msgId":     textMsgID,
		"body":      "hello bob EDITED via relay-only",
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("edit failed (%d): %s", resp.StatusCode, string(raw))
	}
	_ = resp.Body.Close()

	resp = doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/delete", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobID,
		"msgId":     delMsgID,
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("delete failed (%d): %s", resp.StatusCode, string(raw))
	}
	_ = resp.Body.Close()

	// 5. Group create/invite + group message + group file upload via relay fallback
	resp = doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/groups", aliceSvc.AuthToken(), map[string]any{
		"name":    "Relay Quantum Ops",
		"members": []string{bobID},
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("group create failed (%d): %s", resp.StatusCode, string(raw))
	}
	var grpOut struct {
		Delivered bool               `json:"delivered"`
		Group     WhisperGroupRecord `json:"group"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&grpOut)
	_ = resp.Body.Close()
	if !grpOut.Delivered || grpOut.Group.GroupID == "" {
		t.Fatalf("unexpected group create response: %+v", grpOut)
	}
	groupID := grpOut.Group.GroupID

	resp = doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/groups/send", aliceSvc.AuthToken(), map[string]any{
		"groupId": groupID,
		"body":    "group message over dead-drop relay!",
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("group send failed (%d): %s", resp.StatusCode, string(raw))
	}
	_ = resp.Body.Close()

	groupFilePayload := bytes.Repeat([]byte("GROUP-ENCRYPTED-MEDIA-BLOCK-"), 500) // ~14 KiB
	resp = doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/upload", aliceSvc.AuthToken(), map[string]any{
		"groupId":  groupID,
		"name":     "group-dossier.bin",
		"mimeType": "application/octet-stream",
		"caption":  "Group file over relay",
		"dataB64":  base64.StdEncoding.EncodeToString(groupFilePayload),
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("group file upload failed (%d): %s", resp.StatusCode, string(raw))
	}
	var grpFileOut struct {
		Delivered  bool              `json:"delivered"`
		Attachment WhisperAttachment `json:"attachment"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&grpFileOut)
	_ = resp.Body.Close()
	if !grpFileOut.Delivered || grpFileOut.Attachment.FileID == "" {
		t.Fatalf("unexpected group file upload response: %+v", grpFileOut)
	}

	// --- Bob polls ONCE and MUST receive & decrypt EVERY SINGLE ONE! ---
	if _, _, err := bobSvc.Poll(context.Background(), ""); err != nil {
		t.Fatalf("bob poll failed: %v", err)
	}

	// Verify edited + reacted text message
	gotText, ok := bobSvc.Store().GetMessage(aliceID, textMsgID)
	if !ok {
		t.Fatal("bob missing text message")
	}
	if gotText.Body != "hello bob EDITED via relay-only" || gotText.EditedAt == 0 {
		t.Fatalf("bob edit not applied: %+v", gotText)
	}
	if len(gotText.Reactions["🔥"]) != 1 || gotText.Reactions["🔥"][0] != aliceID {
		t.Fatalf("bob reaction not applied: %+v", gotText.Reactions)
	}

	// Verify deleted message tombstoned
	gotDel, ok := bobSvc.Store().GetMessage(aliceID, delMsgID)
	if !ok || !gotDel.Deleted || gotDel.Body != "" {
		t.Fatalf("bob delete not applied: ok=%v msg=%+v", ok, gotDel)
	}

	// Verify binary file, audio/mp4, and audio/webm media payloads bit-exact!
	for _, tc := range []struct {
		name     string
		fileID   string
		wantMime string
		wantData []byte
	}{
		{"binary", binOut.Attachment.FileID, "application/octet-stream", binPayload},
		{"mp4-voice", mp4Out.Attachment.FileID, "audio/mp4", mp4Voice},
		{"webm-voice", webmOut.Attachment.FileID, "audio/webm", webmVoice},
		{"group-file", grpFileOut.Attachment.FileID, "application/octet-stream", groupFilePayload},
	} {
		mResp := doAuthedReq(t, http.MethodGet, bobSrv.URL+"/api/whisper/media/"+tc.fileID, bobSvc.AuthToken(), nil)
		gotBytes, _ := io.ReadAll(mResp.Body)
		_ = mResp.Body.Close()
		if mResp.StatusCode != http.StatusOK {
			t.Fatalf("bob media %s failed (%d)", tc.name, mResp.StatusCode)
		}
		if gotMime := mResp.Header.Get("Content-Type"); gotMime != tc.wantMime {
			t.Fatalf("bob media %s mime=%q want=%q", tc.name, gotMime, tc.wantMime)
		}
		if !bytes.Equal(gotBytes, tc.wantData) {
			t.Fatalf("bob media %s payload mismatch: len=%d want=%d", tc.name, len(gotBytes), len(tc.wantData))
		}
	}

	// Verify group invite + group message + group file message on Bob
	if _, ok := bobSvc.Store().GetGroup(groupID); !ok {
		t.Fatal("bob missing relay-delivered group")
	}
	grpMsgs, _ := bobSvc.Store().Messages(groupID, time.Now().UTC())
	if len(grpMsgs) != 2 {
		t.Fatalf("expected 2 group messages on Bob (text + file), got %d: %+v", len(grpMsgs), grpMsgs)
	}
	if grpMsgs[0].Body != "group message over dead-drop relay!" {
		t.Fatalf("unexpected group text msg: %+v", grpMsgs[0])
	}
	if grpMsgs[1].Attachment == nil || grpMsgs[1].Attachment.FileID != grpFileOut.Attachment.FileID {
		t.Fatalf("unexpected group file msg: %+v", grpMsgs[1])
	}

	// --- 6. Honest Offline Failure + Persistent Retry Outbox ---
	deadRelay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	deadRelayURL := deadRelay.URL
	deadRelay.Close() // Guaranteed connection refused!

	// Offline text send MUST NOT return 200 OK!
	offSend := doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/send", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobID,
		"body":      "queued while completely offline",
		"relayUrl":  deadRelayURL,
	})
	var offSendBody map[string]any
	_ = json.NewDecoder(offSend.Body).Decode(&offSendBody)
	_ = offSend.Body.Close()
	if offSend.StatusCode == http.StatusOK {
		t.Fatalf("OFFLINE LIE BUG: /api/whisper/send returned 200 OK while both P2P and relay were unreachable: %+v", offSendBody)
	}
	if offSendBody["delivered"] != false || offSendBody["delivery"] != "queued_offline" {
		t.Fatalf("expected delivered=false & delivery=queued_offline, got: %+v", offSendBody)
	}

	// Offline file upload MUST NOT return 200 OK!
	offPayload := []byte("offline-queued-encrypted-file-content")
	offUpload := doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/upload", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobID,
		"name":      "offline.txt",
		"mimeType":  "text/plain",
		"dataB64":   base64.StdEncoding.EncodeToString(offPayload),
		"relayUrl":  deadRelayURL,
	})
	var offUploadBody map[string]any
	_ = json.NewDecoder(offUpload.Body).Decode(&offUploadBody)
	_ = offUpload.Body.Close()
	if offUpload.StatusCode == http.StatusOK {
		t.Fatalf("OFFLINE LIE BUG: /api/whisper/upload returned 200 OK when 0 bytes were delivered: %+v", offUploadBody)
	}
	if offUploadBody["delivered"] != false || offUploadBody["delivery"] != "queued_offline" {
		t.Fatalf("expected upload delivered=false & delivery=queued_offline, got: %+v", offUploadBody)
	}

	// Verify outbox items are persisted in Alice's encrypted store!
	outbox := aliceSvc.Store().ListOutbox()
	if len(outbox) != 2 {
		t.Fatalf("expected 2 persisted outbox items, got %d", len(outbox))
	}

	// Re-point outbox items to the live relay (simulating connectivity restoration) and flush!
	for _, it := range outbox {
		it.RelayURL = ddSrv.URL
		aliceSvc.Store().UpdateOutboxItem(it)
	}
	if flushed := aliceSvc.FlushOutboxNow(context.Background()); flushed != 2 {
		t.Fatalf("expected 2 outbox items flushed once relay restored, got %d", flushed)
	}
	if rem := aliceSvc.Store().ListOutbox(); len(rem) != 0 {
		t.Fatalf("expected empty outbox after flush, got %d", len(rem))
	}

	// Bob polls and decrypts both formerly offline-queued items!
	if _, _, err := bobSvc.Poll(context.Background(), ""); err != nil {
		t.Fatalf("bob post-outbox poll failed: %v", err)
	}
	bobMsgs, _ := bobSvc.Store().Messages(aliceID, time.Now().UTC())
	foundQueuedText, foundQueuedFile := false, false
	for _, m := range bobMsgs {
		if m.Body == "queued while completely offline" {
			foundQueuedText = true
		}
		if m.AttachmentName == "offline.txt" {
			foundQueuedFile = true
		}
	}
	if !foundQueuedText || !foundQueuedFile {
		t.Fatalf("bob did not receive flushed offline items: text=%v file=%v", foundQueuedText, foundQueuedFile)
	}
}

// ============================================================================
// TEST 3 (A-4): Multi-Device Sync Inbound Pull via OpenDelta() E2E
// ============================================================================

func TestWave120WhisperMultiDeviceSyncInboundOpenDelta(t *testing.T) {
	dd := NewWhisperDeadDropServer(time.Hour)
	ddSrv := httptest.NewServer(dd.Handler())
	defer ddSrv.Close()

	devA, err := NewWhisperAppService(WhisperServiceConfig{
		DisplayName:       "Alice Mac",
		DeviceName:        "Alice MacBook",
		DevicePlatform:    "macos",
		RelayURL:          ddSrv.URL,
		AllowLoopbackHTTP: true,
		DisableP2P:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer devA.Close()

	devB, err := NewWhisperAppService(WhisperServiceConfig{
		DisplayName:       "Alice Phone",
		DeviceName:        "Alice Pixel",
		DevicePlatform:    "android",
		RelayURL:          ddSrv.URL,
		AllowLoopbackHTTP: true,
		DisableP2P:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer devB.Close()

	bobProf, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}
	carolProf, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}

	srvA := httptest.NewServer(devA.Handler())
	defer srvA.Close()
	srvB := httptest.NewServer(devB.Handler())
	defer srvB.Close()

	// Link Device B to Device A's account via QVEIL-LINK-V1.
	linkResp := doAuthedReq(t, http.MethodPost, srvA.URL+"/api/whisper/devices/link", devA.AuthToken(), map[string]any{
		"passcode":   "918273",
		"ttlSeconds": 300,
	})
	if linkResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(linkResp.Body)
		_ = linkResp.Body.Close()
		t.Fatalf("devices/link failed (%d): %s", linkResp.StatusCode, string(raw))
	}
	var linkOut struct {
		LinkBundle string `json:"linkBundle"`
	}
	_ = json.NewDecoder(linkResp.Body).Decode(&linkOut)
	_ = linkResp.Body.Close()

	redeemResp := doAuthedReq(t, http.MethodPost, srvB.URL+"/api/whisper/devices/redeem", devB.AuthToken(), map[string]any{
		"linkBundle": linkOut.LinkBundle,
		"passcode":   "918273",
		"deviceName": "Alice Pixel",
		"platform":   "android",
	})
	if redeemResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(redeemResp.Body)
		_ = redeemResp.Body.Close()
		t.Fatalf("devices/redeem failed (%d): %s", redeemResp.StatusCode, string(raw))
	}
	_ = redeemResp.Body.Close()

	// Device A adds contact Bob (large ~40KB PQ PreKeyBundle -> tests multi-chunk sync delta!),
	// sends a message, reacts, edits, marks read, and creates a group!
	resp := doAuthedReq(t, http.MethodPost, srvA.URL+"/api/whisper/contacts", devA.AuthToken(), map[string]any{
		"displayName": "Bob",
		"bundle":      bobProf.Bundle,
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("devA add contact failed (%d): %s", resp.StatusCode, string(raw))
	}
	_ = resp.Body.Close()

	resp = doAuthedReq(t, http.MethodPost, srvA.URL+"/api/whisper/send", devA.AuthToken(), map[string]any{
		"peerIdHex": bobProf.Identity.IDHex,
		"body":      "synced across devices initial",
	})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("devA send failed (%d): %s", resp.StatusCode, string(raw))
	}
	var sendOut struct {
		Message WhisperMessageRecord `json:"message"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&sendOut)
	_ = resp.Body.Close()
	msgID := sendOut.Message.ID

	resp = doAuthedReq(t, http.MethodPost, srvA.URL+"/api/whisper/react", devA.AuthToken(), map[string]any{
		"peerIdHex": bobProf.Identity.IDHex,
		"msgId":     msgID,
		"emoji":     "⚡",
	})
	_ = resp.Body.Close()

	resp = doAuthedReq(t, http.MethodPost, srvA.URL+"/api/whisper/edit", devA.AuthToken(), map[string]any{
		"peerIdHex": bobProf.Identity.IDHex,
		"msgId":     msgID,
		"body":      "synced across devices EDITED",
	})
	_ = resp.Body.Close()

	resp = doAuthedReq(t, http.MethodPost, srvA.URL+"/api/whisper/read", devA.AuthToken(), map[string]any{
		"peerIdHex": bobProf.Identity.IDHex,
		"msgId":     msgID,
	})
	_ = resp.Body.Close()

	resp = doAuthedReq(t, http.MethodPost, srvA.URL+"/api/whisper/groups", devA.AuthToken(), map[string]any{
		"name":    "Synced Ops Room",
		"members": []string{bobProf.Identity.IDHex},
	})
	var grpOut struct {
		Group WhisperGroupRecord `json:"group"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&grpOut)
	_ = resp.Body.Close()

	// Wait for Device A's async sync pushes to hit the dead-drop relay.
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	if err := devA.FlushSyncPushes(flushCtx); err != nil {
		t.Fatalf("devA FlushSyncPushes: %v", err)
	}

	// Device B polls via HTTP POST /api/whisper/poll -> pulls from SyncMailboxID() -> OpenDelta()!
	pollResp := doAuthedReq(t, http.MethodPost, srvB.URL+"/api/whisper/poll", devB.AuthToken(), map[string]any{})
	if pollResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(pollResp.Body)
		_ = pollResp.Body.Close()
		t.Fatalf("devB poll failed (%d): %s", pollResp.StatusCode, string(raw))
	}
	_ = pollResp.Body.Close()

	// Verify ALL synced deltas arrived and were applied on Device B!
	bobID := strings.ToLower(bobProf.Identity.IDHex)
	if c, ok := devB.Store().GetContact(bobID); !ok || c.DisplayName != "Bob" {
		t.Fatalf("devB missing synced contact Bob: ok=%v c=%+v", ok, c)
	}
	syncedMsg, ok := devB.Store().GetMessage(bobID, msgID)
	if !ok {
		t.Fatal("devB missing synced message")
	}
	if syncedMsg.Body != "synced across devices EDITED" || syncedMsg.EditedAt == 0 {
		t.Fatalf("devB missing synced edit: %+v", syncedMsg)
	}
	if len(syncedMsg.Reactions["⚡"]) != 1 {
		t.Fatalf("devB missing synced reaction: %+v", syncedMsg.Reactions)
	}
	if syncedMsg.DeliveryState != "read" {
		t.Fatalf("devB missing synced read cursor: got deliveryState=%q", syncedMsg.DeliveryState)
	}
	if _, ok := devB.Store().GetGroup(grpOut.Group.GroupID); !ok {
		t.Fatalf("devB missing synced group %s", grpOut.Group.GroupID)
	}

	// Verify Device A also receives Device B's SyncDeltaDeviceAdd when polling!
	if err := devB.FlushSyncPushes(flushCtx); err != nil {
		t.Fatalf("devB FlushSyncPushes: %v", err)
	}
	if _, err := devA.PollSyncDeltas(context.Background(), ""); err != nil {
		t.Fatalf("devA PollSyncDeltas: %v", err)
	}
	if len(devA.SyncEngine().ListDevices()) != 2 {
		t.Fatalf("expected devA to learn about devB via SyncDeltaDeviceAdd, got %d devices", len(devA.SyncEngine().ListDevices()))
	}

	// Verify delete delta syncs too!
	resp = doAuthedReq(t, http.MethodPost, srvA.URL+"/api/whisper/delete", devA.AuthToken(), map[string]any{
		"peerIdHex": bobID,
		"msgId":     msgID,
	})
	_ = resp.Body.Close()
	_ = devA.FlushSyncPushes(flushCtx)
	if applied, err := devB.PollSyncDeltas(context.Background(), ""); err != nil || applied < 1 {
		t.Fatalf("devB PollSyncDeltas(delete): applied=%d err=%v", applied, err)
	}
	deletedMsg, _ := devB.Store().GetMessage(bobID, msgID)
	if !deletedMsg.Deleted || deletedMsg.Body != "" {
		t.Fatalf("devB did not apply synced delete delta: %+v", deletedMsg)
	}
	_ = carolProf
}

// ============================================================================
// TEST 4 (A-4): Local Auth Contract (GET+POST 401, /?token= Cookie+302,
//               /healthz, QVEIL_WHISPER_TOKEN, QVEIL_UPSTREAM_SOCKS5, Ephemeral SOCKS5)
// ============================================================================

func startMockSOCKS5Server(t *testing.T) (addr string, hitCount *atomic.Int32, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mock socks5 listen: %v", err)
	}
	var hits atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greet [3]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				var hdr [4]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 || hdr[1] != 0x01 {
					return
				}
				var host string
				switch hdr[3] {
				case 0x01:
					var ip [4]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 0x03:
					var l [1]byte
					if _, err := io.ReadFull(conn, l[:]); err != nil {
						return
					}
					dom := make([]byte, l[0])
					if _, err := io.ReadFull(conn, dom); err != nil {
						return
					}
					host = string(dom)
				default:
					return
				}
				var portBuf [2]byte
				if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
					return
				}
				port := binary.BigEndian.Uint16(portBuf[:])
				target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 3*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer target.Close()
				hits.Add(1)
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go func() { _, _ = io.Copy(target, conn) }()
				_, _ = io.Copy(conn, target)
			}(c)
		}
	}()
	return ln.Addr().String(), &hits, func() {
		_ = ln.Close()
		<-done
	}
}

func TestWave120WhisperLocalAuthAndSOCKS5Contract(t *testing.T) {
	const envTok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	t.Setenv("QVEIL_WHISPER_TOKEN", envTok)

	dd := NewWhisperDeadDropServer(time.Hour)
	ddSrv := httptest.NewServer(dd.Handler())
	defer ddSrv.Close()

	socksAddr, socksHits, closeSocks := startMockSOCKS5Server(t)
	defer closeSocks()
	t.Setenv("QVEIL_UPSTREAM_SOCKS5", socksAddr)

	svc, err := NewWhisperAppService(WhisperServiceConfig{
		DisplayName:       "AuthTest",
		RelayURL:          ddSrv.URL,
		AllowLoopbackHTTP: true,
		DisableP2P:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	if svc.AuthToken() != envTok {
		t.Fatalf("expected QVEIL_WHISPER_TOKEN=%q, got %q", envTok, svc.AuthToken())
	}

	// Seed a media item so we can verify /api/whisper/media/<id> auth too.
	svc.Store().PutMedia(WhisperAttachment{
		FileID:   "media-auth-test",
		Name:     "note.txt",
		MimeType: "text/plain",
		Size:     5,
		DataB64:  base64.StdEncoding.EncodeToString([]byte("hello")),
	})

	srv := httptest.NewServer(svc.Handler())
	defer srv.Close()

	// 1. Unauthenticated health routes return ONLY {"ok":true}
	for _, hp := range []string{"/healthz", "/api/whisper/health"} {
		resp, err := http.Get(srv.URL + hp)
		if err != nil {
			t.Fatalf("GET %s: %v", hp, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(raw)) != `{"ok":true}` {
			t.Fatalf("GET %s: status=%d body=%q", hp, resp.StatusCode, string(raw))
		}
	}

	// 2. Unauthenticated GET/POST routes MUST ALL return 401 and NEVER leak the token!
	unauthChecks := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/"},
		{http.MethodGet, "/?token=wrongtoken"},
		{http.MethodGet, "/api/whisper/profile"},
		{http.MethodGet, "/api/whisper/contacts"},
		{http.MethodGet, "/api/whisper/messages?peer=abc"},
		{http.MethodGet, "/api/whisper/groups"},
		{http.MethodGet, "/api/whisper/p2p/status"},
		{http.MethodGet, "/api/whisper/media/media-auth-test"},
		{http.MethodGet, "/api/whisper/events"},
		{http.MethodGet, "/api/whisper/search?q=hi"},
		{http.MethodGet, "/api/whisper/devices"},
		{http.MethodGet, "/api/status"},
		{http.MethodPost, "/api/whisper/poll"},
		{http.MethodPost, "/api/whisper/send"},
	}
	for _, uc := range unauthChecks {
		req, _ := http.NewRequest(uc.method, srv.URL+uc.path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("unauth %s %s: %v", uc.method, uc.path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("SECURITY FAILURE: unauth %s %s returned %d, want 401", uc.method, uc.path, resp.StatusCode)
		}
		if strings.Contains(string(raw), envTok) {
			t.Fatalf("SECURITY FAILURE: unauth %s %s leaked auth token!", uc.method, uc.path)
		}
	}

	// 3. GET /?token=<tok> sets HttpOnly; SameSite=Strict cookie and redirects 302 to /
	noRedirectClient := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	bootResp, err := noRedirectClient.Get(srv.URL + "/?token=" + envTok)
	if err != nil {
		t.Fatalf("GET /?token=...: %v", err)
	}
	_ = bootResp.Body.Close()
	if bootResp.StatusCode != http.StatusFound || bootResp.Header.Get("Location") != "/" {
		t.Fatalf("expected 302 Location=/, got status=%d loc=%q", bootResp.StatusCode, bootResp.Header.Get("Location"))
	}
	var sessionCookie *http.Cookie
	for _, c := range bootResp.Cookies() {
		if c.Name == WhisperSessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || sessionCookie.Value != envTok || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode || sessionCookie.Path != "/" {
		t.Fatalf("unexpected session cookie: %+v (raw Set-Cookie: %v)", sessionCookie, bootResp.Header.Values("Set-Cookie"))
	}

	// 4. Session cookie unlocks GET /, GET contacts, GET messages, GET media, AND POST poll!
	jar, _ := cookiejar.New(nil)
	cookieClient := &http.Client{Jar: jar}
	// Follow redirect from /?token=<tok> -> /
	uiResp, err := cookieClient.Get(srv.URL + "/?token=" + envTok)
	if err != nil {
		t.Fatalf("cookie bootstrap GET: %v", err)
	}
	uiBody, _ := io.ReadAll(uiResp.Body)
	_ = uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK || !strings.Contains(string(uiBody), "Q-Veil Whisper") {
		t.Fatalf("expected 200 Whisper UI after cookie redirect, got %d", uiResp.StatusCode)
	}
	for _, ep := range []string{"/api/whisper/contacts", "/api/whisper/messages?peer=abc", "/api/whisper/media/media-auth-test", "/api/status"} {
		r, err := cookieClient.Get(srv.URL + ep)
		if err != nil {
			t.Fatalf("cookie GET %s: %v", ep, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("cookie GET %s returned %d, want 200", ep, r.StatusCode)
		}
	}
	// Cookie unlocks POST /api/whisper/poll AND routes through QVEIL_UPSTREAM_SOCKS5!
	postReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/whisper/poll", bytes.NewBufferString(`{}`))
	postReq.Header.Set("Content-Type", "application/json")
	postResp, err := cookieClient.Do(postReq)
	if err != nil {
		t.Fatalf("cookie POST /api/whisper/poll: %v", err)
	}
	var pollOut struct {
		ViaVPN bool `json:"viaVpn"`
	}
	_ = json.NewDecoder(postResp.Body).Decode(&pollOut)
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK || !pollOut.ViaVPN {
		t.Fatalf("expected cookie POST /api/whisper/poll 200 via upstream SOCKS5, got status=%d out=%+v", postResp.StatusCode, pollOut)
	}
	if socksHits.Load() == 0 {
		t.Fatal("QVEIL_UPSTREAM_SOCKS5 proxy was NOT used for outbound Whisper relay traffic!")
	}

	// Cross-origin POST even with valid cookie MUST be blocked (403 Forbidden)!
	xReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/whisper/poll", bytes.NewBufferString(`{}`))
	xReq.Header.Set("Content-Type", "application/json")
	xReq.Header.Set("Origin", "https://evil.attacker.example")
	xResp, err := cookieClient.Do(xReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = xResp.Body.Close()
	if xResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST with cookie, got %d", xResp.StatusCode)
	}

	// 5. X-QVeil-Token header unlocks GET / and all GET/POST/media routes too.
	hdrResp := doAuthedReq(t, http.MethodGet, srv.URL+"/", envTok, nil)
	_ = hdrResp.Body.Close()
	if hdrResp.StatusCode != http.StatusOK {
		t.Fatalf("X-QVeil-Token GET / returned %d, want 200", hdrResp.StatusCode)
	}
	for _, ep := range []string{"/api/whisper/contacts", "/api/whisper/messages?peer=abc", "/api/whisper/media/media-auth-test"} {
		r := doAuthedReq(t, http.MethodGet, srv.URL+ep, envTok, nil)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("X-QVeil-Token GET %s returned %d, want 200", ep, r.StatusCode)
		}
	}

	// 6. Verify /api/connect wrapper injects DefaultWhisperSOCKSListen ("127.0.0.1:0") when omitted!
	var capturedBody []byte
	captureDC := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	})
	connReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9098/api/connect", bytes.NewBufferString(`{"mode":"auto","padCells":true}`))
	connReq.Header.Set("Content-Type", "application/json")
	connReq.Header.Set("X-QVeil-Token", envTok)
	connRec := httptest.NewRecorder()
	svc.forwardToDesktopController(connRec, connReq, captureDC, true)
	if connRec.Code != http.StatusOK {
		t.Fatalf("forwardToDesktopController returned %d", connRec.Code)
	}
	var forwarded map[string]any
	if err := json.Unmarshal(capturedBody, &forwarded); err != nil {
		t.Fatalf("decode forwarded connect body: %v", err)
	}
	if forwarded["socksListen"] != DefaultWhisperSOCKSListen {
		t.Fatalf("expected ephemeral socksListen=%q injected on /api/connect, got %+v", DefaultWhisperSOCKSListen, forwarded)
	}
}

// ============================================================================
// TEST 5 (A-3 & P2P Config): CSP media-src, Audio MIME + Range Playback, UI Probing, P2P Bind
// ============================================================================

func TestWave120WhisperCSPAudioMIMEAndVoiceUI(t *testing.T) {
	svc, err := NewWhisperAppService(WhisperServiceConfig{
		DisplayName: "MediaTester",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	// Verify default P2P node does NOT hardcode 127.0.0.1 exclusively (binds external wildcard with fallback).
	if svc.P2PNode() == nil {
		t.Fatal("expected default P2PNode to be initialized")
	}
	listenHost, _, err := net.SplitHostPort(svc.P2PNode().ListenAddr())
	if err != nil {
		t.Fatalf("invalid P2P ListenAddr %q: %v", svc.P2PNode().ListenAddr(), err)
	}
	if listenHost != "0.0.0.0" && listenHost != "::" && listenHost != "127.0.0.1" {
		t.Fatalf("unexpected P2P ListenAddr host %q", listenHost)
	}
	// Verify invalid explicit P2P ListenAddr safely falls back instead of failing.
	fbNode, err := NewWhisperP2PNode(WhisperP2PConfig{ListenAddr: "203.0.113.254:1"})
	if err != nil {
		t.Fatalf("expected safe loopback fallback when external bind fails, got error: %v", err)
	}
	_ = fbNode.Close()

	srv := httptest.NewServer(svc.Handler())
	defer srv.Close()

	// 1. Verify CSP header on GET / contains media-src 'self' blob: data:;
	uiResp := doAuthedReq(t, http.MethodGet, srv.URL+"/", svc.AuthToken(), nil)
	_ = uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / returned %d", uiResp.StatusCode)
	}
	csp := uiResp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "media-src 'self' blob: data:;") {
		t.Fatalf("CSP missing media-src 'self' blob: data:;: got %q", csp)
	}

	// 2. Verify all audio MIME types, safe images, Range requests, and attachment/XSS defenses!
	cases := []struct {
		id             string
		name           string
		inMime         string
		wantMime       string
		wantAttachment bool
	}{
		{"m-mp4", "voice.m4a", "audio/mp4;codecs=mp4a.40.2", "audio/mp4", false},
		{"m-aac", "voice.aac", "audio/aac", "audio/aac", false},
		{"m-xm4a", "voice2.m4a", "audio/x-m4a", "audio/x-m4a", false},
		{"m-mp3", "clip.mp3", "audio/mpeg", "audio/mpeg", false},
		{"m-ogg", "clip.ogg", "audio/ogg;codecs=opus", "audio/ogg", false},
		{"m-wav", "clip.wav", "audio/wav", "audio/wav", false},
		{"m-webm", "clip.webm", "audio/webm;codecs=opus", "audio/webm", false},
		{"m-png", "pic.png", "image/png", "image/png", false},
		{"m-txt", "notes.txt", "text/plain", "text/plain", true},
		{"m-svg", "evil.svg", "image/svg+xml", "application/octet-stream", true},
		{"m-html", "evil.html", "text/html", "application/octet-stream", true},
	}

	sample := []byte("0123456789ABCDEF")
	for _, tc := range cases {
		svc.Store().PutMedia(WhisperAttachment{
			FileID:   tc.id,
			Name:     tc.name,
			MimeType: tc.inMime,
			Size:     int64(len(sample)),
			DataB64:  base64.StdEncoding.EncodeToString(sample),
		})
		resp := doAuthedReq(t, http.MethodGet, srv.URL+"/api/whisper/media/"+tc.id, svc.AuthToken(), nil)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("media %s returned %d", tc.id, resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Type"); got != tc.wantMime {
			t.Fatalf("media %s Content-Type=%q want=%q", tc.id, got, tc.wantMime)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("media %s missing X-Content-Type-Options: nosniff", tc.id)
		}
		disp := resp.Header.Get("Content-Disposition")
		if tc.wantAttachment && !strings.HasPrefix(disp, "attachment;") {
			t.Fatalf("media %s expected Content-Disposition attachment, got %q", tc.id, disp)
		}
		if !tc.wantAttachment && disp != "" {
			t.Fatalf("media %s expected inline without Content-Disposition, got %q", tc.id, disp)
		}
		if !bytes.Equal(body, sample) {
			t.Fatalf("media %s body mismatch", tc.id)
		}
	}

	// Verify HTTP Range request works for audio/mp4 (required for Safari/WKWebView playback!).
	rangeReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/whisper/media/m-mp4", nil)
	rangeReq.Header.Set("X-QVeil-Token", svc.AuthToken())
	rangeReq.Header.Set("Range", "bytes=0-3")
	rangeResp, err := http.DefaultClient.Do(rangeReq)
	if err != nil {
		t.Fatal(err)
	}
	rangeBytes, _ := io.ReadAll(rangeResp.Body)
	_ = rangeResp.Body.Close()
	if rangeResp.StatusCode != http.StatusPartialContent || string(rangeBytes) != "0123" {
		t.Fatalf("expected 206 Partial Content '0123', got status=%d body=%q", rangeResp.StatusCode, string(rangeBytes))
	}

	// 3. Verify WhisperDashboardHTML probes MediaRecorder.isTypeSupported in priority order & uses credentials.
	requiredSnippets := []string{
		"MediaRecorder.isTypeSupported",
		"'audio/webm;codecs=opus'",
		"'audio/webm'",
		"'audio/mp4;codecs=mp4a.40.2'",
		"'audio/mp4'",
		"'audio/ogg;codecs=opus'",
		"'.m4a'",
		"'.ogg'",
		"'.webm'",
		"credentials: 'same-origin'",
		"socksListen: '127.0.0.1:0'",
	}
	for _, s := range requiredSnippets {
		if !strings.Contains(WhisperDashboardHTML, s) {
			t.Fatalf("WhisperDashboardHTML missing required Wave 120A snippet %q", s)
		}
	}
	// Verify priority ordering in WhisperDashboardHTML
	order := []string{
		"'audio/webm;codecs=opus'",
		"'audio/webm'",
		"'audio/mp4;codecs=mp4a.40.2'",
		"'audio/mp4'",
		"'audio/ogg;codecs=opus'",
	}
	prevIdx := -1
	for _, mimeStr := range order {
		idx := strings.Index(WhisperDashboardHTML, mimeStr)
		if idx <= prevIdx {
			t.Fatalf("MediaRecorder probe order broken at %q (idx=%d <= prev=%d)", mimeStr, idx, prevIdx)
		}
		prevIdx = idx
	}
}
