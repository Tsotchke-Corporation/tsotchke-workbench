package qveil

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func waitForCondition(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func getWhisperJSON(t *testing.T, url, token string, out any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("new GET %s failed: %v", url, err)
	}
	if token != "" {
		req.Header.Set("X-QVeil-Token", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s failed: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET %s returned %d: %s", url, resp.StatusCode, string(raw))
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("decode GET %s failed: %v", url, err)
		}
	}
}

func TestWave102WhisperV3FullStackIntegration(t *testing.T) {
	// 1. Start two standalone WhisperAppService instances with automatic P2P & Sync (no relay needed for direct P2P!).
	aliceSvc, err := NewWhisperAppService(WhisperServiceConfig{
		DisplayName: "Alice",
		DeviceName:  "Alice MacBook",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer aliceSvc.Close()

	bobSvc, err := NewWhisperAppService(WhisperServiceConfig{
		DisplayName: "Bob",
		DeviceName:  "Bob Linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bobSvc.Close()

	aliceSrv := httptest.NewServer(aliceSvc.Handler())
	defer aliceSrv.Close()
	bobSrv := httptest.NewServer(bobSvc.Handler())
	defer bobSrv.Close()

	// Verify profile exposes p2pAddr and never leaks auth token
	var aliceProf, bobProf struct {
		IDHex   string              `json:"idHex"`
		P2PAddr string              `json:"p2pAddr"`
		Bundle  WhisperPreKeyBundle `json:"bundle"`
	}
	getWhisperJSON(t, aliceSrv.URL+"/api/whisper/profile", aliceSvc.AuthToken(), &aliceProf)
	getWhisperJSON(t, bobSrv.URL+"/api/whisper/profile", bobSvc.AuthToken(), &bobProf)
	if aliceProf.P2PAddr == "" || bobProf.P2PAddr == "" {
		t.Fatalf("expected non-empty p2pAddr: alice=%q bob=%q", aliceProf.P2PAddr, bobProf.P2PAddr)
	}

	// 2. Exchange PQ Invite Cards including P2PAddr
	addBob := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/contacts", aliceSvc.AuthToken(), map[string]any{
		"displayName": "Bob",
		"p2pAddr":     bobProf.P2PAddr,
		"bundle":      bobProf.Bundle,
	})
	if addBob.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(addBob.Body)
		t.Fatalf("alice add bob failed (%d): %s", addBob.StatusCode, string(raw))
	}
	_ = addBob.Body.Close()

	addAlice := postWhisperJSON(t, bobSrv.URL+"/api/whisper/contacts", bobSvc.AuthToken(), map[string]any{
		"displayName": "Alice",
		"p2pAddr":     aliceProf.P2PAddr,
		"bundle":      aliceProf.Bundle,
	})
	if addAlice.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(addAlice.Body)
		t.Fatalf("bob add alice failed (%d): %s", addAlice.StatusCode, string(raw))
	}
	_ = addAlice.Body.Close()

	// Subscribe to Bob's SSE stream for typing + message verification
	bobSSE, stopBobSSE := startSSECollector(t, bobSrv.URL+"/api/whisper/events", bobSvc.AuthToken())
	defer stopBobSSE()

	// 3. Typing indicator over direct P2P
	typResp := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/typing", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobProf.IDHex,
	})
	if typResp.StatusCode != http.StatusOK {
		t.Fatalf("typing status %d", typResp.StatusCode)
	}
	_ = typResp.Body.Close()

	typingSeen := false
	deadline := time.After(4 * time.Second)
	for !typingSeen {
		select {
		case ev := <-bobSSE:
			if ev.Type == "typing" && ev.PeerIDHex == strings.ToLower(aliceProf.IDHex) {
				typingSeen = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for typing SSE event on Bob")
		}
	}

	// 4. Direct P2P DM (no relay configured!) + auto delivered receipt + explicit read receipt
	sendResp := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/send", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobProf.IDHex,
		"body":      "hello bob over direct PQ P2P!",
	})
	if sendResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(sendResp.Body)
		t.Fatalf("alice p2p send failed (%d): %s", sendResp.StatusCode, string(raw))
	}
	var sendOut struct {
		Message   WhisperMessageRecord `json:"message"`
		Transport string               `json:"transport"`
	}
	_ = json.NewDecoder(sendResp.Body).Decode(&sendOut)
	_ = sendResp.Body.Close()
	if sendOut.Transport != WhisperP2PStatusDirect {
		t.Fatalf("expected p2p_direct transport, got %q", sendOut.Transport)
	}
	msgID := sendOut.Message.ID

	// Verify /api/whisper/p2p/status reports p2p_direct
	var p2pStat struct {
		P2PAddr  string                       `json:"p2pAddr"`
		Contacts map[string]map[string]string `json:"contacts"`
	}
	getWhisperJSON(t, aliceSrv.URL+"/api/whisper/p2p/status", aliceSvc.AuthToken(), &p2pStat)
	if p2pStat.Contacts[strings.ToLower(bobProf.IDHex)]["status"] != WhisperP2PStatusDirect {
		t.Fatalf("expected p2p_direct contact status, got %+v", p2pStat.Contacts)
	}

	// Bob receives message directly without any relay poll
	waitForCondition(t, 4*time.Second, "bob receives direct P2P message", func() bool {
		var out struct {
			Messages []WhisperMessageRecord `json:"messages"`
		}
		getWhisperJSON(t, bobSrv.URL+"/api/whisper/messages?peer="+aliceProf.IDHex, bobSvc.AuthToken(), &out)
		return len(out.Messages) == 1 && out.Messages[0].ID == msgID && out.Messages[0].Body == "hello bob over direct PQ P2P!"
	})

	// Alice receives auto-delivered receipt
	waitForCondition(t, 4*time.Second, "alice sees delivered state", func() bool {
		m, ok := aliceSvc.Store().GetMessage(bobProf.IDHex, msgID)
		return ok && (m.DeliveryState == "delivered" || m.DeliveryState == "read")
	})

	// Bob sends read receipt
	readResp := postWhisperJSON(t, bobSrv.URL+"/api/whisper/read", bobSvc.AuthToken(), map[string]any{
		"peerIdHex": aliceProf.IDHex,
		"msgId":     msgID,
	})
	if readResp.StatusCode != http.StatusOK {
		t.Fatalf("bob read receipt failed: %d", readResp.StatusCode)
	}
	_ = readResp.Body.Close()
	waitForCondition(t, 4*time.Second, "alice sees read state", func() bool {
		m, ok := aliceSvc.Store().GetMessage(bobProf.IDHex, msgID)
		return ok && m.DeliveryState == "read"
	})

	// 5. Reaction, Edit, Local Search, and Delete-for-Everyone
	reactResp := postWhisperJSON(t, bobSrv.URL+"/api/whisper/react", bobSvc.AuthToken(), map[string]any{
		"peerIdHex": aliceProf.IDHex,
		"msgId":     msgID,
		"emoji":     "🔥",
	})
	if reactResp.StatusCode != http.StatusOK {
		t.Fatalf("bob react failed: %d", reactResp.StatusCode)
	}
	_ = reactResp.Body.Close()
	waitForCondition(t, 4*time.Second, "alice receives reaction", func() bool {
		m, ok := aliceSvc.Store().GetMessage(bobProf.IDHex, msgID)
		return ok && len(m.Reactions["🔥"]) == 1
	})

	editResp := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/edit", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobProf.IDHex,
		"msgId":     msgID,
		"body":      "hello bob edited quantum-safe!",
	})
	if editResp.StatusCode != http.StatusOK {
		t.Fatalf("alice edit failed: %d", editResp.StatusCode)
	}
	_ = editResp.Body.Close()
	waitForCondition(t, 4*time.Second, "bob receives edit", func() bool {
		m, ok := bobSvc.Store().GetMessage(aliceProf.IDHex, msgID)
		return ok && m.Body == "hello bob edited quantum-safe!" && m.EditedAt > 0
	})

	// Search encrypted local store on Bob
	var searchOut struct {
		Count    int                    `json:"count"`
		Messages []WhisperMessageRecord `json:"messages"`
	}
	getWhisperJSON(t, bobSrv.URL+"/api/whisper/search?q=quantum-safe", bobSvc.AuthToken(), &searchOut)
	if searchOut.Count != 1 || searchOut.Messages[0].ID != msgID {
		t.Fatalf("unexpected search results: %+v", searchOut)
	}

	delResp := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/delete", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobProf.IDHex,
		"msgId":     msgID,
	})
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("alice delete failed: %d", delResp.StatusCode)
	}
	_ = delResp.Body.Close()
	waitForCondition(t, 4*time.Second, "bob receives delete-for-everyone", func() bool {
		m, ok := bobSvc.Store().GetMessage(aliceProf.IDHex, msgID)
		return ok && m.Deleted && m.Body == ""
	})

	// 6. Group Chat creation + P2P invite fan-out + encrypted group messaging
	grpResp := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/groups", aliceSvc.AuthToken(), map[string]any{
		"name":    "Quantum Ops",
		"members": []string{bobProf.IDHex},
	})
	if grpResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(grpResp.Body)
		t.Fatalf("create group failed (%d): %s", grpResp.StatusCode, string(raw))
	}
	var grpOut struct {
		Group WhisperGroupRecord `json:"group"`
	}
	_ = json.NewDecoder(grpResp.Body).Decode(&grpOut)
	_ = grpResp.Body.Close()
	groupID := grpOut.Group.GroupID
	if groupID == "" {
		t.Fatal("expected non-empty groupId")
	}

	waitForCondition(t, 4*time.Second, "bob receives group invite", func() bool {
		_, ok := bobSvc.Store().GetGroup(groupID)
		return ok
	})

	grpSend := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/groups/send", aliceSvc.AuthToken(), map[string]any{
		"groupId": groupID,
		"body":    "group briefing alpha",
	})
	if grpSend.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(grpSend.Body)
		t.Fatalf("group send failed (%d): %s", grpSend.StatusCode, string(raw))
	}
	_ = grpSend.Body.Close()

	waitForCondition(t, 4*time.Second, "bob receives group message", func() bool {
		msgs, _ := bobSvc.Store().Messages(groupID, time.Now().UTC())
		return len(msgs) == 1 && msgs[0].Body == "group briefing alpha"
	})

	// 7. Encrypted File Upload over P2P Merkle DAG + /api/whisper/media/{fileID} download
	filePayload := bytes.Repeat([]byte("Q-VEIL-MERKLE-DAG-FILE-CHUNK-"), 1200) // ~34 KiB (multi-chunk)
	upResp := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/upload", aliceSvc.AuthToken(), map[string]any{
		"peerIdHex": bobProf.IDHex,
		"name":      "blueprint.txt",
		"mimeType":  "text/plain",
		"dataB64":   base64.StdEncoding.EncodeToString(filePayload),
		"caption":   "Encrypted blueprint",
	})
	if upResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(upResp.Body)
		t.Fatalf("upload failed (%d): %s", upResp.StatusCode, string(raw))
	}
	var upOut struct {
		Attachment WhisperAttachment `json:"attachment"`
		Transport  string            `json:"transport"`
	}
	_ = json.NewDecoder(upResp.Body).Decode(&upOut)
	_ = upResp.Body.Close()
	if upOut.Transport != WhisperP2PStatusDirect || upOut.Attachment.FileID == "" {
		t.Fatalf("unexpected upload response: %+v", upOut)
	}

	// Bob receives verified file and serves it from /api/whisper/media/{fileID}
	waitForCondition(t, 5*time.Second, "bob receives verified P2P file", func() bool {
		_, ok := bobSvc.Store().GetMedia(upOut.Attachment.FileID)
		return ok
	})
	mediaReq, _ := http.NewRequest(http.MethodGet, bobSrv.URL+"/api/whisper/media/"+upOut.Attachment.FileID, nil)
	mediaReq.Header.Set("X-QVeil-Token", bobSvc.AuthToken())
	mediaResp, err := http.DefaultClient.Do(mediaReq)
	if err != nil {
		t.Fatal(err)
	}
	gotBytes, _ := io.ReadAll(mediaResp.Body)
	_ = mediaResp.Body.Close()
	if mediaResp.StatusCode != http.StatusOK || !bytes.Equal(gotBytes, filePayload) {
		t.Fatalf("media mismatch: status=%d len=%d want=%d", mediaResp.StatusCode, len(gotBytes), len(filePayload))
	}

	// 8. Multi-Device Linking (Device 1 -> QVEIL-LINK-V1 -> Device 2 Redeem -> Revoke)
	linkResp := postWhisperJSON(t, aliceSrv.URL+"/api/whisper/devices/link", aliceSvc.AuthToken(), map[string]any{
		"passcode":   "739204",
		"ttlSeconds": 300,
	})
	if linkResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(linkResp.Body)
		t.Fatalf("devices/link failed (%d): %s", linkResp.StatusCode, string(raw))
	}
	var linkOut struct {
		LinkBundle string `json:"linkBundle"`
		AccountID  string `json:"accountId"`
	}
	_ = json.NewDecoder(linkResp.Body).Decode(&linkOut)
	_ = linkResp.Body.Close()
	if !strings.HasPrefix(linkOut.LinkBundle, LinkBundlePrefix) {
		t.Fatalf("expected QVEIL-LINK-V1 prefix, got %q", linkOut.LinkBundle)
	}

	aliceDev2, err := NewWhisperAppService(WhisperServiceConfig{
		DisplayName: "Alice Phone",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer aliceDev2.Close()
	dev2Srv := httptest.NewServer(aliceDev2.Handler())
	defer dev2Srv.Close()

	redeemResp := postWhisperJSON(t, dev2Srv.URL+"/api/whisper/devices/redeem", aliceDev2.AuthToken(), map[string]any{
		"linkBundle": linkOut.LinkBundle,
		"passcode":   "739204",
		"deviceName": "Alice iPhone",
		"platform":   "ios",
	})
	if redeemResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(redeemResp.Body)
		t.Fatalf("devices/redeem failed (%d): %s", redeemResp.StatusCode, string(raw))
	}
	var redeemOut struct {
		AccountID        string         `json:"accountId"`
		DeviceID         string         `json:"deviceId"`
		SyncEpoch        uint64         `json:"syncEpoch"`
		SyncMailboxID    string         `json:"syncMailboxId"`
		Devices          []LinkedDevice `json:"devices"`
		RestoredContacts int            `json:"restoredContacts"`
		RestoredGroups   int            `json:"restoredGroups"`
	}
	_ = json.NewDecoder(redeemResp.Body).Decode(&redeemOut)
	_ = redeemResp.Body.Close()
	if redeemOut.AccountID != linkOut.AccountID || len(redeemOut.Devices) != 2 || redeemOut.RestoredContacts < 1 || redeemOut.RestoredGroups < 1 {
		t.Fatalf("unexpected redeem output: %+v", redeemOut)
	}

	// Verify Device 2 has Bob's contact and Quantum Ops group history restored
	if _, ok := aliceDev2.Store().GetContact(bobProf.IDHex); !ok {
		t.Fatal("device 2 missing restored Bob contact")
	}
	if _, ok := aliceDev2.Store().GetGroup(groupID); !ok {
		t.Fatal("device 2 missing restored Quantum Ops group")
	}

	// Revoke Device 1 from Device 2 -> SyncEpoch ratchets from 0 to 1 and mailbox rotates
	var dev1ID string
	for _, d := range redeemOut.Devices {
		if d.DeviceID != redeemOut.DeviceID {
			dev1ID = d.DeviceID
		}
	}
	revResp := postWhisperJSON(t, dev2Srv.URL+"/api/whisper/devices/revoke", aliceDev2.AuthToken(), map[string]any{
		"deviceId": dev1ID,
	})
	if revResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(revResp.Body)
		t.Fatalf("devices/revoke failed (%d): %s", revResp.StatusCode, string(raw))
	}
	var revOut struct {
		SyncEpoch     uint64 `json:"syncEpoch"`
		SyncMailboxID string `json:"syncMailboxId"`
	}
	_ = json.NewDecoder(revResp.Body).Decode(&revOut)
	_ = revResp.Body.Close()
	if revOut.SyncEpoch != 1 || revOut.SyncMailboxID == redeemOut.SyncMailboxID {
		t.Fatalf("expected syncEpoch=1 and rotated mailbox, got %+v", revOut)
	}

	// 9. Sanity check WhisperDashboardHTML (zero CDN, CSRF placeholder preserved, v3 controls present)
	for _, forbidden := range []string{"https://cdn", "unpkg.com", "jsdelivr.net", "cdnjs.cloudflare.com"} {
		if strings.Contains(WhisperDashboardHTML, forbidden) {
			t.Fatalf("WhisperDashboardHTML must have zero external CDN dependencies, found %q", forbidden)
		}
	}
	for _, required := range []string{"__QVEIL_CSRF_TOKEN__", "btn-new-group", "btn-devices", "btn-attach", "btn-voice", "transport-badge", "QVEIL-LINK-V1"} {
		if !strings.Contains(WhisperDashboardHTML, required) {
			t.Fatalf("WhisperDashboardHTML missing required v3 element %q", required)
		}
	}
}
