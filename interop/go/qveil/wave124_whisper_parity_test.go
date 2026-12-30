package qveil

import (
	"bufio"
	"context"
	"encoding/base64"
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

type sseTestItem struct {
	name string
	ev   WhisperEvent
}

type sseTestStream struct {
	ch <-chan sseTestItem
}

func newSSETestStream(resp *http.Response) *sseTestStream {
	ch := make(chan sseTestItem, 64)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 64*1024), 512*1024)
		var curEvent string
		var dataLines []string
		for sc.Scan() {
			line := sc.Text()
			if line == "" {
				if len(dataLines) > 0 {
					var ev WhisperEvent
					if json.Unmarshal([]byte(strings.Join(dataLines, "\n")), &ev) == nil {
						ch <- sseTestItem{name: curEvent, ev: ev}
					}
					dataLines = nil
				}
				curEvent = ""
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if strings.HasPrefix(line, "event:") {
				curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
	}()
	return &sseTestStream{ch: ch}
}

func (s *sseTestStream) readUntil(t *testing.T, wantCount int, timeout time.Duration, match func(evName string, ev WhisperEvent) bool) []WhisperEvent {
	t.Helper()
	var matched []WhisperEvent
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for len(matched) < wantCount {
		select {
		case item, ok := <-s.ch:
			if !ok {
				t.Fatalf("SSE stream closed early; got %d/%d matching events", len(matched), wantCount)
			}
			if match(item.name, item.ev) {
				matched = append(matched, item.ev)
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for SSE events; got %d/%d", len(matched), wantCount)
		}
	}
	return matched
}

// ============================================================================
// TEST 1: 1:1 PQ-Encrypted Voice/Video Call Signaling E2E + Notification SSE
// ============================================================================

func TestWave124WhisperCallSignalingE2E(t *testing.T) {
	dd := NewWhisperDeadDropServer(time.Hour)
	dd.BurnSecret = []byte("wave124-call-burn-secret")
	ddSrv := httptest.NewServer(dd.Handler())
	defer ddSrv.Close()

	alice, err := NewWhisperAppService(WhisperServiceConfig{
		DisplayName:       "Alice",
		RelayURL:          ddSrv.URL,
		BurnSecret:        dd.BurnSecret,
		AllowLoopbackHTTP: true,
		DisableP2P:        true,
	})
	if err != nil {
		t.Fatalf("new alice service: %v", err)
	}
	defer alice.Close()

	bob, err := NewWhisperAppService(WhisperServiceConfig{
		DisplayName:       "Bob",
		RelayURL:          ddSrv.URL,
		BurnSecret:        dd.BurnSecret,
		AllowLoopbackHTTP: true,
		DisableP2P:        true,
	})
	if err != nil {
		t.Fatalf("new bob service: %v", err)
	}
	defer bob.Close()

	aliceSrv := httptest.NewServer(alice.Handler())
	defer aliceSrv.Close()
	bobSrv := httptest.NewServer(bob.Handler())
	defer bobSrv.Close()

	aliceID := strings.ToLower(alice.Profile().Identity.IDHex)
	bobID := strings.ToLower(bob.Profile().Identity.IDHex)

	// 1. Unauthenticated /api/whisper/call/signal MUST return 401.
	unauthResp := doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/call/signal", "", map[string]any{
		"peerIdHex": bobID,
		"kind":      "call_offer",
		"callId":    "call-unauth",
		"sdp":       "v=0\r\n",
	})
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/whisper/call/signal expected 401, got %d", unauthResp.StatusCode)
	}

	// Mutual contacts
	r1 := doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/contacts", alice.AuthToken(), map[string]any{
		"displayName": "Bob",
		"bundle":      bob.Profile().Bundle,
	})
	if r1.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(r1.Body)
		_ = r1.Body.Close()
		t.Fatalf("alice add bob failed (%d): %s", r1.StatusCode, string(raw))
	}
	_ = r1.Body.Close()

	r2 := doAuthedReq(t, http.MethodPost, bobSrv.URL+"/api/whisper/contacts", bob.AuthToken(), map[string]any{
		"displayName": "Alice",
		"bundle":      alice.Profile().Bundle,
	})
	if r2.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(r2.Body)
		_ = r2.Body.Close()
		t.Fatalf("bob add alice failed (%d): %s", r2.StatusCode, string(raw))
	}
	_ = r2.Body.Close()

	// Subscribe Bob to live SSE stream (/api/whisper/events)
	bobSSECtx, bobSSECancel := context.WithCancel(context.Background())
	defer bobSSECancel()
	bobSSEReq, _ := http.NewRequestWithContext(bobSSECtx, http.MethodGet, bobSrv.URL+"/api/whisper/events", nil)
	bobSSEReq.Header.Set("X-QVeil-Token", bob.AuthToken())
	bobSSEResp, err := http.DefaultClient.Do(bobSSEReq)
	if err != nil {
		t.Fatalf("bob open SSE: %v", err)
	}
	defer bobSSEResp.Body.Close()
	if bobSSEResp.StatusCode != http.StatusOK {
		t.Fatalf("bob SSE status expected 200, got %d", bobSSEResp.StatusCode)
	}
	bobSSE := newSSETestStream(bobSSEResp)

	// Alice sends PQ-encrypted call_offer (including oversized SDP > 4092B to exercise uniform chunking!)
	callID := "call-wave124-001"
	pqKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	largeSDP := "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=QVeilWhisper\r\n" + strings.Repeat("a=fmtp:111 minptime=10;useinbandfec=1\r\n", 120)

	offerResp := doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/call/signal", alice.AuthToken(), map[string]any{
		"peerIdHex":    bobID,
		"kind":         "call_offer",
		"callId":       callID,
		"mediaMode":    "video",
		"sdp":          largeSDP,
		"pqCallKeyB64": pqKey,
		"sasCode":      "A1B2-C3D4",
	})
	if offerResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(offerResp.Body)
		_ = offerResp.Body.Close()
		t.Fatalf("alice send call_offer failed (%d): %s", offerResp.StatusCode, string(raw))
	}
	var offerOut struct {
		Delivered bool `json:"delivered"`
		Chunks    int  `json:"chunks"`
	}
	_ = json.NewDecoder(offerResp.Body).Decode(&offerOut)
	_ = offerResp.Body.Close()
	if !offerOut.Delivered || offerOut.Chunks < 2 {
		t.Fatalf("expected chunked delivered call_offer, got %+v", offerOut)
	}

	// Bob polls relay -> must receive call_signal (call_offer) AND notification (isCall=true) over live SSE!
	pollDone := make(chan error, 1)
	go func() {
		_, _, pErr := bob.Poll(context.Background(), "")
		pollDone <- pErr
	}()

	bobEvents := bobSSE.readUntil(t, 2, 5*time.Second, func(evName string, ev WhisperEvent) bool {
		return evName == "call_signal" || evName == "notification"
	})
	if pErr := <-pollDone; pErr != nil {
		t.Fatalf("bob poll after call_offer: %v", pErr)
	}

	var gotOffer *WhisperCallSignal
	var gotCallNotif *WhisperEvent
	for i := range bobEvents {
		ev := bobEvents[i]
		if ev.Type == "call_signal" && ev.CallSignal != nil {
			gotOffer = ev.CallSignal
		}
		if ev.Type == "notification" && ev.IsCall {
			evCopy := ev
			gotCallNotif = &evCopy
		}
	}
	if gotOffer == nil {
		t.Fatalf("Bob did not receive call_signal SSE event: %+v", bobEvents)
	}
	if gotOffer.Kind != "call_offer" || gotOffer.CallID != callID || gotOffer.MediaMode != "video" ||
		gotOffer.SDP != largeSDP || gotOffer.PQCallKeyB64 != pqKey || gotOffer.SASCode != "A1B2-C3D4" ||
		gotOffer.PeerIDHex != aliceID {
		t.Fatalf("unexpected received call_offer payload: %+v", gotOffer)
	}
	if gotCallNotif == nil || gotCallNotif.SenderName != "Alice" || gotCallNotif.SenderID != aliceID || !strings.Contains(gotCallNotif.Preview, "video call") {
		t.Fatalf("unexpected call notification SSE event: %+v", gotCallNotif)
	}

	// Subscribe Alice to SSE and have Bob send call_answer + call_ice
	aliceSSECtx, aliceSSECancel := context.WithCancel(context.Background())
	defer aliceSSECancel()
	aliceSSEReq, _ := http.NewRequestWithContext(aliceSSECtx, http.MethodGet, aliceSrv.URL+"/api/whisper/events", nil)
	aliceSSEReq.Header.Set("X-QVeil-Token", alice.AuthToken())
	aliceSSEResp, err := http.DefaultClient.Do(aliceSSEReq)
	if err != nil {
		t.Fatalf("alice open SSE: %v", err)
	}
	defer aliceSSEResp.Body.Close()
	aliceSSE := newSSETestStream(aliceSSEResp)

	ansResp := doAuthedReq(t, http.MethodPost, bobSrv.URL+"/api/whisper/call/signal", bob.AuthToken(), map[string]any{
		"peerIdHex": aliceID,
		"kind":      "call_answer",
		"callId":    callID,
		"mediaMode": "video",
		"sdp":       "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=Answer\r\n",
		"sasCode":   "A1B2-C3D4",
	})
	if ansResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(ansResp.Body)
		_ = ansResp.Body.Close()
		t.Fatalf("bob call_answer failed (%d): %s", ansResp.StatusCode, string(raw))
	}
	_ = ansResp.Body.Close()

	iceResp := doAuthedReq(t, http.MethodPost, bobSrv.URL+"/api/whisper/call/signal", bob.AuthToken(), map[string]any{
		"peerIdHex": aliceID,
		"kind":      "call_ice",
		"callId":    callID,
		"candidate": `{"candidate":"candidate:1 1 UDP 2122252543 10.77.0.2 51234 typ host","sdpMid":"0","sdpMLineIndex":0}`,
	})
	if iceResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(iceResp.Body)
		_ = iceResp.Body.Close()
		t.Fatalf("bob call_ice failed (%d): %s", iceResp.StatusCode, string(raw))
	}
	_ = iceResp.Body.Close()

	go func() {
		_, _, _ = alice.Poll(context.Background(), "")
	}()
	aliceEvents := aliceSSE.readUntil(t, 2, 5*time.Second, func(evName string, ev WhisperEvent) bool {
		return evName == "call_signal"
	})
	seenKinds := map[string]bool{}
	for _, ev := range aliceEvents {
		if ev.CallSignal != nil {
			seenKinds[ev.CallSignal.Kind] = true
		}
	}
	if !seenKinds["call_answer"] || !seenKinds["call_ice"] {
		t.Fatalf("Alice expected call_answer and call_ice, got %+v", aliceEvents)
	}

	// Alice sends call_hangup -> Bob receives call_hangup
	hangResp := doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/call/signal", alice.AuthToken(), map[string]any{
		"peerIdHex": bobID,
		"kind":      "call_hangup",
		"callId":    callID,
	})
	if hangResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(hangResp.Body)
		_ = hangResp.Body.Close()
		t.Fatalf("alice call_hangup failed (%d): %s", hangResp.StatusCode, string(raw))
	}
	_ = hangResp.Body.Close()

	go func() {
		_, _, _ = bob.Poll(context.Background(), "")
	}()
	hangEvents := bobSSE.readUntil(t, 1, 5*time.Second, func(evName string, ev WhisperEvent) bool {
		return evName == "call_signal" && ev.CallSignal != nil && ev.CallSignal.Kind == "call_hangup"
	})
	if len(hangEvents) != 1 || hangEvents[0].CallSignal.CallID != callID {
		t.Fatalf("Bob expected call_hangup for %s, got %+v", callID, hangEvents)
	}

	// Verify incoming message notification defaults to privacy-safe preview ("New encrypted Whisper message")
	sendResp := doAuthedReq(t, http.MethodPost, aliceSrv.URL+"/api/whisper/send", alice.AuthToken(), map[string]any{
		"peerIdHex": bobID,
		"body":      "top-secret-plaintext-must-stay-hidden",
	})
	if sendResp.StatusCode != http.StatusOK {
		t.Fatalf("alice send message failed: %d", sendResp.StatusCode)
	}
	_ = sendResp.Body.Close()

	go func() {
		_, _, _ = bob.Poll(context.Background(), "")
	}()
	msgNotifEvents := bobSSE.readUntil(t, 1, 5*time.Second, func(evName string, ev WhisperEvent) bool {
		return evName == "notification" && !ev.IsCall
	})
	if msgNotifEvents[0].Preview != "New encrypted Whisper message" {
		t.Fatalf("default notification leaked preview! got %q", msgNotifEvents[0].Preview)
	}
	if msgNotifEvents[0].SenderName != "Alice" || msgNotifEvents[0].SenderID != aliceID {
		t.Fatalf("unexpected message notification metadata: %+v", msgNotifEvents[0])
	}
}

// ============================================================================
// TEST 2: In-App Auto-Update Check (401 Unauth, Newer, Same, Offline Graceful)
// ============================================================================

func TestWave124WhisperUpdateCheck(t *testing.T) {
	// Case A: Mock newer release + caching + unauthenticated 401 check
	var mockHits int
	newerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mockHits++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v9.8.7",
			"html_url": "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/tag/v9.8.7",
		})
	}))
	defer newerSrv.Close()

	svcNewer, err := NewWhisperAppService(WhisperServiceConfig{
		DisableP2P:        true,
		AllowLoopbackHTTP: true,
		UpdateCheckURL:    newerSrv.URL,
	})
	if err != nil {
		t.Fatalf("svcNewer: %v", err)
	}
	defer svcNewer.Close()
	srvNewer := httptest.NewServer(svcNewer.Handler())
	defer srvNewer.Close()

	// Unauthenticated -> 401
	unauth := doAuthedReq(t, http.MethodGet, srvNewer.URL+"/api/whisper/update-check", "", nil)
	_ = unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/whisper/update-check expected 401, got %d", unauth.StatusCode)
	}

	// Authenticated -> 200 with updateAvailable=true
	resp := doAuthedReq(t, http.MethodGet, srvNewer.URL+"/api/whisper/update-check", svcNewer.AuthToken(), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update-check newer expected 200, got %d", resp.StatusCode)
	}
	var outNew WhisperUpdateCheckResponse
	if err := json.NewDecoder(resp.Body).Decode(&outNew); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode newer response: %v", err)
	}
	_ = resp.Body.Close()
	if outNew.CurrentVersion != QVeilCurrentVersion || outNew.LatestVersion != "v9.8.7" || !outNew.UpdateAvailable {
		t.Fatalf("unexpected newer update check response: %+v", outNew)
	}
	if !strings.Contains(outNew.SHA256SumsURL, "v9.8.7/SHA256SUMS.txt") || !strings.HasPrefix(outNew.ReleaseURL, "https://") {
		t.Fatalf("unexpected release/checksum URLs: %+v", outNew)
	}

	// Second call must hit in-memory cache (no second upstream request).
	resp2 := doAuthedReq(t, http.MethodGet, srvNewer.URL+"/api/whisper/update-check", svcNewer.AuthToken(), nil)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || mockHits != 1 {
		t.Fatalf("expected cached update check with mockHits=1, got status=%d hits=%d", resp2.StatusCode, mockHits)
	}

	// Case B: Mock same version -> updateAvailable=false
	sameSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": QVeilCurrentVersion,
			"html_url": "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/tag/" + QVeilCurrentVersion,
		})
	}))
	defer sameSrv.Close()

	svcSame, err := NewWhisperAppService(WhisperServiceConfig{
		DisableP2P:        true,
		AllowLoopbackHTTP: true,
		UpdateCheckURL:    sameSrv.URL,
	})
	if err != nil {
		t.Fatalf("svcSame: %v", err)
	}
	defer svcSame.Close()
	srvSame := httptest.NewServer(svcSame.Handler())
	defer srvSame.Close()

	respSame := doAuthedReq(t, http.MethodGet, srvSame.URL+"/api/whisper/update-check", svcSame.AuthToken(), nil)
	if respSame.StatusCode != http.StatusOK {
		t.Fatalf("update-check same expected 200, got %d", respSame.StatusCode)
	}
	var outSame WhisperUpdateCheckResponse
	_ = json.NewDecoder(respSame.Body).Decode(&outSame)
	_ = respSame.Body.Close()
	if outSame.CurrentVersion != QVeilCurrentVersion || outSame.LatestVersion != QVeilCurrentVersion || outSame.UpdateAvailable {
		t.Fatalf("unexpected same-version update response: %+v", outSame)
	}

	// Case C: Mock offline / 503 failure -> graceful 200 with updateAvailable=false, offline=true
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "offline", http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	svcOffline, err := NewWhisperAppService(WhisperServiceConfig{
		DisableP2P:        true,
		AllowLoopbackHTTP: true,
		UpdateCheckURL:    failSrv.URL,
	})
	if err != nil {
		t.Fatalf("svcOffline: %v", err)
	}
	defer svcOffline.Close()
	srvOffline := httptest.NewServer(svcOffline.Handler())
	defer srvOffline.Close()

	respOff := doAuthedReq(t, http.MethodGet, srvOffline.URL+"/api/whisper/update-check", svcOffline.AuthToken(), nil)
	if respOff.StatusCode != http.StatusOK {
		t.Fatalf("offline update-check must fail gracefully with 200, got %d", respOff.StatusCode)
	}
	var outOff WhisperUpdateCheckResponse
	_ = json.NewDecoder(respOff.Body).Decode(&outOff)
	_ = respOff.Body.Close()
	if outOff.CurrentVersion != QVeilCurrentVersion || outOff.UpdateAvailable || !outOff.Offline {
		t.Fatalf("unexpected offline update response: %+v", outOff)
	}
}

// ============================================================================
// TEST 3: Static Security & Feature Contract Check on whisper_ui_html.go
// ============================================================================

func TestWave124WhisperUIStaticContract(t *testing.T) {
	html := WhisperDashboardHTML

	// 1. Offline pure-JS QR SVG generator + all 3 QR modals
	requiredSnippets := []string{
		"function qrEncodeMatrix(",
		"function renderQrSvg(",
		"function qrRsRemainder(",
		"QR_GF_EXP",
		"qveil-whisper://add?",
		"share-qr-slot",
		"link-qr-slot",
		"safety-qr-slot",
		// 2. Zero-leak WebRTC + PQ-SFrame truthful media HUD
		"iceServers: []",
		"RTCRtpScriptTransform",
		"createEncodedStreams",
		"PQ-SFrame Media E2EE",
		"DTLS-SRTP + PQ Ratchet Signaling",
		"/api/whisper/call/signal",
		"btn-call-audio",
		"btn-call-video",
		// 3. Native notification bridge + browser Notification fallback
		"window.webkit.messageHandlers.qveilNotify",
		"new Notification(",
		// 4. In-app auto-update check banner
		"/api/whisper/update-check",
		"update-pill",
	}
	for _, needle := range requiredSnippets {
		if !strings.Contains(html, needle) {
			t.Errorf("WhisperDashboardHTML missing required Wave 124C contract snippet: %q", needle)
		}
	}

	// 5. ZERO external CDNs and ZERO third-party STUN/TURN servers
	forbiddenSnippets := []string{
		"cdn.jsdelivr.net",
		"unpkg.com",
		"cdnjs.cloudflare.com",
		"ajax.googleapis.com",
		"fonts.googleapis.com",
		"stun:",
		"turn:",
		"stun.l.google.com",
		"<script src=\"http",
		"<link rel=\"stylesheet\" href=\"http",
	}
	lowerHTML := strings.ToLower(html)
	for _, bad := range forbiddenSnippets {
		if strings.Contains(lowerHTML, strings.ToLower(bad)) {
			t.Errorf("WhisperDashboardHTML MUST NOT contain external CDN or STUN reference: %q", bad)
		}
	}

	// 6. Strict CSP preserves media-src and allows strictly local blob worker for RTCRtpScriptTransform
	for _, directive := range []string{
		"default-src 'none';",
		"media-src 'self' blob: data:;",
		"worker-src 'self' blob:;",
		"frame-ancestors 'none'",
	} {
		if !strings.Contains(WhisperUIContentSecurityPolicy, directive) {
			t.Errorf("WhisperUIContentSecurityPolicy missing directive %q: got %q", directive, WhisperUIContentSecurityPolicy)
		}
	}
}

func TestWave124DogfoodFixes_RelayNormalizeAndDirectoryCacheIsolation(t *testing.T) {
	svc := &WhisperAppService{
		relayURL:          "https://whisper.tsotchke.net/v1/whisper/",
		allowLoopbackHTTP: true,
	}
	got, err := svc.resolveRelayURL("")
	if err != nil {
		t.Fatalf("resolveRelayURL default failed: %v", err)
	}
	if got != "https://whisper.tsotchke.net" {
		t.Fatalf("expected stripped /v1/whisper suffix, got %q", got)
	}
	got2, err := svc.resolveRelayURL("https://whisper.tsotchke.net/V1/WHISPER")
	if err != nil {
		t.Fatalf("resolveRelayURL override failed: %v", err)
	}
	if got2 != "https://whisper.tsotchke.net" {
		t.Fatalf("expected case-insensitive /v1/whisper strip, got %q", got2)
	}

	// Verify directoryCachePath honors QVEIL_WALLET_DIR and writes atomically without leaking to UserConfigDir
	tmpDir := t.TempDir()
	t.Setenv("QVEIL_DIRECTORY_CACHE", "")
	t.Setenv("QVEIL_WALLET_DIR", tmpDir)
	cachePath := directoryCachePath()
	wantPath := filepath.Join(tmpDir, "directory-cache.json")
	if cachePath != wantPath {
		t.Fatalf("expected directoryCachePath=%q under QVEIL_WALLET_DIR, got %q", wantPath, cachePath)
	}
	saveCachedSignedDirectory(&SignedDirectory{Payload: DirectoryPayload{Epoch: "2026-12"}})
	raw, err := os.ReadFile(wantPath)
	if err != nil || !strings.Contains(string(raw), "2026-12") {
		t.Fatalf("expected atomic directory cache write at %q, err=%v raw=%q", wantPath, err, string(raw))
	}
}
