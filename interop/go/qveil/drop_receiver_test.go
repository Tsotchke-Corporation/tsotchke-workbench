package qveil

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDropReceiverParseURL(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	ak := base64.RawURLEncoding.EncodeToString(key)

	// 1. Async drop URL without PIN
	p, err := ParseDropURL("https://workbench.tsotchke.net/drop#async=qd-0123456789abcdef01234567&ak=" + ak)
	if err != nil {
		t.Fatalf("ParseDropURL async failed: %v", err)
	}
	if p.Mode != "async" || p.DropID != "qd-0123456789abcdef01234567" || p.PinRequired || p.BaseURL != "https://workbench.tsotchke.net" {
		t.Fatalf("unexpected parsed async URL: %+v", p)
	}
	if !bytes.Equal(p.DropKey, key) {
		t.Fatalf("decoded DropKey mismatch")
	}

	// 2. Async drop URL with PIN
	pPin, err := ParseDropURL("https://workbench.tsotchke.net/drop#async=qd-abcdef0123456789abcdef01&ak=" + ak + "&pin=1")
	if err != nil {
		t.Fatalf("ParseDropURL async+pin failed: %v", err)
	}
	if !pPin.PinRequired {
		t.Fatalf("expected PinRequired=true")
	}

	// 3. Live room link recognized
	pLive, err := ParseDropURL("https://workbench.tsotchke.net/drop#r=qv-deadbeef12345678&ik=aabbccdd&pin=1")
	if err != nil {
		t.Fatalf("ParseDropURL live failed: %v", err)
	}
	if pLive.Mode != "live" || pLive.RoomID != "qv-deadbeef12345678" || pLive.InitiatorIK != "aabbccdd" || !pLive.PinRequired {
		t.Fatalf("unexpected parsed live URL: %+v", pLive)
	}

	// 4. Broadcast room link recognized
	pBcast, err := ParseDropURL("https://workbench.tsotchke.net/drop#r=qv-bcast1234&m=broadcast&bk=11223344&ik=55667788")
	if err != nil {
		t.Fatalf("ParseDropURL broadcast failed: %v", err)
	}
	if pBcast.Mode != "broadcast" || pBcast.BroadcastBK != "11223344" || pBcast.InitiatorIK != "55667788" {
		t.Fatalf("unexpected parsed broadcast URL: %+v", pBcast)
	}

	// 5. Reject malformed / invalid dropId / short key
	badCases := []string{
		"",
		"not-a-url",
		"https://workbench.tsotchke.net/drop#async=../evil&ak=" + ak,
		"https://workbench.tsotchke.net/drop#async=qd-0123456789abcdef01234567&ak=shortkey",
		"https://workbench.tsotchke.net/drop#async=qd-0123456789abcdef01234567",
	}
	for _, bc := range badCases {
		if _, err := ParseDropURL(bc); err == nil {
			t.Fatalf("expected error for invalid drop URL %q", bc)
		}
	}
}

func TestDropReceiverSanitizeFilenameAndUniquePath(t *testing.T) {
	cases := map[string]string{
		"../../etc/passwd":                  "passwd",
		`..\..\..\Windows\System32\cmd.exe`: "cmd.exe",
		".bashrc":                           "bashrc",
		"../...":                            "qveil-drop-file.bin",
		"bad\x00name\r\n.zip":               "bad_name__.zip",
		"ColorCross_all_songs.zip":          "ColorCross_all_songs.zip",
	}
	for in, want := range cases {
		if got := SanitizeDropFilename(in); got != want {
			t.Fatalf("SanitizeDropFilename(%q) = %q, want %q", in, got, want)
		}
	}

	dir := t.TempDir()
	p1, err := UniqueOutputPath(dir, "album.zip")
	if err != nil {
		t.Fatalf("UniqueOutputPath 1: %v", err)
	}
	if filepath.Base(p1) != "album.zip" {
		t.Fatalf("expected album.zip, got %s", p1)
	}
	if err := os.WriteFile(p1, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	p2, err := UniqueOutputPath(dir, "album.zip")
	if err != nil {
		t.Fatalf("UniqueOutputPath 2: %v", err)
	}
	if filepath.Base(p2) != "album (1).zip" {
		t.Fatalf("expected album (1).zip, got %s", p2)
	}
}

type mockAsyncDropServer struct {
	srv      *httptest.Server
	mu       sync.Mutex
	dropID   string
	meta     asyncDropServerMeta
	chunks   map[int][]byte
	consumed bool
}

func newMockAsyncDropServer(t *testing.T, dropID, filename string, payload []byte, chunkSize int, pin string, burn bool) (*mockAsyncDropServer, string, string) {
	t.Helper()
	dropKey := make([]byte, 32)
	if _, err := rand.Read(dropKey); err != nil {
		t.Fatal(err)
	}
	aesKey, err := DeriveAsyncDropKey(dropKey, dropID, pin)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])
	totalChunks := (len(payload) + chunkSize - 1) / chunkSize

	chunks := make(map[int][]byte, totalChunks)
	var totalCipher int64
	for i := 0; i < totalChunks; i++ {
		start := i * chunkSize
		end := start + chunkSize
		if end > len(payload) {
			end = len(payload)
		}
		ct, err := EncryptAsyncDropChunk(aesKey, dropID, i, totalChunks, payload[start:end])
		if err != nil {
			t.Fatal(err)
		}
		chunks[i] = ct
		totalCipher += int64(len(ct))
	}
	metaB64, err := EncryptAsyncDropMeta(aesKey, dropID, AsyncDropMeta{
		Name:        filename,
		Size:        int64(len(payload)),
		Mime:        "application/zip",
		TotalChunks: totalChunks,
		ChunkSize:   chunkSize,
		SHA256:      shaHex,
	})
	if err != nil {
		t.Fatal(err)
	}

	m := &mockAsyncDropServer{
		dropID: dropID,
		meta: asyncDropServerMeta{
			DropID:            dropID,
			TotalChunks:       totalChunks,
			TotalCipherBytes:  totalCipher,
			MetaCiphertextB64: metaB64,
			BurnAfterDownload: burn,
			ExpiresAt:         time.Now().Add(2 * time.Hour).UnixMilli(),
		},
		chunks: chunks,
	}

	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.consumed {
			http.Error(w, "expired", http.StatusNotFound)
			return
		}
		prefix := "/api/qveil/drop/async/" + m.dropID
		switch {
		case r.Method == http.MethodGet && r.URL.Path == prefix+"/meta":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(m.meta)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, prefix+"/chunk/"):
			idxStr := strings.TrimPrefix(r.URL.Path, prefix+"/chunk/")
			idx, err := strconv.Atoi(idxStr)
			if err != nil {
				http.Error(w, "bad idx", http.StatusBadRequest)
				return
			}
			ct, ok := m.chunks[idx]
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(ct)
		case r.Method == http.MethodPost && r.URL.Path == prefix+"/consume":
			m.consumed = true
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"deleted":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(m.srv.Close)

	ak := base64.RawURLEncoding.EncodeToString(dropKey)
	pinSuffix := ""
	if pin != "" {
		pinSuffix = "&pin=1"
	}
	dropURL := fmt.Sprintf("%s/drop#async=%s&ak=%s%s", m.srv.URL, dropID, ak, pinSuffix)
	return m, dropURL, shaHex
}

func TestDropReceiverRoundTripPinBurnAndTamperRejection(t *testing.T) {
	payload := make([]byte, 300*1024+517)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	// 1. Round-trip with 6-digit PIN + burn-after-download + path traversal filename sanitized
	mockSrv, dropURL, wantHash := newMockAsyncDropServer(
		t,
		"qd-11223344556677889900aabb",
		"../../ColorCross_all_songs.zip",
		payload,
		64*1024,
		"482913",
		true,
	)
	outDir := t.TempDir()

	// Wrong PIN must fail closed
	if _, err := ReceiveAsyncDrop(context.Background(), AsyncDropReceiveOptions{
		URL:               dropURL,
		PIN:               "000000",
		OutputDir:         outDir,
		AllowLoopbackHTTP: true,
	}); err == nil {
		t.Fatalf("expected error on wrong PIN")
	}

	// Empty PIN must fail closed when &pin=1
	if _, err := ReceiveAsyncDrop(context.Background(), AsyncDropReceiveOptions{
		URL:               dropURL,
		PIN:               "",
		OutputDir:         outDir,
		AllowLoopbackHTTP: true,
	}); err == nil {
		t.Fatalf("expected error on missing PIN")
	}

	// Correct PIN succeeds bit-for-bit
	var progressUpdates int
	var progMu sync.Mutex
	res, err := ReceiveAsyncDrop(context.Background(), AsyncDropReceiveOptions{
		URL:               dropURL,
		PIN:               "482913",
		OutputDir:         outDir,
		AllowLoopbackHTTP: true,
		OnProgress: func(p AsyncDropProgress) {
			progMu.Lock()
			progressUpdates++
			progMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("ReceiveAsyncDrop failed: %v", err)
	}
	if res.Filename != "ColorCross_all_songs.zip" {
		t.Fatalf("filename not sanitized: got %q", res.Filename)
	}
	if res.SHA256 != wantHash || res.Size != int64(len(payload)) {
		t.Fatalf("hash/size mismatch: %+v", res)
	}
	if !res.Consumed || !mockSrv.consumed {
		t.Fatalf("expected burn-after-download consume to execute")
	}
	if progressUpdates != 5 {
		t.Fatalf("expected 5 progress callbacks, got %d", progressUpdates)
	}
	savedBytes, err := os.ReadFile(res.SavedPath)
	if err != nil {
		t.Fatalf("read saved file: %v", err)
	}
	if !bytes.Equal(savedBytes, payload) {
		t.Fatalf("saved bytes differ from original payload")
	}

	// 2. Tampered chunk swap (AAD mismatch) must fail closed & leave ZERO temp/final files
	tamperSrv, tamperURL, _ := newMockAsyncDropServer(
		t,
		"qd-aabbccddeeff001122334455",
		"integrity.bin",
		payload[:150*1024],
		64*1024,
		"",
		false,
	)
	tamperSrv.mu.Lock()
	tamperSrv.chunks[0], tamperSrv.chunks[1] = tamperSrv.chunks[1], tamperSrv.chunks[0]
	tamperSrv.mu.Unlock()

	tamperOut := t.TempDir()
	if _, err := ReceiveAsyncDrop(context.Background(), AsyncDropReceiveOptions{
		URL:               tamperURL,
		OutputDir:         tamperOut,
		AllowLoopbackHTTP: true,
	}); err == nil {
		t.Fatalf("expected AEAD AAD rejection on swapped chunks")
	}
	entries, _ := os.ReadDir(tamperOut)
	if len(entries) != 0 {
		t.Fatalf("expected empty output dir after failed tamper verify, found %d entries", len(entries))
	}
}

func TestDropReceiverCrossLangNodeBrowserInterop(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node binary not available in PATH")
	}
	// Resolve workbench repo root from interop/go/qveil -> ../../..
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "server.js")); err != nil {
		t.Fatalf("server.js not found at %s: %v", repoRoot, err)
	}

	helperScript := `
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createWorkbenchServer } = require('./server.js');
const drop = require('./public/drop.js');

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qveil-interop-'));
  const srv = createWorkbenchServer({ asyncDropDir: dir });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const baseUrl = 'http://127.0.0.1:' + srv.address().port;

  const makeFile = (name, buf) => {
    const u8 = new Uint8Array(buf);
    return {
      name,
      type: 'application/octet-stream',
      size: u8.length,
      slice: (s, e) => ({ size: e - s, arrayBuffer: async () => new Uint8Array(u8.subarray(s, e)).buffer }),
      arrayBuffer: async () => new Uint8Array(u8).buffer,
    };
  };

  const bufNoPin = crypto.randomBytes(310 * 1024 + 42);
  const upNoPin = await drop.uploadAsyncDropFile(makeFile('browser_nopin.zip', bufNoPin), {
    baseUrl,
    chunkSize: 128 * 1024,
    burnAfterDownload: true,
  });

  const bufPin = crypto.randomBytes(210 * 1024 + 99);
  const upPin = await drop.uploadAsyncDropFile(makeFile('browser_withpin.bin', bufPin), {
    baseUrl,
    chunkSize: 64 * 1024,
    pin: '739201',
    burnAfterDownload: false,
  });

  process.stdout.write(JSON.stringify({
    noPin: { url: upNoPin.shareUrl, sha256: upNoPin.sha256, size: bufNoPin.length },
    withPin: { url: upPin.shareUrl, sha256: upPin.sha256, size: bufPin.length, pin: '739201' },
  }) + '\n');

  // Keep server alive until stdin closes
  process.stdin.resume();
  process.stdin.on('end', () => {
    srv.close(() => {
      fs.rmSync(dir, { recursive: true, force: true });
      process.exit(0);
    });
  });
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
`

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, nodeBin, "-e", helperScript)
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "QVEIL_WALL_MODE=open")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start node interop server: %v", err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("read node interop payload: %v (stderr: %s)", err, stderrBuf.String())
	}

	var info struct {
		NoPin struct {
			URL    string `json:"url"`
			SHA256 string `json:"sha256"`
			Size   int64  `json:"size"`
		} `json:"noPin"`
		WithPin struct {
			URL    string `json:"url"`
			SHA256 string `json:"sha256"`
			Size   int64  `json:"size"`
			PIN    string `json:"pin"`
		} `json:"withPin"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &info); err != nil {
		t.Fatalf("parse node interop output %q: %v", line, err)
	}

	outDir := t.TempDir()

	// 1. Go decrypts browser-uploaded NO-PIN drop bit-for-bit + triggers burn-after-download
	res1, err := ReceiveAsyncDrop(ctx, AsyncDropReceiveOptions{
		URL:               info.NoPin.URL,
		OutputDir:         outDir,
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("Go ReceiveAsyncDrop (no-PIN browser drop) failed: %v", err)
	}
	if res1.SHA256 != info.NoPin.SHA256 || res1.Size != info.NoPin.Size || !res1.Consumed {
		t.Fatalf("no-PIN interop mismatch: got %+v, want sha=%s size=%d consumed=true", res1, info.NoPin.SHA256, info.NoPin.Size)
	}

	// 2. Go decrypts browser-uploaded 6-digit-PIN drop bit-for-bit (exact HKDF-SHA-256 + AES-256-GCM AAD match!)
	res2, err := ReceiveAsyncDrop(ctx, AsyncDropReceiveOptions{
		URL:               info.WithPin.URL,
		PIN:               info.WithPin.PIN,
		OutputDir:         outDir,
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("Go ReceiveAsyncDrop (PIN browser drop) failed: %v", err)
	}
	if res2.SHA256 != info.WithPin.SHA256 || res2.Size != info.WithPin.Size || res2.Consumed {
		t.Fatalf("PIN interop mismatch: got %+v, want sha=%s size=%d consumed=false", res2, info.WithPin.SHA256, info.WithPin.Size)
	}
}

func TestWhisperDropReceiveAndJobsEndpoints(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	expectedDownloadsDir := filepath.Join(fakeHome, "Downloads")

	svc, err := NewWhisperAppService(WhisperServiceConfig{
		Store:             nil,
		DisplayName:       "DropTestUser",
		AuthToken:         "test-whisper-drop-token-0123456789abcdef",
		DisableP2P:        true,
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("NewWhisperAppService: %v", err)
	}
	defer svc.Close()
	// Explicit test-only loopback opt-in for mock httptest drop server (production defaults strictly false)
	svc.allowLoopbackDropHTTP = true

	// Subscribe to Whisper SSE events to confirm completion notification fires
	evCh, unsub := svc.SubscribeEvents()
	defer unsub()

	payload := make([]byte, 160*1024+13)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	_, dropURL, wantHash := newMockAsyncDropServer(
		t,
		"qd-fedcba9876543210fedcba98",
		"whisper_bg_archive.zip",
		payload,
		64*1024,
		"918273",
		true,
	)

	h := svc.Handler()

	// 1. Unauthenticated access to /api/whisper/drop/jobs and /receive MUST be rejected (401)
	reqUnauth := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/whisper/drop/jobs", nil)
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated /api/whisper/drop/jobs, got %d", recUnauth.Code)
	}

	// 2. Authenticated POST /api/whisper/drop/receive launches background download confined to ~/Downloads
	bodyBytes, _ := json.Marshal(map[string]string{
		"url": dropURL,
		"pin": "918273",
	})
	reqStart := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/whisper/drop/receive", bytes.NewReader(bodyBytes))
	reqStart.Header.Set("Content-Type", "application/json")
	reqStart.Header.Set("X-QVeil-Token", svc.AuthToken())
	recStart := httptest.NewRecorder()
	h.ServeHTTP(recStart, reqStart)
	if recStart.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted from /api/whisper/drop/receive, got %d: %s", recStart.Code, recStart.Body.String())
	}
	var startedJob WhisperDropJob
	if err := json.Unmarshal(recStart.Body.Bytes(), &startedJob); err != nil {
		t.Fatalf("decode started job: %v", err)
	}
	if startedJob.ID == "" || startedJob.DropID != "qd-fedcba9876543210fedcba98" {
		t.Fatalf("unexpected started job: %+v", startedJob)
	}

	// 3. Poll GET /api/whisper/drop/jobs until completed
	deadline := time.Now().Add(10 * time.Second)
	var completed *WhisperDropJob
	for time.Now().Before(deadline) {
		reqList := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/whisper/drop/jobs", nil)
		reqList.Header.Set("X-QVeil-Token", svc.AuthToken())
		recList := httptest.NewRecorder()
		h.ServeHTTP(recList, reqList)
		if recList.Code != http.StatusOK {
			t.Fatalf("GET /api/whisper/drop/jobs HTTP %d", recList.Code)
		}
		var resp struct {
			Jobs []WhisperDropJob `json:"jobs"`
		}
		if err := json.Unmarshal(recList.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode jobs list: %v", err)
		}
		for i := range resp.Jobs {
			if resp.Jobs[i].ID == startedJob.ID && resp.Jobs[i].Status != "running" {
				cp := resp.Jobs[i]
				completed = &cp
				break
			}
		}
		if completed != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if completed == nil || completed.Status != "completed" {
		t.Fatalf("background drop job did not complete: %+v", completed)
	}
	if completed.SHA256 != wantHash || completed.Filename != "whisper_bg_archive.zip" {
		t.Fatalf("completed job mismatch: %+v", completed)
	}
	if filepath.Dir(completed.SavedPath) != expectedDownloadsDir {
		t.Fatalf("expected file confined to %s, got %s", expectedDownloadsDir, completed.SavedPath)
	}
	gotData, err := os.ReadFile(completed.SavedPath)
	if err != nil {
		t.Fatalf("read background downloaded file: %v", err)
	}
	if !bytes.Equal(gotData, payload) {
		t.Fatalf("background downloaded file bytes mismatch")
	}

	// 4. Verify Whisper notification event was emitted on completion
	gotNotif := false
	notifDeadline := time.After(2 * time.Second)
	for !gotNotif {
		select {
		case ev := <-evCh:
			if ev.Type == "notification" && strings.Contains(ev.Preview, "whisper_bg_archive.zip") {
				gotNotif = true
			}
		case <-notifDeadline:
			t.Fatalf("timed out waiting for Whisper drop completion notification event")
		}
	}

	// 5. Verify Whisper UI HTML contains Background File Drop panel + H-5 native QR async-only gating
	if !strings.Contains(WhisperDashboardHTML, `id="drop-receiver-panel"`) ||
		!strings.Contains(WhisperDashboardHTML, `/api/whisper/drop/receive`) ||
		!strings.Contains(WhisperDashboardHTML, `/api/whisper/drop/jobs`) ||
		!strings.Contains(WhisperDashboardHTML, `kind === 'file_drop'`) ||
		!strings.Contains(WhisperDashboardHTML, `\basync=qd-[0-9a-f]{24}\b`) {
		t.Fatalf("WhisperDashboardHTML missing Background File Drop Receiver or H-5 QR gating")
	}
}

func TestDropReceiverB2LoopbackHTTPSRejectionAndPinningDialer(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	ak := base64.RawURLEncoding.EncodeToString(key)

	// (a) validateSafeRemoteURL and ReceiveAsyncDrop MUST reject https:// loopback when AllowLoopbackHTTP == false!
	blockedLoopbackURLs := []string{
		"https://127.0.0.1/drop#async=qd-0123456789abcdef01234567&ak=" + ak,
		"https://127.0.0.1:8443/drop#async=qd-0123456789abcdef01234567&ak=" + ak,
		"https://localhost/drop#async=qd-0123456789abcdef01234567&ak=" + ak,
		"https://localhost:9443/drop#async=qd-0123456789abcdef01234567&ak=" + ak,
		"https://[::1]/drop#async=qd-0123456789abcdef01234567&ak=" + ak,
		"https://[::1]:8443/drop#async=qd-0123456789abcdef01234567&ak=" + ak,
		"https://127.0.0.2/drop#async=qd-0123456789abcdef01234567&ak=" + ak,
		"http://127.0.0.1:8080/drop#async=qd-0123456789abcdef01234567&ak=" + ak,
	}
	for _, rawURL := range blockedLoopbackURLs {
		if err := validateSafeRemoteURL(rawURL, false); err == nil {
			t.Fatalf("validateSafeRemoteURL(%q, false) MUST reject loopback target", rawURL)
		}
		if _, err := ReceiveAsyncDrop(context.Background(), AsyncDropReceiveOptions{
			URL:               rawURL,
			OutputDir:         t.TempDir(),
			AllowLoopbackHTTP: false,
		}); err == nil {
			t.Fatalf("ReceiveAsyncDrop(%q, AllowLoopbackHTTP=false) MUST reject loopback target", rawURL)
		}
	}

	// (b) Pinning DialContext MUST block cloud metadata (169.254.169.254), loopback (127.0.0.1, ::1),
	//     RFC1918, ULA, and IPv4-mapped IPv6 addresses!
	dialStrict := newPinnedSafeDialContext(false, nil, &net.Dialer{Timeout: 200 * time.Millisecond})
	blockedAddrs := []string{
		"169.254.169.254:80",
		"169.254.169.254:443",
		"127.0.0.1:80",
		"127.0.0.1:443",
		"[::1]:443",
		"localhost:443",
		"10.0.0.1:443",
		"192.168.1.1:443",
		"[fc00::1]:443",
		"[::ffff:169.254.169.254]:80",
		"[::ffff:127.0.0.1]:443",
	}
	for _, addr := range blockedAddrs {
		conn, err := dialStrict(context.Background(), "tcp", addr)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("strict pinning DialContext MUST block %s", addr)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "blocked") {
			t.Fatalf("expected SSRF block error for %s, got: %v", addr, err)
		}
	}

	// Even with allowLoopbackHTTP=true, metadata 169.254.169.254 and RFC1918 MUST STILL be blocked!
	dialLoopbackOK := newPinnedSafeDialContext(true, nil, &net.Dialer{Timeout: 200 * time.Millisecond})
	for _, addr := range []string{"169.254.169.254:80", "10.0.0.1:443", "[fc00::1]:443"} {
		conn, err := dialLoopbackOK(context.Background(), "tcp", addr)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("allowLoopbackHTTP=true pinning DialContext MUST STILL block %s", addr)
		}
	}
}

func TestDropReceiverH4DanglingSymlinkAndWhisperLimitsAndOutDirConfinement(t *testing.T) {
	// (a) UniqueOutputPath uses os.Lstat so dangling symlinks are NEVER overwritten!
	symDir := t.TempDir()
	danglingLink := filepath.Join(symDir, "payload.zip")
	if err := os.Symlink("/nonexistent/target/should-not-overwrite", danglingLink); err != nil {
		t.Fatalf("create dangling symlink: %v", err)
	}
	uniquePath, err := UniqueOutputPath(symDir, "payload.zip")
	if err != nil {
		t.Fatalf("UniqueOutputPath with dangling symlink: %v", err)
	}
	if filepath.Base(uniquePath) != "payload (1).zip" {
		t.Fatalf("expected UniqueOutputPath to skip dangling symlink and return 'payload (1).zip', got %s", uniquePath)
	}

	// (b) Production Whisper strictly disables loopback drops (even if AllowLoopbackHTTP=true for relay)
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	prodSvc, err := NewWhisperAppService(WhisperServiceConfig{
		DisplayName:       "ProdDropCheck",
		AuthToken:         "prod-drop-token-0123456789abcdef",
		DisableP2P:        true,
		AllowLoopbackHTTP: true, // relay loopback flag MUST NOT enable loopback drops!
	})
	if err != nil {
		t.Fatalf("NewWhisperAppService: %v", err)
	}
	defer prodSvc.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	ak := base64.RawURLEncoding.EncodeToString(key)

	for _, loopbackDropURL := range []string{
		"https://127.0.0.1/drop#async=qd-0123456789abcdef01234567&ak=" + ak,
		"http://127.0.0.1:9000/drop#async=qd-0123456789abcdef01234567&ak=" + ak,
	} {
		body, _ := json.Marshal(map[string]string{"url": loopbackDropURL})
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/whisper/drop/receive", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-QVeil-Token", prodSvc.AuthToken())
		rec := httptest.NewRecorder()
		prodSvc.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("production Whisper MUST reject loopback drop %q with 400, got %d: %s", loopbackDropURL, rec.Code, rec.Body.String())
		}
	}

	// (c) Whisper MUST block arbitrary outDir outside ~/Downloads AND enforce maxConcurrentDropJobs = 4 -> 429!
	evilOutDir := t.TempDir()
	blockCh := make(chan struct{})
	dropID := "qd-1234567890abcdef12345678"
	payload := make([]byte, 32*1024)
	_, _ = rand.Read(payload)
	dropKey := make([]byte, 32)
	_, _ = rand.Read(dropKey)
	sum := sha256.Sum256(payload)
	ct0, err := EncryptAsyncDropChunk(dropKey, dropID, 0, 1, payload)
	if err != nil {
		t.Fatal(err)
	}
	metaB64, err := EncryptAsyncDropMeta(dropKey, dropID, AsyncDropMeta{
		Name:        "capped.bin",
		Size:        int64(len(payload)),
		Mime:        "application/octet-stream",
		TotalChunks: 1,
		ChunkSize:   len(payload),
		SHA256:      hex.EncodeToString(sum[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/meta"):
			<-blockCh
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(asyncDropServerMeta{
				DropID:            dropID,
				TotalChunks:       1,
				TotalCipherBytes:  int64(len(ct0)),
				MetaCiphertextB64: metaB64,
				ExpiresAt:         time.Now().Add(time.Hour).UnixMilli(),
			})
		case strings.HasSuffix(r.URL.Path, "/chunk/0"):
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(ct0)
		default:
			http.NotFound(w, r)
		}
	}))
	defer slowSrv.Close()

	slowDropURL := fmt.Sprintf("%s/drop#async=%s&ak=%s", slowSrv.URL, dropID, base64.RawURLEncoding.EncodeToString(dropKey))
	prodSvc.allowLoopbackDropHTTP = true
	h := prodSvc.Handler()

	// Arbitrary outDir outside ~/Downloads MUST be blocked (400) and leave evilOutDir completely empty
	for _, badDir := range []string{evilOutDir, "~/Library/LaunchAgents", "~/.ssh", filepath.Join(fakeHome, "Downloads", "..", ".ssh")} {
		body, _ := json.Marshal(map[string]string{"url": slowDropURL, "outDir": badDir})
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/whisper/drop/receive", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-QVeil-Token", prodSvc.AuthToken())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting outDir=%q outside ~/Downloads, got %d: %s", badDir, rec.Code, rec.Body.String())
		}
	}
	if entries, _ := os.ReadDir(evilOutDir); len(entries) != 0 {
		t.Fatalf("evilOutDir must remain empty, found %d entries", len(entries))
	}

	// Launch 4 concurrent jobs -> all 4 accepted (202); 5th MUST return 429 Too Many Requests!
	for i := 0; i < maxConcurrentDropJobs; i++ {
		body, _ := json.Marshal(map[string]string{"url": slowDropURL})
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/whisper/drop/receive", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-QVeil-Token", prodSvc.AuthToken())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("job #%d expected 202 Accepted, got %d: %s", i+1, rec.Code, rec.Body.String())
		}
	}

	body5, _ := json.Marshal(map[string]string{"url": slowDropURL})
	req5 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/whisper/drop/receive", bytes.NewReader(body5))
	req5.Header.Set("Content-Type", "application/json")
	req5.Header.Set("X-QVeil-Token", prodSvc.AuthToken())
	rec5 := httptest.NewRecorder()
	h.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusTooManyRequests {
		t.Fatalf("5th concurrent drop job MUST return 429 Too Many Requests, got %d: %s", rec5.Code, rec5.Body.String())
	}

	// Unblock the 4 running jobs so cleanup completes cleanly
	close(blockCh)
}

func TestDropReceiverM2ConsumeTokenHeaderSentOnBurn(t *testing.T) {
	dropID := "qd-abcdefabcdefabcdefabcdef"
	wantToken := "ctok-9f8e7d6c5b4a3210fedcba9876543210"
	payload := make([]byte, 40*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	dropKey := make([]byte, 32)
	if _, err := rand.Read(dropKey); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	ct0, err := EncryptAsyncDropChunk(dropKey, dropID, 0, 1, payload)
	if err != nil {
		t.Fatal(err)
	}
	metaB64, err := EncryptAsyncDropMeta(dropKey, dropID, AsyncDropMeta{
		Name:         "burn_with_token.bin",
		Size:         int64(len(payload)),
		Mime:         "application/octet-stream",
		TotalChunks:  1,
		ChunkSize:    len(payload),
		SHA256:       hex.EncodeToString(sum[:]),
		ConsumeToken: wantToken,
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var gotConsumeHeader string
	var consumed bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		prefix := "/api/qveil/drop/async/" + dropID
		switch {
		case r.Method == http.MethodGet && r.URL.Path == prefix+"/meta":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(asyncDropServerMeta{
				DropID:            dropID,
				TotalChunks:       1,
				TotalCipherBytes:  int64(len(ct0)),
				MetaCiphertextB64: metaB64,
				BurnAfterDownload: true,
				ExpiresAt:         time.Now().Add(time.Hour).UnixMilli(),
			})
		case r.Method == http.MethodGet && r.URL.Path == prefix+"/chunk/0":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(ct0)
		case r.Method == http.MethodPost && r.URL.Path == prefix+"/consume":
			gotConsumeHeader = r.Header.Get("X-QVeil-Consume-Token")
			if gotConsumeHeader != wantToken {
				http.Error(w, "invalid consume token", http.StatusForbidden)
				return
			}
			consumed = true
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"deleted":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dropURL := fmt.Sprintf("%s/drop#async=%s&ak=%s", srv.URL, dropID, base64.RawURLEncoding.EncodeToString(dropKey))
	res, err := ReceiveAsyncDrop(context.Background(), AsyncDropReceiveOptions{
		URL:               dropURL,
		OutputDir:         t.TempDir(),
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("ReceiveAsyncDrop with ConsumeToken failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotConsumeHeader != wantToken {
		t.Fatalf("expected X-QVeil-Consume-Token=%q, got %q", wantToken, gotConsumeHeader)
	}
	if !consumed || !res.Consumed {
		t.Fatalf("expected authenticated burn-after-download consume to succeed")
	}
}
