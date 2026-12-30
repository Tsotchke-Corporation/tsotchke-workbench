package qveil

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testSHA256Hex(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func TestWave124UFT_SignedRelayDescriptorAndLegacyBackwardCompatibility(t *testing.T) {
	relayID, err := GenerateScopedIdentity("guard_relay")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(guard_relay): %v", err)
	}
	authID, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(directory_authority): %v", err)
	}

	hash1 := testSHA256Hex("wave124-leaf-cert-1")
	hash2 := testSHA256Hex("wave124-leaf-cert-2")

	// 1. Signed RelayDescriptor WITH UFTWebTransportAddr + UFTQUICAddr + UFTWebTransportCertHashes verifies cleanly.
	desc := RelayDescriptor{
		Role:                      "guard",
		Addr:                      "145.225.90.111:8444",
		QuicAddr:                  "145.225.90.111:8444",
		Region:                    "eu-stockholm",
		Jurisdiction:              "SE",
		ASN:                       202053,
		Identity:                  relayID.Public(),
		UFTWebTransportAddr:       "145.225.90.111:8448",
		UFTQUICAddr:               "145.225.90.111:8449",
		UFTWebTransportCertHashes: []string{hash1, hash2},
	}
	if err := SignRelayDescriptor(&desc, relayID); err != nil {
		t.Fatalf("SignRelayDescriptor(UFT): %v", err)
	}
	if err := VerifyRelayDescriptor(&desc); err != nil {
		t.Fatalf("VerifyRelayDescriptor(UFT) failed: %v", err)
	}

	// 2. 1-hex-char tamper on UFTWebTransportCertHashes MUST FAIL signature verification!
	tamperedHash := desc
	tamperedHash.UFTWebTransportCertHashes = append([]string(nil), desc.UFTWebTransportCertHashes...)
	first := tamperedHash.UFTWebTransportCertHashes[0]
	flipped := "0"
	if first[0] == '0' {
		flipped = "1"
	}
	tamperedHash.UFTWebTransportCertHashes[0] = flipped + first[1:]
	if err := VerifyRelayDescriptor(&tamperedHash); err == nil {
		t.Fatal("VerifyRelayDescriptor MUST FAIL on 1-hex-char tamper of UFTWebTransportCertHashes")
	}

	// 3. Tampering UFTWebTransportAddr or UFTQUICAddr MUST FAIL verification!
	tamperedAddr := desc
	tamperedAddr.UFTWebTransportAddr = "145.225.90.112:8448"
	if err := VerifyRelayDescriptor(&tamperedAddr); err == nil {
		t.Fatal("VerifyRelayDescriptor MUST FAIL when UFTWebTransportAddr is tampered")
	}
	tamperedQuic := desc
	tamperedQuic.UFTQUICAddr = "145.225.90.111:9999"
	if err := VerifyRelayDescriptor(&tamperedQuic); err == nil {
		t.Fatal("VerifyRelayDescriptor MUST FAIL when UFTQUICAddr is tampered")
	}

	// 4. Malformed (uppercase / wrong length) hash MUST be rejected by SignRelayDescriptor.
	badDesc := desc
	badDesc.DescriptorSig = nil
	badDesc.UFTWebTransportCertHashes = []string{strings.ToUpper(hash1)}
	if err := SignRelayDescriptor(&badDesc, relayID); err == nil {
		t.Fatal("SignRelayDescriptor MUST reject uppercase hex cert hash")
	}
	badDesc.UFTWebTransportCertHashes = []string{hash1[:63]}
	if err := SignRelayDescriptor(&badDesc, relayID); err == nil {
		t.Fatal("SignRelayDescriptor MUST reject 63-char cert hash")
	}

	// 5. Legacy RelayDescriptor WITHOUT UFT fields signs with legacy transcript & STILL verifies 100%!
	legacyDesc := RelayDescriptor{
		Role:         "guard",
		Addr:         "194.230.10.20:8444",
		QuicAddr:     "194.230.10.20:8444",
		Region:       "eu-zurich",
		Jurisdiction: "CH",
		ASN:          51852,
		Identity:     relayID.Public(),
	}
	transcript, err := relayDescriptorSigningTranscript(legacyDesc)
	if err != nil {
		t.Fatalf("relayDescriptorSigningTranscript(legacy): %v", err)
	}
	if strings.Contains(string(transcript), "uftWebTransportAddr") ||
		strings.Contains(string(transcript), "uftQuicAddr") ||
		strings.Contains(string(transcript), "uftWebTransportCertHashes") {
		t.Fatalf("legacy transcript must omit UFT fields, got: %s", string(transcript))
	}
	if err := SignRelayDescriptor(&legacyDesc, relayID); err != nil {
		t.Fatalf("SignRelayDescriptor(legacy): %v", err)
	}
	if err := VerifyRelayDescriptor(&legacyDesc); err != nil {
		t.Fatalf("VerifyRelayDescriptor(legacy) failed: %v", err)
	}
	// Injecting UFT cert hashes onto a legacy signed descriptor MUST FAIL verification!
	injectedLegacy := legacyDesc
	injectedLegacy.UFTWebTransportAddr = "194.230.10.20:8448"
	injectedLegacy.UFTWebTransportCertHashes = []string{hash1}
	if err := VerifyRelayDescriptor(&injectedLegacy); err == nil {
		t.Fatal("VerifyRelayDescriptor MUST FAIL when UFT fields are injected onto legacy signed descriptor")
	}

	// 6. SignedDirectory with UFT fields verifies cleanly and rejects 1-hex-char cert-hash tamper.
	now := time.Now().UTC()
	sdUFT, err := SignDirectory(DirectoryPayload{
		Version:       "QVEIL-DIR-V1",
		Epoch:         "2026-12",
		IssuedAtUnix:  now.Unix(),
		ExpiresAtUnix: now.Add(time.Hour).Unix(),
		Relays:        []RelayDescriptor{desc},
	}, authID)
	if err != nil {
		t.Fatalf("SignDirectory(UFT): %v", err)
	}
	if _, err := VerifyDirectory(sdUFT, authID.IDHex, now); err != nil {
		t.Fatalf("VerifyDirectory(UFT) failed: %v", err)
	}
	tamperedSD := *sdUFT
	tamperedSD.Payload.Relays = []RelayDescriptor{tamperedHash}
	if _, err := VerifyDirectory(&tamperedSD, authID.IDHex, now); err == nil {
		t.Fatal("VerifyDirectory MUST FAIL on 1-hex-char tamper of UFTWebTransportCertHashes")
	}

	// 7. Pre-Wave-124 legacy SignedDirectory JSON (zero UFT keys in wire JSON) STILL verifies 100%!
	type preWave124Relay struct {
		Role         string         `json:"role"`
		Addr         string         `json:"addr"`
		QuicAddr     string         `json:"quicAddr"`
		Region       string         `json:"region"`
		Jurisdiction string         `json:"jurisdiction"`
		ASN          uint32         `json:"asn"`
		Identity     PublicIdentity `json:"identity"`
	}
	type preWave124DirectoryPayload struct {
		Version         string            `json:"version"`
		Epoch           string            `json:"epoch"`
		IssuedAtUnix    int64             `json:"issuedAtUnix"`
		ExpiresAtUnix   int64             `json:"expiresAtUnix"`
		IssuerRSAPubDER string            `json:"issuerRsaPubDer"`
		Relays          []preWave124Relay `json:"relays"`
	}
	oldPayload := preWave124DirectoryPayload{
		Version:       "QVEIL-DIR-V1",
		Epoch:         "2026-12",
		IssuedAtUnix:  now.Unix(),
		ExpiresAtUnix: now.Add(time.Hour).Unix(),
		Relays: []preWave124Relay{{
			Role:         "guard",
			Addr:         "194.230.10.20:8444",
			QuicAddr:     "194.230.10.20:8444",
			Region:       "eu-zurich",
			Jurisdiction: "CH",
			ASN:          51852,
			Identity:     relayID.Public(),
		}},
	}
	oldRawPayload, err := json.Marshal(oldPayload)
	if err != nil {
		t.Fatalf("marshal pre-Wave-124 payload: %v", err)
	}
	oldWire, err := json.Marshal(map[string]any{
		"payload":   json.RawMessage(oldRawPayload),
		"authority": authID.Public(),
		"sigs":      authID.DualSign(oldRawPayload),
	})
	if err != nil {
		t.Fatalf("marshal pre-Wave-124 SignedDirectory: %v", err)
	}
	var decodedLegacySD SignedDirectory
	if err := json.Unmarshal(oldWire, &decodedLegacySD); err != nil {
		t.Fatalf("unmarshal legacy SignedDirectory: %v", err)
	}
	if _, err := VerifyDirectory(&decodedLegacySD, authID.IDHex, now); err != nil {
		t.Fatalf("legacy SignedDirectory without UFT fields MUST still verify 100%%, got: %v", err)
	}
}

func TestWave124UFT_CertManagerOnRotateUpdatesSignedDescriptorAtomically(t *testing.T) {
	relayID, err := GenerateScopedIdentity("guard_relay")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}

	tmpDir := t.TempDir()
	descPath := filepath.Join(tmpDir, "descriptor.json")

	var callbackCount atomic.Int32
	var writeMu sync.Mutex
	var lastCallbackHashes []string
	var callbackErr atomic.Value

	baseDesc := RelayDescriptor{
		Role:                "guard",
		Addr:                "145.225.90.111:8444",
		Jurisdiction:        "SE",
		ASN:                 202053,
		Identity:            relayID.Public(),
		UFTWebTransportAddr: "145.225.90.111:8448",
		UFTQUICAddr:         "145.225.90.111:8449",
	}

	mgr, err := NewWebTransportCertManager(WebTransportCertConfig{
		IPAddresses:      []net.IP{net.ParseIP("145.225.90.111")},
		RotationInterval: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWebTransportCertManager: %v", err)
	}
	defer func() {
		if err := mgr.Close(); err != nil {
			t.Errorf("mgr.Close: %v", err)
		}
	}()

	initialHashes := mgr.ActiveCertHashesHex()
	if len(initialHashes) != 1 || !IsValidSHA256Hex(initialHashes[0]) {
		t.Fatalf("expected 1 valid initial 64-hex hash, got %v", initialHashes)
	}

	initDesc := baseDesc
	initDesc.UFTWebTransportCertHashes = initialHashes
	writeMu.Lock()
	err = WriteSignedRelayDescriptorAtomic(descPath, &initDesc, relayID)
	writeMu.Unlock()
	if err != nil {
		t.Fatalf("WriteSignedRelayDescriptorAtomic(initial): %v", err)
	}

	// Register OnRotate callback that ALSO queries mgr methods inside the callback
	// to prove OnRotate is invoked safely OUTSIDE mgr.mu (zero deadlock!).
	mgr.SetOnRotate(func(activeHashes []string) {
		_ = mgr.ActiveCertHashes()
		_ = mgr.CurrentCertHash()
		_ = mgr.CertHashManifest()

		writeMu.Lock()
		defer writeMu.Unlock()
		updated := baseDesc
		updated.UFTWebTransportCertHashes = append([]string(nil), activeHashes...)
		if wErr := WriteSignedRelayDescriptorAtomic(descPath, &updated, relayID); wErr != nil {
			callbackErr.Store(wErr)
			return
		}
		lastCallbackHashes = append([]string(nil), activeHashes...)
		callbackCount.Add(1)
	})

	// Concurrently read descriptor.json while rotations & atomic renames occur to verify zero torn JSON!
	readerDone := make(chan struct{})
	var readerErr atomic.Value
	go func() {
		defer close(readerDone)
		for i := 0; i < 40; i++ {
			raw, rErr := os.ReadFile(descPath)
			if rErr != nil {
				readerErr.Store(rErr)
				return
			}
			var got RelayDescriptor
			if jErr := json.Unmarshal(raw, &got); jErr != nil {
				readerErr.Store(jErr)
				return
			}
			if vErr := VerifyRelayDescriptor(&got); vErr != nil {
				readerErr.Store(vErr)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if callbackCount.Load() >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	<-readerDone

	if err := mgr.Close(); err != nil {
		t.Fatalf("mgr.Close: %v", err)
	}
	if v := callbackErr.Load(); v != nil {
		t.Fatalf("OnRotate write error: %v", v)
	}
	if v := readerErr.Load(); v != nil {
		t.Fatalf("concurrent atomic descriptor reader failed: %v", v)
	}
	if callbackCount.Load() < 2 {
		t.Fatalf("expected >= 2 OnRotate callbacks, got %d", callbackCount.Load())
	}

	rawFinal, err := os.ReadFile(descPath)
	if err != nil {
		t.Fatalf("read final descriptor.json: %v", err)
	}
	var finalDesc RelayDescriptor
	if err := json.Unmarshal(rawFinal, &finalDesc); err != nil {
		t.Fatalf("unmarshal final descriptor.json: %v", err)
	}
	if err := VerifyRelayDescriptor(&finalDesc); err != nil {
		t.Fatalf("VerifyRelayDescriptor(final rotated): %v", err)
	}
	if len(finalDesc.UFTWebTransportCertHashes) != 2 {
		t.Fatalf("expected 2 overlapping active cert hashes after rotation, got %v", finalDesc.UFTWebTransportCertHashes)
	}
	if finalDesc.UFTWebTransportCertHashes[0] == initialHashes[0] {
		t.Fatal("expected latest rotated descriptor hash to differ from initial pre-rotation hash")
	}
	writeMu.Lock()
	cbHashes := append([]string(nil), lastCallbackHashes...)
	writeMu.Unlock()
	if len(cbHashes) != 2 || cbHashes[0] != finalDesc.UFTWebTransportCertHashes[0] || cbHashes[1] != finalDesc.UFTWebTransportCertHashes[1] {
		t.Fatalf("final descriptor hashes %v do not match last OnRotate callback %v", finalDesc.UFTWebTransportCertHashes, cbHashes)
	}
}

type noopPaymentVerifier struct{}

func (noopPaymentVerifier) VerifyPayment(_ context.Context, _ string) (int, string, error) {
	return 1, "noop", nil
}

func TestWave124UFT_IssuerDiscoveryEndpointCORSAndValidation(t *testing.T) {
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	authID, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(authority): %v", err)
	}

	idSE, _ := GenerateScopedIdentity("guard_relay")
	idCH, _ := GenerateScopedIdentity("guard_relay")
	idUnpinned, _ := GenerateScopedIdentity("guard_relay")
	idMalformed, _ := GenerateScopedIdentity("guard_relay")
	idDraining, _ := GenerateScopedIdentity("guard_relay")
	idTamperedSig, _ := GenerateScopedIdentity("guard_relay")
	idBadAddr, _ := GenerateScopedIdentity("guard_relay")

	hashSE1 := testSHA256Hex("se-cert-1")
	hashSE2 := testSHA256Hex("se-cert-2")
	hashCH1 := testSHA256Hex("ch-cert-1")

	relaySE := RelayDescriptor{
		Role:                      "guard",
		Addr:                      "145.225.90.111:8444",
		Region:                    "eu-stockholm",
		Jurisdiction:              "SE",
		ASN:                       202053,
		Identity:                  idSE.Public(),
		UFTWebTransportAddr:       "145.225.90.111:8448",
		UFTQUICAddr:               "145.225.90.111:8449",
		UFTWebTransportCertHashes: []string{hashSE1, hashSE2},
	}
	if err := SignRelayDescriptor(&relaySE, idSE); err != nil {
		t.Fatalf("SignRelayDescriptor(SE): %v", err)
	}

	relayCH := RelayDescriptor{
		Role:                      "guard",
		Addr:                      "194.230.10.20:8444",
		Region:                    "eu-zurich",
		Jurisdiction:              "CH",
		ASN:                       51852,
		Identity:                  idCH.Public(),
		UFTWebTransportAddr:       "194.230.10.20:8448",
		UFTQUICAddr:               "194.230.10.20:8449",
		UFTWebTransportCertHashes: []string{hashCH1},
	}

	relayUnpinned := RelayDescriptor{
		Role:                "guard",
		Addr:                "198.51.100.10:8444",
		Jurisdiction:        "IS",
		ASN:                 44515,
		Identity:            idUnpinned.Public(),
		UFTWebTransportAddr: "198.51.100.10:8448",
		// Missing UFTWebTransportCertHashes -> MUST be skipped!
	}

	relayMalformed := RelayDescriptor{
		Role:                      "guard",
		Addr:                      "198.51.100.20:8444",
		Jurisdiction:              "DE",
		ASN:                       24940,
		Identity:                  idMalformed.Public(),
		UFTWebTransportAddr:       "198.51.100.20:8448",
		UFTWebTransportCertHashes: []string{hashCH1, "NOT-A-VALID-64-HEX-HASH"},
	}

	relayDraining := RelayDescriptor{
		Role:                      "guard",
		Addr:                      "198.51.100.30:8444",
		Jurisdiction:              "NL",
		ASN:                       60781,
		Draining:                  true,
		Identity:                  idDraining.Public(),
		UFTWebTransportAddr:       "198.51.100.30:8448",
		UFTWebTransportCertHashes: []string{testSHA256Hex("draining")},
	}

	relayTamperedSig := RelayDescriptor{
		Role:                      "guard",
		Addr:                      "198.51.100.40:8444",
		Jurisdiction:              "FI",
		ASN:                       24941,
		Identity:                  idTamperedSig.Public(),
		UFTWebTransportAddr:       "198.51.100.40:8448",
		UFTWebTransportCertHashes: []string{testSHA256Hex("tampered-before")},
	}
	if err := SignRelayDescriptor(&relayTamperedSig, idTamperedSig); err != nil {
		t.Fatalf("SignRelayDescriptor(tampered): %v", err)
	}
	// Mutate hash after relay self-signing (even if directory includes it, self-sig mismatch must skip!)
	relayTamperedSig.UFTWebTransportCertHashes = []string{testSHA256Hex("tampered-after")}

	relayBadAddr := RelayDescriptor{
		Role:                      "guard",
		Addr:                      "198.51.100.50:8444",
		Jurisdiction:              "NO",
		ASN:                       29695,
		Identity:                  idBadAddr.Public(),
		UFTWebTransportAddr:       "http://evil.example/hijack",
		UFTWebTransportCertHashes: []string{testSHA256Hex("bad-addr")},
	}

	relays := []RelayDescriptor{
		relaySE,
		relayCH,
		relayUnpinned,
		relayMalformed,
		relayDraining,
		relayTamperedSig,
		relayBadAddr,
	}

	srv, err := NewIssuerHTTPServer(issuer, authID, relays, noopPaymentVerifier{}, time.Hour)
	if err != nil {
		t.Fatalf("NewIssuerHTTPServer: %v", err)
	}

	// Attach prober with deterministic health/RTT telemetry (CH faster than SE)
	prober := NewDirectoryHealthProber(srv, relays, time.Hour, time.Second)
	prober.mu.Lock()
	prober.statuses = []RelayHealthStatus{
		{Addr: relaySE.Addr, Alive: true, LatencyMs: 22},
		{Addr: relayCH.Addr, Alive: true, LatencyMs: 11},
	}
	prober.mu.Unlock()
	srv.AttachHealthProber(prober)

	handler := srv.Handler()

	// 1. Allowed CORS origin: https://workbench.tsotchke.net
	req := httptest.NewRequest(http.MethodGet, "/v1/uft/relays", nil)
	req.Header.Set("Origin", "https://workbench.tsotchke.net")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/uft/relays status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://workbench.tsotchke.net" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want https://workbench.tsotchke.net", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q, want no-referrer", got)
	}

	var resp UFTRelaysDiscoveryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal /v1/uft/relays response: %v", err)
	}
	if !resp.OK || resp.Version != "2" || resp.Epoch != "2026-12" {
		t.Fatalf("unexpected envelope: %+v", resp)
	}
	if len(resp.Relays) != 2 {
		t.Fatalf("expected exactly 2 valid pinned relays (skipping unpinned/malformed/draining/tampered/badAddr), got %d: %+v", len(resp.Relays), resp.Relays)
	}
	// Sorted by lowest RTT: CH (11ms) before SE (22ms)
	if resp.Relays[0].Jurisdiction != "CH" || resp.Relays[0].RTTMs != 11 || !resp.Relays[0].Alive {
		t.Fatalf("expected CH (11ms) first, got %+v", resp.Relays[0])
	}
	if resp.Relays[0].WebTransportURL != "https://194.230.10.20:8448/uft/v2" {
		t.Fatalf("CH webTransportUrl = %q", resp.Relays[0].WebTransportURL)
	}
	if resp.Relays[1].Jurisdiction != "SE" || resp.Relays[1].ASN != 202053 || resp.Relays[1].RTTMs != 22 {
		t.Fatalf("expected SE (22ms, AS202053) second, got %+v", resp.Relays[1])
	}
	if resp.Relays[1].WebTransportURL != "https://145.225.90.111:8448/uft/v2" || resp.Relays[1].QUICAddr != "145.225.90.111:8449" {
		t.Fatalf("SE endpoints mismatch: %+v", resp.Relays[1])
	}
	if len(resp.Relays[1].ServerCertificateHashes) != 2 || resp.Relays[1].ServerCertificateHashes[0] != hashSE1 || resp.Relays[1].ServerCertificateHashes[1] != hashSE2 {
		t.Fatalf("SE serverCertificateHashes mismatch: %+v", resp.Relays[1].ServerCertificateHashes)
	}

	// 2. All allowlisted origins (prod + local dev) receive matching ACAO header.
	for _, allowed := range []string{
		"https://workbench.tsotchke.net",
		"https://whisper.tsotchke.net",
		"https://vpn.tsotchke.net",
		"https://tsotchke.net",
		"http://127.0.0.1:8787",
		"http://localhost:3000",
	} {
		rAllow := httptest.NewRequest(http.MethodGet, "/v1/uft/relays", nil)
		rAllow.Header.Set("Origin", allowed)
		wAllow := httptest.NewRecorder()
		handler.ServeHTTP(wAllow, rAllow)
		if wAllow.Code != http.StatusOK {
			t.Fatalf("origin %s: status=%d want 200", allowed, wAllow.Code)
		}
		if got := wAllow.Header().Get("Access-Control-Allow-Origin"); got != allowed {
			t.Fatalf("origin %s: ACAO=%q want %q", allowed, got, allowed)
		}
	}

	// 3. Evil / spoofed origins MUST NEVER receive ACAO (and OPTIONS preflight returns 403).
	for _, evil := range []string{
		"https://evil.example",
		"https://workbench.tsotchke.net.evil.example",
		"http://workbench.tsotchke.net",
		"https://evil-tsotchke.net",
		"http://127.0.0.1.evil.com:8080",
	} {
		rEvil := httptest.NewRequest(http.MethodGet, "/v1/uft/relays", nil)
		rEvil.Header.Set("Origin", evil)
		wEvil := httptest.NewRecorder()
		handler.ServeHTTP(wEvil, rEvil)
		if acao := wEvil.Header().Get("Access-Control-Allow-Origin"); acao != "" {
			t.Fatalf("evil origin %s leaked Access-Control-Allow-Origin=%q", evil, acao)
		}

		rOpt := httptest.NewRequest(http.MethodOptions, "/v1/uft/relays", nil)
		rOpt.Header.Set("Origin", evil)
		wOpt := httptest.NewRecorder()
		handler.ServeHTTP(wOpt, rOpt)
		if wOpt.Code != http.StatusForbidden {
			t.Fatalf("OPTIONS evil origin %s: status=%d want 403", evil, wOpt.Code)
		}
		if acao := wOpt.Header().Get("Access-Control-Allow-Origin"); acao != "" {
			t.Fatalf("OPTIONS evil origin %s leaked ACAO=%q", evil, acao)
		}
	}

	// 4. Tampered signed directory in memory MUST FAIL CLOSED with 503 (never serve unverified pins!).
	srv.mu.Lock()
	srv.signedDir.Payload.Relays[0].UFTWebTransportCertHashes[0] = testSHA256Hex("mitm-forged-pin")
	srv.mu.Unlock()

	rTamper := httptest.NewRequest(http.MethodGet, "/v1/uft/relays", nil)
	rTamper.Header.Set("Origin", "https://workbench.tsotchke.net")
	wTamper := httptest.NewRecorder()
	handler.ServeHTTP(wTamper, rTamper)
	if wTamper.Code != http.StatusServiceUnavailable {
		t.Fatalf("tampered directory MUST fail closed with 503, got %d (body=%s)", wTamper.Code, wTamper.Body.String())
	}
}

func TestWave124UFT_PQSignedRelayDescriptorRefreshHeartbeat(t *testing.T) {
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	authority, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(authority): %v", err)
	}
	guardID, err := GenerateScopedIdentity("guard")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(guard): %v", err)
	}
	rogueID, err := GenerateScopedIdentity("guard")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(rogue): %v", err)
	}

	// Start issuer with static pinned guard (ZERO UFT hashes initially, just like relays.mainnet.json).
	staticGuard := RelayDescriptor{
		Role:         "guard",
		Addr:         "145.225.90.111:8443",
		QuicAddr:     "145.225.90.111:8443",
		Jurisdiction: "SE",
		ASN:          202053,
		Identity:     guardID.Public(),
	}
	srv, err := NewIssuerHTTPServer(issuer, authority, []RelayDescriptor{staticGuard}, noopPaymentVerifier{}, time.Hour)
	if err != nil {
		t.Fatalf("NewIssuerHTTPServer: %v", err)
	}
	prober := NewDirectoryHealthProber(srv, []RelayDescriptor{staticGuard}, time.Hour, time.Second)
	prober.quicDial = func(ctx context.Context, addr string) error { return nil }
	prober.ProbeOnce(context.Background())
	srv.AttachHealthProber(prober)
	handler := srv.Handler()

	// 1. Before refresh: /v1/uft/relays returns empty list.
	req0 := httptest.NewRequest(http.MethodGet, "/v1/uft/relays", nil)
	w0 := httptest.NewRecorder()
	handler.ServeHTTP(w0, req0)
	var before UFTRelaysDiscoveryResponse
	if err := json.NewDecoder(w0.Body).Decode(&before); err != nil || len(before.Relays) != 0 {
		t.Fatalf("expected 0 UFT relays before heartbeat, got %+v (err=%v)", before, err)
	}

	// 2. Rogue unregistered relay MUST be rejected (HTTP 403).
	rogueDesc := RelayDescriptor{
		Role:                      "guard",
		Addr:                      "145.225.90.111:8443",
		Jurisdiction:              "SE",
		ASN:                       202053,
		Identity:                  rogueID.Public(),
		UFTWebTransportAddr:       "145.225.90.111:8448",
		UFTWebTransportCertHashes: []string{testSHA256Hex("rogue-hash")},
	}
	if err := SignRelayDescriptor(&rogueDesc, rogueID); err != nil {
		t.Fatalf("SignRelayDescriptor(rogue): %v", err)
	}
	rawRogue, _ := json.Marshal(rogueDesc)
	wRogue := httptest.NewRecorder()
	handler.ServeHTTP(wRogue, httptest.NewRequest(http.MethodPost, "/v1/relays/descriptor-refresh", strings.NewReader(string(rawRogue))))
	if wRogue.Code != http.StatusForbidden {
		t.Fatalf("rogue relay heartbeat MUST be 403, got %d (%s)", wRogue.Code, wRogue.Body.String())
	}

	// 3. Pinned guard trying to hijack another IP MUST be rejected (HTTP 403).
	badIPDesc := staticGuard
	badIPDesc.UFTWebTransportAddr = "198.51.100.99:8448"
	badIPDesc.UFTWebTransportCertHashes = []string{testSHA256Hex("hijack-ip")}
	if err := SignRelayDescriptor(&badIPDesc, guardID); err != nil {
		t.Fatalf("SignRelayDescriptor(badIP): %v", err)
	}
	rawBadIP, _ := json.Marshal(badIPDesc)
	wBadIP := httptest.NewRecorder()
	handler.ServeHTTP(wBadIP, httptest.NewRequest(http.MethodPost, "/v1/relays/descriptor-refresh", strings.NewReader(string(rawBadIP))))
	if wBadIP.Code != http.StatusForbidden {
		t.Fatalf("host IP mismatch heartbeat MUST be 403, got %d (%s)", wBadIP.Code, wBadIP.Body.String())
	}

	// 4. Legitimate pinned guard pushes PQ-signed rotating UFT hashes -> HTTP 200 & live /v1/uft/relays immediately populated!
	h1 := testSHA256Hex("se-live-hash-1")
	h2 := testSHA256Hex("se-live-hash-2")
	goodDesc := staticGuard
	goodDesc.UFTWebTransportAddr = "145.225.90.111:8448"
	goodDesc.UFTQUICAddr = "145.225.90.111:8449"
	goodDesc.UFTWebTransportCertHashes = []string{h1, h2}
	if err := SignRelayDescriptor(&goodDesc, guardID); err != nil {
		t.Fatalf("SignRelayDescriptor(good): %v", err)
	}
	rawGood, _ := json.Marshal(goodDesc)
	wGood := httptest.NewRecorder()
	handler.ServeHTTP(wGood, httptest.NewRequest(http.MethodPost, "/v1/relays/descriptor-refresh", strings.NewReader(string(rawGood))))
	if wGood.Code != http.StatusOK {
		t.Fatalf("valid guard heartbeat failed: %d (%s)", wGood.Code, wGood.Body.String())
	}

	// 5. GET /v1/uft/relays now immediately serves the live verified Stockholm WebTransport relay!
	wAfter := httptest.NewRecorder()
	handler.ServeHTTP(wAfter, httptest.NewRequest(http.MethodGet, "/v1/uft/relays", nil))
	if wAfter.Code != http.StatusOK {
		t.Fatalf("GET /v1/uft/relays after heartbeat failed: %d", wAfter.Code)
	}
	var after UFTRelaysDiscoveryResponse
	if err := json.NewDecoder(wAfter.Body).Decode(&after); err != nil {
		t.Fatalf("decode after: %v", err)
	}
	if len(after.Relays) != 1 || after.Relays[0].WebTransportURL != "https://145.225.90.111:8448/uft/v2" || len(after.Relays[0].ServerCertificateHashes) != 2 || after.Relays[0].ServerCertificateHashes[0] != h1 {
		t.Fatalf("unexpected /v1/uft/relays after heartbeat: %+v", after)
	}

	// 6. Prober re-run preserves updated UFT hashes (does not clobber them back to empty!).
	prober.ProbeOnce(context.Background())
	wPostProbe := httptest.NewRecorder()
	handler.ServeHTTP(wPostProbe, httptest.NewRequest(http.MethodGet, "/v1/uft/relays", nil))
	var postProbe UFTRelaysDiscoveryResponse
	_ = json.NewDecoder(wPostProbe.Body).Decode(&postProbe)
	if len(postProbe.Relays) != 1 || postProbe.Relays[0].ServerCertificateHashes[0] != h1 {
		t.Fatalf("ProbeOnce clobbered refreshed UFT hashes: %+v", postProbe)
	}
}
