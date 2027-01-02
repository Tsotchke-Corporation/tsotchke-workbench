package qveil

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWave132NodeURIAndRegistryPersistenceAndFederatedWhisperFanout(t *testing.T) {
	validID := strings.Repeat("ab", 32)
	validPin := strings.Repeat("cd", 32)

	// 1. Valid FormatNodeURI -> ParseNodeURI round-trip
	in := CustomServerEntry{
		Label:                "Zurich Home Relay",
		Host:                 "relay.example.org",
		Port:                 9102,
		WhisperPort:          8444,
		IdentityIDHex:        validID,
		Roles:                []string{"exit", "whisper", "drop"},
		TLSFingerprintSHA256: validPin,
		Pinned:               true,
		Enabled:              true,
	}
	uri, err := FormatNodeURI(in)
	if err != nil {
		t.Fatalf("FormatNodeURI failed: %v", err)
	}
	if !strings.HasPrefix(uri, "qveil-node://relay.example.org:9102?") {
		t.Fatalf("unexpected formatted URI: %s", uri)
	}
	parsed, err := ParseNodeURI(uri)
	if err != nil {
		t.Fatalf("ParseNodeURI failed: %v", err)
	}
	if parsed.IdentityIDHex != validID || parsed.TLSFingerprintSHA256 != validPin {
		t.Fatalf("parsed pins mismatch: got id=%s pin=%s", parsed.IdentityIDHex, parsed.TLSFingerprintSHA256)
	}
	if parsed.Host != "relay.example.org" || parsed.Port != 9102 || parsed.WhisperPort != 8444 {
		t.Fatalf("parsed endpoint mismatch: %+v", parsed)
	}
	if parsed.Label != "Zurich Home Relay" || !parsed.Pinned || !parsed.Enabled {
		t.Fatalf("parsed metadata mismatch: %+v", parsed)
	}

	// 2. Reject malformed IDs, SSRF targets, SMTP port 25, unknown roles, and CRLF/control-char injection
	invalidURIs := []string{
		"",
		"http://relay.example.org:9102?id=" + validID,
		"qveil-node://relay.example.org:9102?id=short",
		"qveil-node://relay.example.org:9102?id=" + strings.Repeat("zz", 32),
		"qveil-node://relay.example.org:25?id=" + validID,
		"qveil-node://169.254.169.254:80?id=" + validID,
		"qveil-node://127.0.0.1:9102?id=" + validID,
		"qveil-node://localhost:9102?id=" + validID,
		"qveil-node://10.0.0.5:9102?id=" + validID,
		"qveil-node://metadata.google.internal:80?id=" + validID,
		"qveil-node://relay.example.org:9102?id=" + validID + "&roles=exit,root",
		"qveil-node://relay.example.org:9102?id=" + validID + "&pin=not64hex",
		"qveil-node://relay.example.org:9102?id=" + validID + "\r\nX-Injected: 1",
		"qveil-node://relay.example.org:9102?id=" + validID + "&label=bad\nline",
		"qveil-node://user:pass@relay.example.org:9102?id=" + validID,
	}
	for _, bad := range invalidURIs {
		if _, err := ParseNodeURI(bad); err == nil {
			t.Fatalf("expected ParseNodeURI to reject %q, but succeeded", bad)
		}
	}

	// 3. Persistent CustomServerRegistry (0600 permissions + reload + role filters + removal)
	regPath := filepath.Join(t.TempDir(), "custom-servers.json")
	reg, err := OpenCustomServerRegistry(regPath)
	if err != nil {
		t.Fatalf("OpenCustomServerRegistry failed: %v", err)
	}
	added, err := reg.AddFromURI(uri)
	if err != nil {
		t.Fatalf("AddFromURI failed: %v", err)
	}
	st, err := os.Stat(regPath)
	if err != nil {
		t.Fatalf("stat registry file: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 perms on custom-servers.json, got %o", perm)
	}

	reloaded, err := OpenCustomServerRegistry(regPath)
	if err != nil {
		t.Fatalf("reload registry failed: %v", err)
	}
	if len(reloaded.List()) != 1 || len(reloaded.ActiveExitNodes()) != 1 || len(reloaded.ActiveWhisperEndpoints()) != 1 {
		t.Fatalf("reloaded registry mismatch: list=%d exits=%d whisper=%v",
			len(reloaded.List()), len(reloaded.ActiveExitNodes()), reloaded.ActiveWhisperEndpoints())
	}
	if reloaded.ActiveWhisperEndpoints()[0] != "https://relay.example.org:8444" {
		t.Fatalf("unexpected whisper endpoint: %s", reloaded.ActiveWhisperEndpoints()[0])
	}
	removed, err := reloaded.Remove(added.ID)
	if err != nil || !removed || len(reloaded.List()) != 0 {
		t.Fatalf("Remove failed: removed=%v err=%v remaining=%d", removed, err, len(reloaded.List()))
	}

	// 4. FederatedWhisperFanout failover across 2 mock dead-drop servers (one down, second succeeds!)
	downSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "offline", http.StatusServiceUnavailable)
	}))
	downURL := downSrv.URL
	downSrv.Close() // Physically offline TCP listener!

	liveDD := NewWhisperDeadDropServer(time.Hour)
	liveSrv := httptest.NewServer(liveDD.Handler())
	defer liveSrv.Close()

	parseHostPort := func(rawURL string) (string, int) {
		u, err := url.Parse(rawURL)
		if err != nil {
			t.Fatal(err)
		}
		p, err := strconv.Atoi(u.Port())
		if err != nil {
			t.Fatal(err)
		}
		return u.Hostname(), p
	}
	dHost, dPort := parseHostPort(downURL)
	lHost, lPort := parseHostPort(liveSrv.URL)

	fanReg, err := OpenCustomServerRegistry(filepath.Join(t.TempDir(), "fanout.json"))
	if err != nil {
		t.Fatal(err)
	}
	fanReg.SetAllowLoopback(true)
	if _, err := fanReg.AddEntry(CustomServerEntry{
		Label:         "Dead BYO",
		Host:          dHost,
		Port:          dPort,
		IdentityIDHex: strings.Repeat("11", 32),
		Roles:         []string{"whisper"},
		Enabled:       true,
	}); err != nil {
		t.Fatalf("add dead BYO entry: %v", err)
	}
	if _, err := fanReg.AddEntry(CustomServerEntry{
		Label:         "Healthy BYO",
		Host:          lHost,
		Port:          lPort,
		IdentityIDHex: strings.Repeat("22", 32),
		Roles:         []string{"whisper", "drop"},
		Enabled:       true,
	}); err != nil {
		t.Fatalf("add live BYO entry: %v", err)
	}

	fanout := NewFederatedWhisperFanout(fanReg, "")
	fanout.DefaultEndpoint = "" // Test strictly across the 2 BYO servers
	fanout.AllowLoopback = true
	defer fanout.Close()

	// Build a genuine 4112-byte encrypted WhisperEnvelope using real PQ ratchet session.
	alice, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := NewWhisperInitiatorSession(alice, bob.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	env, err := sess.Encrypt([]byte("federated failover hello"), false)
	if err != nil {
		t.Fatal(err)
	}
	envJSON, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	tag := WhisperMailboxTag(bob.Identity.IDHex, time.Now().UTC().Format("2006-01-02"))

	pushRes, err := fanout.PushEnvelope(context.Background(), tag, envJSON)
	if err != nil {
		t.Fatalf("FederatedWhisperFanout.PushEnvelope failed despite healthy server: %v", err)
	}
	if len(pushRes.Succeeded) != 1 || pushRes.Succeeded[0] != liveSrv.URL {
		t.Fatalf("expected push success on %s, got %+v", liveSrv.URL, pushRes)
	}
	if len(pushRes.Failed) != 1 {
		t.Fatalf("expected 1 failed endpoint recorded, got %+v", pushRes.Failed)
	}

	fetchRes, err := fanout.FetchEnvelopes(context.Background(), tag, false, "")
	if err != nil {
		t.Fatalf("FederatedWhisperFanout.FetchEnvelopes failed despite healthy server: %v", err)
	}
	if len(fetchRes.Responded) != 1 || len(fetchRes.Messages) != 1 {
		t.Fatalf("expected 1 fetched message from healthy server, got %+v", fetchRes)
	}
	if !bytes.Equal(bytes.TrimSpace(fetchRes.Messages[0].Envelope), bytes.TrimSpace(envJSON)) {
		t.Fatalf("fetched envelope mismatch")
	}
}

func TestWave132ParseActivateURIAndSilentRFC9474AutoMint(t *testing.T) {
	// 1. ParseActivateURI validation (production defaults reject loopback & unpinned custom issuers!)
	k, iss, err := ParseActivateURI("qveil://activate?k=qv-abcd-1234-efgh-5678")
	if err != nil {
		t.Fatalf("ParseActivateURI valid default failed: %v", err)
	}
	if k != "QV-ABCD-1234-EFGH-5678" || iss != DefaultSubscriptionIssuerURL {
		t.Fatalf("unexpected parsed result: key=%s issuer=%s", k, iss)
	}

	// Production default ParseActivateURI MUST reject loopback issuer URLs!
	if _, _, err := ParseActivateURI("qveil://activate?k=QV-1111-2222-3333-4444&issuer=http%3A%2F%2F127.0.0.1%3A8443"); err == nil {
		t.Fatalf("expected production ParseActivateURI to reject loopback issuer URL")
	}

	// Explicit test opt-in + pinned authority allows loopback test issuer
	testAuthHex := strings.Repeat("aa", 32)
	k2, iss2, err := ParseActivateURIWithOptions(
		"qveil://activate?k=QV-1111-2222-3333-4444&issuer=http%3A%2F%2F127.0.0.1%3A8443",
		ActivateURIOptions{AllowLoopbackIssuerForTest: true, PinnedAuthorityIDHex: testAuthHex},
	)
	if err != nil || k2 != "QV-1111-2222-3333-4444" || iss2 != "http://127.0.0.1:8443" {
		t.Fatalf("ParseActivateURIWithOptions loopback test issuer failed: k=%s iss=%s err=%v", k2, iss2, err)
	}

	badActivateURIs := []string{
		"",
		"https://vpn.tsotchke.net/activate?k=QV-ABCD-1234-EFGH-5678",
		"qveil://activate",
		"qveil://activate?k=BAD-KEY",
		"qveil://activate?k=QV-ABCD-1234-EFGH-5678&issuer=http://evil.example.com",
		"qveil://activate?k=QV-ABCD-1234-EFGH-5678&issuer=https://evil.example.com",
		"qveil://activate?k=QV-ABCD-1234-EFGH-5678&issuer=http://127.0.0.1:8443",
		"qveil://activate?k=QV-ABCD-1234-EFGH-5678&issuer=http://localhost:8443",
		"qveil://activate?k=QV-ABCD-1234-EFGH-5678&issuer=https://[::1]:8443",
		"qveil://activate?k=QV-ABCD-1234-EFGH-5678&issuer=https://169.254.169.254",
		"qveil://activate?k=QV-ABCD-1234-EFGH-5678&issuer=https://10.0.0.1",
		"qveil://activate?k=QV-ABCD-1234-EFGH-5678\r\nInject: 1",
		"qveil://activate/extra?k=QV-ABCD-1234-EFGH-5678",
	}
	for _, bad := range badActivateURIs {
		if _, _, err := ParseActivateURI(bad); err == nil {
			t.Fatalf("expected ParseActivateURI to reject %q", bad)
		}
	}

	// 2. Real RFC 9474 blinding -> POST /v1/subscriptions/auto-mint -> unblinding -> DurableVoucherWallet
	// Tests distinct tier-specific RSA keys strictly inside cryptographically signed DirectoryPayload.TierRSAPubDER!
	epoch := "2027-01"
	tierEpoch := epoch + ":pro"
	authority, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	defaultVI, err := NewVoucherIssuer(epoch, 2048)
	if err != nil {
		t.Fatal(err)
	}
	vi, err := NewVoucherIssuer(tierEpoch, 2048)
	if err != nil {
		t.Fatal(err)
	}
	defaultRSAPubDER, err := EncodeRSAPublicKeyDER(defaultVI.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	proRSAPubDER, err := EncodeRSAPublicKeyDER(vi.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	signedDir, err := SignDirectory(DirectoryPayload{
		Version:         "1.6.9",
		Epoch:           epoch,
		IssuedAtUnix:    time.Now().Unix() - 10,
		ExpiresAtUnix:   time.Now().Unix() + 3600,
		IssuerRSAPubDER: defaultRSAPubDER,
		TierRSAPubDER: map[string]string{
			tierEpoch: proRSAPubDER,
		},
	}, authority)
	if err != nil {
		t.Fatal(err)
	}

	expectedKey := "QV-PRO1-2345-ABCD-6789"
	var mintCalls atomic.Int32
	mockIssuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(signedDir)
		case "/v1/subscriptions/auto-mint":
			mintCalls.Add(1)
			var req struct {
				AccessKey       string   `json:"accessKey"`
				BlindedMessages []string `json:"blindedMessages"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			if req.AccessKey != expectedKey {
				http.Error(w, "invalid access key", http.StatusUnauthorized)
				return
			}
			sigs := make([]string, 0, len(req.BlindedMessages))
			for _, bmB64 := range req.BlindedMessages {
				bm, err := base64.StdEncoding.DecodeString(bmB64)
				if err != nil {
					http.Error(w, "bad b64", http.StatusBadRequest)
					return
				}
				sig, err := vi.BlindSign(bm)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				sigs = append(sigs, base64.StdEncoding.EncodeToString(sig))
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"epoch":             tierEpoch,
				"tier":              "pro",
				"blindedSignatures": sigs,
				"remainingPasses":   100 - len(sigs),
				"activeUntil":       "2027-02-01T00:00:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockIssuer.Close()

	tmpDir := t.TempDir()
	wal, err := OpenDurableVoucherWallet(filepath.Join(tmpDir, "wallet.vault"), "test-passphrase-123")
	if err != nil {
		t.Fatal(err)
	}
	subPath := filepath.Join(tmpDir, "subscription.json")
	sc := NewSubscriptionClient(subPath, wal)
	sc.AllowLoopbackIssuerForTest = true
	sc.SetPinnedAuthority(authority.IDHex)

	if err := sc.SaveAccessKey(expectedKey, mockIssuer.URL); err != nil {
		t.Fatalf("SaveAccessKey failed: %v", err)
	}
	// Verify strict 0600 file permissions on subscription state.
	if fi, err := os.Stat(subPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms on subscription.json, got err=%v mode=%v", err, fi)
	}

	minted, err := sc.EnsureWalletReplenished(context.Background(), 10, 15)
	if err != nil {
		t.Fatalf("EnsureWalletReplenished failed: %v", err)
	}
	if minted != 15 || wal.AvailableCount() != 15 {
		t.Fatalf("expected 15 minted vouchers in wallet, got minted=%d avail=%d", minted, wal.AvailableCount())
	}

	// Verify real unlinkable RFC 9474 verification on the unblinded voucher!
	vv, err := NewVoucherVerifier(tierEpoch, vi.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	vouchers := wal.AvailableVouchers()
	if err := vv.Redeem(vouchers[0]); err != nil {
		t.Fatalf("unblinded subscription voucher failed RFC 9474 verification: %v", err)
	}
	// Double-spend MUST fail!
	if err := vv.Redeem(vouchers[0]); err == nil {
		t.Fatalf("expected double-spend rejection for redeemed subscription voucher")
	}

	// Subsequent EnsureWalletReplenished when balance (15) >= minBalance (10) MUST be a silent no-op!
	mintedAgain, err := sc.EnsureWalletReplenished(context.Background(), 10, 15)
	if err != nil || mintedAgain != 0 || mintCalls.Load() != 1 {
		t.Fatalf("expected silent no-op when wallet >= minBalance, got minted=%d calls=%d err=%v", mintedAgain, mintCalls.Load(), err)
	}

	status := sc.Status()
	if !status.Configured || status.Tier != "pro" || status.ActiveUntil != "2027-02-01T00:00:00Z" || status.WalletBalance != 15 {
		t.Fatalf("unexpected subscription status: %+v", status)
	}
}

func TestWave132DesktopControllerActivateSubscriptionAndCustomServerEndpoints(t *testing.T) {
	authority, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	tierEpoch := "2027-01:sovereign"
	vi, err := NewVoucherIssuer(tierEpoch, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPubDER, err := EncodeRSAPublicKeyDER(vi.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	signedDir, err := SignDirectory(DirectoryPayload{
		Version:         "1.6.9",
		Epoch:           "2027-01",
		IssuedAtUnix:    time.Now().Unix() - 10,
		ExpiresAtUnix:   time.Now().Unix() + 3600,
		IssuerRSAPubDER: rsaPubDER,
	}, authority)
	if err != nil {
		t.Fatal(err)
	}
	const testKey = "QV-SOV1-ABCD-2345-EFGH"
	mockIssuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(signedDir)
		case "/v1/subscriptions/auto-mint":
			var req struct {
				AccessKey       string   `json:"accessKey"`
				BlindedMessages []string `json:"blindedMessages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.AccessKey != testKey {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			sigs := make([]string, 0, len(req.BlindedMessages))
			for _, bmB64 := range req.BlindedMessages {
				bm, _ := base64.StdEncoding.DecodeString(bmB64)
				sig, _ := vi.BlindSign(bm)
				sigs = append(sigs, base64.StdEncoding.EncodeToString(sig))
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"epoch":             tierEpoch,
				"tier":              "sovereign",
				"blindedSignatures": sigs,
				"remainingPasses":   250,
				"activeUntil":       "2027-12-31T00:00:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockIssuer.Close()

	tmpDir := t.TempDir()
	wal, err := OpenDurableVoucherWallet(filepath.Join(tmpDir, "wallet.vault"), "desktop-pass-1234")
	if err != nil {
		t.Fatal(err)
	}
	sc := NewSubscriptionClient(filepath.Join(tmpDir, "subscription.json"), wal)
	sc.AllowLoopbackIssuerForTest = true
	sc.SetPinnedAuthority(authority.IDHex)
	reg, err := OpenCustomServerRegistry(filepath.Join(tmpDir, "custom-servers.json"))
	if err != nil {
		t.Fatal(err)
	}

	dc := NewDesktopController()
	dc.AttachWallet(wal)
	dc.AttachSubscriptionClient(sc)
	dc.AttachCustomServerRegistry(reg)
	h := dc.Handler()

	// 1. Auth enforcement: missing token MUST return 403 on all new endpoints
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/activate"},
		{http.MethodGet, "/api/subscription"},
		{http.MethodGet, "/api/custom-servers"},
		{http.MethodPost, "/api/custom-servers"},
		{http.MethodDelete, "/api/custom-servers"},
	} {
		req := httptest.NewRequest(tc.method, "http://127.0.0.1:9099"+tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s without token: got %d want 403", tc.method, tc.path, rec.Code)
		}
	}

	// 2. POST /api/activate via qveil://activate?k=... URI
	activateURI := "qveil://activate?k=" + testKey + "&issuer=" + url.QueryEscape(mockIssuer.URL)
	actBody, _ := json.Marshal(map[string]string{"uri": activateURI})
	actReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9099/api/activate", bytes.NewReader(actBody))
	actReq.Header.Set("Content-Type", "application/json")
	actReq.Header.Set("X-QVeil-Token", dc.AuthToken())
	actRec := httptest.NewRecorder()
	h.ServeHTTP(actRec, actReq)
	if actRec.Code != http.StatusOK {
		t.Fatalf("POST /api/activate failed (%d): %s", actRec.Code, actRec.Body.String())
	}
	if strings.Contains(actRec.Body.String(), testKey) {
		t.Fatalf("POST /api/activate leaked raw access key in response")
	}
	var actOut map[string]any
	if err := json.Unmarshal(actRec.Body.Bytes(), &actOut); err != nil {
		t.Fatal(err)
	}
	if actOut["tier"] != "sovereign" || int(actOut["minted"].(float64)) != 15 || int(actOut["walletBalance"].(float64)) != 15 {
		t.Fatalf("unexpected /api/activate payload: %+v", actOut)
	}

	// 3. GET /api/subscription with Bearer auth MUST return metadata and NEVER leak raw Access Key
	subReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9099/api/subscription", nil)
	subReq.Header.Set("Authorization", "Bearer "+dc.AuthToken())
	subRec := httptest.NewRecorder()
	h.ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusOK {
		t.Fatalf("GET /api/subscription failed (%d): %s", subRec.Code, subRec.Body.String())
	}
	if strings.Contains(subRec.Body.String(), testKey) || strings.Contains(subRec.Body.String(), "QV-") {
		t.Fatalf("GET /api/subscription leaked raw access key: %s", subRec.Body.String())
	}
	var subOut SubscriptionStatus
	if err := json.Unmarshal(subRec.Body.Bytes(), &subOut); err != nil {
		t.Fatal(err)
	}
	if !subOut.Configured || subOut.Tier != "sovereign" || subOut.WalletBalance != 15 {
		t.Fatalf("unexpected GET /api/subscription output: %+v", subOut)
	}

	// 4. POST /api/custom-servers -> GET /api/custom-servers -> DELETE /api/custom-servers
	nodeURI := "qveil-node://byo.example.net:9102?id=" + strings.Repeat("ef", 32) + "&roles=exit,whisper&label=HomeNode"
	addBody, _ := json.Marshal(map[string]string{"uri": nodeURI})
	addReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9099/api/custom-servers", bytes.NewReader(addBody))
	addReq.Header.Set("Content-Type", "application/json")
	addReq.Header.Set("X-QVeil-Token", dc.AuthToken())
	addRec := httptest.NewRecorder()
	h.ServeHTTP(addRec, addReq)
	if addRec.Code != http.StatusOK {
		t.Fatalf("POST /api/custom-servers failed (%d): %s", addRec.Code, addRec.Body.String())
	}
	var addOut struct {
		OK     bool              `json:"ok"`
		Server CustomServerEntry `json:"server"`
	}
	if err := json.Unmarshal(addRec.Body.Bytes(), &addOut); err != nil || !addOut.OK || addOut.Server.ID == "" {
		t.Fatalf("unexpected POST /api/custom-servers output: %s", addRec.Body.String())
	}

	// SSRF URI MUST be rejected with 400
	ssrfBody, _ := json.Marshal(map[string]string{"uri": "qveil-node://169.254.169.254:80?id=" + strings.Repeat("ef", 32)})
	ssrfReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9099/api/custom-servers", bytes.NewReader(ssrfBody))
	ssrfReq.Header.Set("Content-Type", "application/json")
	ssrfReq.Header.Set("X-QVeil-Token", dc.AuthToken())
	ssrfRec := httptest.NewRecorder()
	h.ServeHTTP(ssrfRec, ssrfReq)
	if ssrfRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF custom-server URI, got %d", ssrfRec.Code)
	}

	// GET list
	listReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9099/api/custom-servers", nil)
	listReq.Header.Set("X-QVeil-Token", dc.AuthToken())
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), "byo.example.net") {
		t.Fatalf("GET /api/custom-servers failed (%d): %s", listRec.Code, listRec.Body.String())
	}

	// DELETE server
	delBody, _ := json.Marshal(map[string]string{"id": addOut.Server.ID})
	delReq := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:9099/api/custom-servers", bytes.NewReader(delBody))
	delReq.Header.Set("Content-Type", "application/json")
	delReq.Header.Set("X-QVeil-Token", dc.AuthToken())
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK || !strings.Contains(delRec.Body.String(), `"removed":true`) {
		t.Fatalf("DELETE /api/custom-servers failed (%d): %s", delRec.Code, delRec.Body.String())
	}
}

// ============================================================================
// WAVE 133 ADVERSARIAL SECURITY REGRESSION TESTS (C6, H7, H8, M4)
// ============================================================================

func TestWave132SubscriptionClientC6SignedTierKeysOnly(t *testing.T) {
	epoch := "2027-01"
	tierEpoch := epoch + ":pro"
	authority, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	wrongAuthority, err := GenerateScopedIdentity("wrong_authority")
	if err != nil {
		t.Fatal(err)
	}
	baseVI, err := NewVoucherIssuer(epoch, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rogueVI, err := NewVoucherIssuer(tierEpoch, 2048)
	if err != nil {
		t.Fatal(err)
	}
	basePubDER, err := EncodeRSAPublicKeyDER(baseVI.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	roguePubDER, err := EncodeRSAPublicKeyDER(rogueVI.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	// Legit directory signs ONLY basePubDER (NO TierRSAPubDER inside signed payload!).
	// A MITM / tampered HTTP body injects roguePubDER into unsigned top-level JSON fields
	// (tierVoucherPubDer, tierRsaPubDer, tierVoucherPubKeys) outside `payload`!
	signedDir, err := SignDirectory(DirectoryPayload{
		Version:         "1.6.9",
		Epoch:           epoch,
		IssuedAtUnix:    time.Now().Unix() - 10,
		ExpiresAtUnix:   time.Now().Unix() + 3600,
		IssuerRSAPubDER: basePubDER,
	}, authority)
	if err != nil {
		t.Fatal(err)
	}

	mockRogueTopLevel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(struct {
				*SignedDirectory
				TierVoucherPubDER  map[string]string `json:"tierVoucherPubDer,omitempty"`
				TierRSAPubDER      map[string]string `json:"tierRsaPubDer,omitempty"`
				TierVoucherPubKeys map[string]string `json:"tierVoucherPubKeys,omitempty"`
			}{
				SignedDirectory: signedDir,
				TierVoucherPubDER: map[string]string{
					tierEpoch: roguePubDER,
				},
				TierRSAPubDER: map[string]string{
					"pro": roguePubDER,
				},
				TierVoucherPubKeys: map[string]string{
					tierEpoch: roguePubDER,
				},
			})
		case "/v1/subscriptions/auto-mint":
			// Rogue server attempts to blind-sign under the unsigned rogue key!
			var req struct {
				BlindedMessages []string `json:"blindedMessages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			sigs := make([]string, 0, len(req.BlindedMessages))
			for _, bmB64 := range req.BlindedMessages {
				bm, _ := base64.StdEncoding.DecodeString(bmB64)
				sig, _ := rogueVI.BlindSign(bm)
				sigs = append(sigs, base64.StdEncoding.EncodeToString(sig))
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"epoch":             tierEpoch,
				"tier":              "pro",
				"blindedSignatures": sigs,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockRogueTopLevel.Close()

	tmpDir := t.TempDir()
	wal, err := OpenDurableVoucherWallet(filepath.Join(tmpDir, "wallet.vault"), "c6-test-pass-123")
	if err != nil {
		t.Fatal(err)
	}
	sc := NewSubscriptionClient(filepath.Join(tmpDir, "sub.json"), wal)
	sc.AllowLoopbackIssuerForTest = true
	sc.SetPinnedAuthority(authority.IDHex)

	// 1. fetchDirectoryRSAKeys MUST ignore all unsigned top-level tier keys!
	keys, err := sc.fetchDirectoryRSAKeys(context.Background(), mockRogueTopLevel.URL)
	if err != nil {
		t.Fatalf("fetchDirectoryRSAKeys failed: %v", err)
	}
	if len(keys.tierKeys) != 0 {
		t.Fatalf("C6 VIOLATION: unsigned top-level tier keys were trusted: %+v", keys.tierKeys)
	}

	// 2. VerifyAndActivate MUST FAIL when server signs under the unsigned rogue key!
	if _, err := sc.VerifyAndActivate(context.Background(), "QV-TEST-1111-2222-3333", mockRogueTopLevel.URL, 10, 5); err == nil {
		t.Fatalf("C6 VIOLATION: accepted vouchers signed by unsigned top-level rogue tier RSA key")
	}
	if sc.HasAccessKey() || wal.AvailableCount() != 0 {
		t.Fatalf("expected zero persisted key and zero vouchers after failed C6 verification")
	}

	// 3. Wrong pinned authority MUST fail closed in VerifyDirectory BEFORE reading any keys!
	sc.SetPinnedAuthority(wrongAuthority.IDHex)
	if _, err := sc.fetchDirectoryRSAKeys(context.Background(), mockRogueTopLevel.URL); err == nil {
		t.Fatalf("C6 VIOLATION: directory signed by unpinned authority was accepted")
	}
}

func TestWave132SubscriptionClientH8VerifyBeforeSaveAndAntiSSRF(t *testing.T) {
	// 1. Production anti-SSRF and custom-issuer pinning enforcement
	blockedProdIssuers := []string{
		"http://127.0.0.1:8443",
		"https://127.0.0.1:8443",
		"http://localhost:8443",
		"https://[::1]:8443",
		"https://[::ffff:127.0.0.1]:8443",
		"https://[::ffff:169.254.169.254]",
		"https://169.254.169.254",
		"https://metadata.google.internal",
		"https://10.0.0.1",
		"https://172.16.0.1",
		"https://192.168.1.1",
		"https://100.64.0.1",
		"https://custom-unpinned.example.com",
		"http://vpn.tsotchke.net",
	}
	for _, iss := range blockedProdIssuers {
		if _, err := validateIssuerURL(iss, ActivateURIOptions{}); err == nil {
			t.Fatalf("H8 VIOLATION: production validateIssuerURL accepted %q", iss)
		}
		uri := "qveil://activate?k=QV-AAAA-BBBB-CCCC-DDDD&issuer=" + url.QueryEscape(iss)
		if _, _, err := ParseActivateURI(uri); err == nil {
			t.Fatalf("H8 VIOLATION: production ParseActivateURI accepted %q", uri)
		}
	}

	// Even with AllowLoopbackIssuerForTest=true, IPv4-mapped IPv6 and unpinned custom issuers MUST be rejected!
	if _, err := validateIssuerURL("https://[::ffff:127.0.0.1]:8443", ActivateURIOptions{
		AllowLoopbackIssuerForTest: true,
		PinnedAuthorityIDHex:       strings.Repeat("11", 32),
	}); err == nil {
		t.Fatalf("H8 VIOLATION: IPv4-mapped IPv6 accepted in test mode")
	}
	if _, err := validateIssuerURL("http://127.0.0.1:8443", ActivateURIOptions{
		AllowLoopbackIssuerForTest: true,
		PinnedAuthorityIDHex:       "",
	}); err == nil {
		t.Fatalf("H8 VIOLATION: custom loopback issuer accepted without pinnedAuthorityIDHex")
	}

	// 2. VerifyAndActivate MUST preserve an existing real paid QV-... key when a forged/bad QR key fails!
	authority, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	tierEpoch := "2027-01:pro"
	vi, err := NewVoucherIssuer(tierEpoch, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := EncodeRSAPublicKeyDER(vi.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	signedDir, err := SignDirectory(DirectoryPayload{
		Version:         "1.6.9",
		Epoch:           "2027-01",
		IssuedAtUnix:    time.Now().Unix() - 10,
		ExpiresAtUnix:   time.Now().Unix() + 3600,
		IssuerRSAPubDER: pubDER,
		TierRSAPubDER:   map[string]string{tierEpoch: pubDER},
	}, authority)
	if err != nil {
		t.Fatal(err)
	}

	const realPaidKey = "QV-REAL-PAID-KEY1-9999"
	const forgedBadKey = "QV-FAKE-BAD1-KEY2-0000"
	mockIssuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(signedDir)
		case "/v1/subscriptions/auto-mint":
			var req struct {
				AccessKey       string   `json:"accessKey"`
				BlindedMessages []string `json:"blindedMessages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.AccessKey != realPaidKey {
				http.Error(w, "invalid access key", http.StatusUnauthorized)
				return
			}
			sigs := make([]string, 0, len(req.BlindedMessages))
			for _, bmB64 := range req.BlindedMessages {
				bm, _ := base64.StdEncoding.DecodeString(bmB64)
				sig, _ := vi.BlindSign(bm)
				sigs = append(sigs, base64.StdEncoding.EncodeToString(sig))
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"epoch":             tierEpoch,
				"tier":              "pro",
				"blindedSignatures": sigs,
				"remainingPasses":   85,
				"activeUntil":       "2027-06-01T00:00:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockIssuer.Close()

	tmpDir := t.TempDir()
	subPath := filepath.Join(tmpDir, "subscription.json")
	wal, err := OpenDurableVoucherWallet(filepath.Join(tmpDir, "wallet.vault"), "h8-pass-12345")
	if err != nil {
		t.Fatal(err)
	}
	sc := NewSubscriptionClient(subPath, wal)
	sc.AllowLoopbackIssuerForTest = true
	sc.SetPinnedAuthority(authority.IDHex)

	// Activate genuine paid key first
	res, err := sc.VerifyAndActivate(context.Background(), realPaidKey, mockIssuer.URL, 10, 15)
	if err != nil {
		t.Fatalf("VerifyAndActivate(realPaidKey) failed: %v", err)
	}
	if res.MintedCount != 15 || wal.AvailableCount() != 15 {
		t.Fatalf("expected 15 minted vouchers, got %+v", res)
	}

	// Now attempt to activate a forged QR key — MUST FAIL and preserve realPaidKey on disk & in RAM!
	if _, err := sc.VerifyAndActivate(context.Background(), forgedBadKey, mockIssuer.URL, 10, 15); err == nil {
		t.Fatalf("H8 VIOLATION: forgedBadKey unexpectedly passed VerifyAndActivate")
	}
	gotKey, gotIssuer, err := sc.LoadAccessKey()
	if err != nil || gotKey != realPaidKey || gotIssuer != mockIssuer.URL {
		t.Fatalf("H8 VIOLATION: existing paid key clobbered in memory: key=%q issuer=%q err=%v", gotKey, gotIssuer, err)
	}
	// Reload from disk to prove on-disk file was NEVER overwritten!
	reloaded := NewSubscriptionClient(subPath, wal)
	diskKey, _, err := reloaded.LoadAccessKey()
	if err != nil || diskKey != realPaidKey {
		t.Fatalf("H8 VIOLATION: existing paid key clobbered on disk: key=%q err=%v", diskKey, err)
	}
}

func TestWave132DesktopActivateH8RejectsLoopbackAndPreservesPaidKey(t *testing.T) {
	authority, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	tierEpoch := "2027-01:sovereign"
	vi, err := NewVoucherIssuer(tierEpoch, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := EncodeRSAPublicKeyDER(vi.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	signedDir, err := SignDirectory(DirectoryPayload{
		Version:         "1.6.9",
		Epoch:           "2027-01",
		IssuedAtUnix:    time.Now().Unix() - 10,
		ExpiresAtUnix:   time.Now().Unix() + 3600,
		IssuerRSAPubDER: pubDER,
		TierRSAPubDER:   map[string]string{tierEpoch: pubDER},
	}, authority)
	if err != nil {
		t.Fatal(err)
	}
	const paidKey = "QV-KEEP-PAID-1234-5678"
	mockIssuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(signedDir)
		case "/v1/subscriptions/auto-mint":
			var req struct {
				AccessKey       string   `json:"accessKey"`
				BlindedMessages []string `json:"blindedMessages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.AccessKey != paidKey {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			sigs := make([]string, 0, len(req.BlindedMessages))
			for _, bmB64 := range req.BlindedMessages {
				bm, _ := base64.StdEncoding.DecodeString(bmB64)
				sig, _ := vi.BlindSign(bm)
				sigs = append(sigs, base64.StdEncoding.EncodeToString(sig))
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"epoch":             tierEpoch,
				"tier":              "sovereign",
				"blindedSignatures": sigs,
				"remainingPasses":   200,
				"activeUntil":       "2027-12-31T00:00:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockIssuer.Close()

	tmpDir := t.TempDir()
	wal, err := OpenDurableVoucherWallet(filepath.Join(tmpDir, "wallet.vault"), "h8-desktop-pass")
	if err != nil {
		t.Fatal(err)
	}
	subPath := filepath.Join(tmpDir, "subscription.json")
	sc := NewSubscriptionClient(subPath, wal)
	sc.SetPinnedAuthority(authority.IDHex) // Note: AllowLoopbackIssuerForTest is FALSE by default!

	dc := NewDesktopController()
	dc.AttachWallet(wal)
	dc.AttachSubscriptionClient(sc)
	h := dc.Handler()

	// 1. Default production DesktopController MUST reject loopback issuerUrl with 400!
	loopBody, _ := json.Marshal(map[string]string{
		"uri": "qveil://activate?k=" + paidKey + "&issuer=" + url.QueryEscape(mockIssuer.URL),
	})
	req1 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9099/api/activate", bytes.NewReader(loopBody))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("X-QVeil-Token", dc.AuthToken())
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusBadRequest {
		t.Fatalf("H8 VIOLATION: expected 400 on loopback issuer without test opt-in, got %d: %s", rec1.Code, rec1.Body.String())
	}

	// 2. Enable loopback test opt-in, activate genuine paid key, then submit forged key -> MUST preserve paid key!
	sc.SetAllowLoopbackIssuerForTest(true)
	req2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9099/api/activate", bytes.NewReader(loopBody))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-QVeil-Token", dc.AuthToken())
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 on genuine paid key activation, got %d: %s", rec2.Code, rec2.Body.String())
	}

	badBody, _ := json.Marshal(map[string]string{
		"accessKey": "QV-EVIL-0000-0000-0000",
		"issuerUrl": mockIssuer.URL,
	})
	req3 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9099/api/activate", bytes.NewReader(badBody))
	req3.Header.Set("Content-Type", "application/json")
	req3.Header.Set("X-QVeil-Token", dc.AuthToken())
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on forged activation key, got %d: %s", rec3.Code, rec3.Body.String())
	}
	gotKey, _, err := sc.LoadAccessKey()
	if err != nil || gotKey != paidKey {
		t.Fatalf("H8 VIOLATION: POST /api/activate overwrote existing paid key: got %q err=%v", gotKey, err)
	}
}

func TestWave132BYOM4DNSPinnedTransportAndNoLeak(t *testing.T) {
	// 1. DNS rebinding / private resolved IP defense:
	//    DNS lookup runs ONCE inside DialContext, checks ALL resolved IPs, and rejects private/metadata IPs!
	var dnsLookups atomic.Int32
	rebindReg, err := OpenCustomServerRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rebindReg.AddEntry(CustomServerEntry{
		Label:         "Rebind Target",
		Host:          "rebind.example.org",
		Port:          8444,
		IdentityIDHex: strings.Repeat("33", 32),
		Roles:         []string{"whisper"},
		Enabled:       true,
	}); err != nil {
		t.Fatal(err)
	}
	fanout := NewFederatedWhisperFanout(rebindReg, "")
	fanout.DefaultEndpoint = ""
	fanout.AllowLoopback = false
	defer fanout.Close()
	fanout.lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		dnsLookups.Add(1)
		// Simulate dual-A DNS rebinding returning one public IP AND one cloud-metadata IP!
		return []net.IPAddr{
			{IP: net.ParseIP("93.184.216.34")},
			{IP: net.ParseIP("169.254.169.254")},
		}, nil
	}

	tag := strings.Repeat("ab", 32)
	pushRes, err := fanout.PushEnvelope(context.Background(), tag, []byte(`{"ciphertext":"deadbeef"}`))
	if err == nil {
		t.Fatalf("M4 VIOLATION: expected DNS-resolved metadata IP to fail closed")
	}
	if dnsLookups.Load() != 1 {
		t.Fatalf("M4 VIOLATION: expected single DNS lookup inside DialContext (no pre-check TOCTOU), got %d", dnsLookups.Load())
	}
	if !strings.Contains(pushRes.Failed["https://rebind.example.org:8444"], "blocked resolved IP 169.254.169.254") {
		t.Fatalf("unexpected failure reason: %+v", pushRes.Failed)
	}

	// 2. Real TLS 1.3 leaf-pinned server with SNI + cached per-target transport reuse + Close()!
	dd := NewWhisperDeadDropServer(time.Hour)
	var observedSNI atomic.Value
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && r.TLS.ServerName != "" {
			observedSNI.Store(r.TLS.ServerName)
		}
		dd.Handler().ServeHTTP(w, r)
	}))
	defer tlsSrv.Close()

	leafSum := sha256.Sum256(tlsSrv.Certificate().Raw)
	leafPinHex := hex.EncodeToString(leafSum[:])
	u, err := url.Parse(tlsSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	tlsPort, _ := strconv.Atoi(u.Port())

	pinnedReg, err := OpenCustomServerRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pinnedReg.AddEntry(CustomServerEntry{
		Label:                "Pinned TLS BYO",
		Host:                 "pinned-byo.example.org",
		Port:                 tlsPort,
		IdentityIDHex:        strings.Repeat("44", 32),
		Roles:                []string{"whisper"},
		TLSFingerprintSHA256: leafPinHex,
		Enabled:              true,
	}); err != nil {
		t.Fatal(err)
	}

	pinnedFanout := NewFederatedWhisperFanout(pinnedReg, "")
	pinnedFanout.DefaultEndpoint = ""
	pinnedFanout.AllowLoopback = true
	var pinnedLookups atomic.Int32
	pinnedFanout.lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		pinnedLookups.Add(1)
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}

	alice, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := NewWhisperInitiatorSession(alice, bob.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	env, err := sess.Encrypt([]byte("dns-pinned tls13 sni hello"), false)
	if err != nil {
		t.Fatal(err)
	}
	envJSON, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}

	res1, err := pinnedFanout.PushEnvelope(context.Background(), tag, envJSON)
	if err != nil || len(res1.Succeeded) != 1 {
		t.Fatalf("pinned TLS PushEnvelope #1 failed: res=%+v err=%v", res1, err)
	}
	if gotSNI, _ := observedSNI.Load().(string); gotSNI != "pinned-byo.example.org" {
		t.Fatalf("M4 VIOLATION: expected TLS SNI ServerName=pinned-byo.example.org, got %q", gotSNI)
	}
	// Second call MUST reuse the exact same cached *http.Transport (no transport leak!)
	res2, err := pinnedFanout.FetchEnvelopes(context.Background(), tag, false, "")
	if err != nil || len(res2.Messages) != 1 {
		t.Fatalf("pinned TLS FetchEnvelopes #2 failed: res=%+v err=%v", res2, err)
	}
	pinnedFanout.clientMu.Lock()
	transportCount := len(pinnedFanout.transports)
	pinnedFanout.clientMu.Unlock()
	if transportCount != 1 {
		t.Fatalf("M4 VIOLATION: expected 1 cached transport reused across requests, got %d", transportCount)
	}
	pinnedFanout.Close()
	pinnedFanout.clientMu.Lock()
	afterClose := len(pinnedFanout.transports)
	pinnedFanout.clientMu.Unlock()
	if afterClose != 0 {
		t.Fatalf("expected Close() to clear cached transports, remaining=%d", afterClose)
	}
}

func TestWave132BYOH7BondedAndPersonalGuardAuthEnforcement(t *testing.T) {
	// 1. StartGuardWithMultiEpochVerifier MUST fail closed if both verifiers are nil!
	if g, err := StartGuardWithMultiEpochVerifier("127.0.0.1:0", false, nil, nil, nil); err == nil {
		_ = g.Close()
		t.Fatalf("H7 VIOLATION: StartGuardWithMultiEpochVerifier allowed nil verifiers (open relay!)")
	}

	// 2. Bonded mode: BuildMultiEpochVerifierFromDirectory loads ONLY signed TierRSAPubDER + base key
	//    and enforces auth BEFORE accepting any Guard traffic!
	authority, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	epoch := "2027-01"
	proEpoch := epoch + ":pro"
	baseVI, err := NewVoucherIssuer(epoch, 2048)
	if err != nil {
		t.Fatal(err)
	}
	proVI, err := NewVoucherIssuer(proEpoch, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rogueVI, err := NewVoucherIssuer(proEpoch, 2048)
	if err != nil {
		t.Fatal(err)
	}
	baseDER, _ := EncodeRSAPublicKeyDER(baseVI.PublicKey())
	proDER, _ := EncodeRSAPublicKeyDER(proVI.PublicKey())
	rogueDER, _ := EncodeRSAPublicKeyDER(rogueVI.PublicKey())

	signedDir, err := SignDirectory(DirectoryPayload{
		Version:         "1.6.9",
		Epoch:           epoch,
		IssuedAtUnix:    time.Now().Unix() - 10,
		ExpiresAtUnix:   time.Now().Unix() + 3600,
		IssuerRSAPubDER: baseDER,
		TierRSAPubDER:   map[string]string{proEpoch: proDER},
	}, authority)
	if err != nil {
		t.Fatal(err)
	}

	// Directory server injects an unsigned rogue key at top-level JSON alongside the signed directory.
	dirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			*SignedDirectory
			TierRSAPubDER map[string]string `json:"tierRsaPubDer,omitempty"`
		}{
			SignedDirectory: signedDir,
			TierRSAPubDER:   map[string]string{proEpoch: rogueDER},
		})
	}))
	defer dirSrv.Close()

	// Wrong authority MUST fail closed!
	if _, _, _, err := FetchAndBuildMultiEpochVerifier(context.Background(), dirSrv.Client(), dirSrv.URL, strings.Repeat("ff", 32)); err == nil {
		t.Fatalf("H7 VIOLATION: FetchAndBuildMultiEpochVerifier accepted wrong authority ID")
	}

	// Correct authority loads signed base + pro tier keys cleanly!
	_, mev, baseVV, err := FetchAndBuildMultiEpochVerifier(context.Background(), dirSrv.Client(), dirSrv.URL, authority.IDHex)
	if err != nil {
		t.Fatalf("FetchAndBuildMultiEpochVerifier failed: %v", err)
	}

	bondedGuard, err := StartGuardWithMultiEpochVerifier("127.0.0.1:0", false, baseVV, mev, nil)
	if err != nil {
		t.Fatalf("StartGuardWithMultiEpochVerifier failed: %v", err)
	}
	defer bondedGuard.Close()

	mintVoucher := func(vi *VoucherIssuer) *AccessVoucher {
		bm, pend, err := NewBlindedVoucherRequest(vi.Epoch, vi.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		sig, err := vi.BlindSign(bm)
		if err != nil {
			t.Fatal(err)
		}
		v, err := pend.Finalize(sig)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	// 2a. Unauthenticated client trying MsgGuardDialExit directly MUST be rejected (NOT an open relay!)
	clientID, _ := GenerateScopedIdentity("client_test")
	c1, err := net.DialTimeout("tcp", bondedGuard.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := HandshakeInitiator(c1, clientID, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = s1.SendFrame(MsgGuardDialExit, 0, []byte("127.0.0.1:9999"))
	mt1, _, _, _, err := s1.RecvFrame()
	_ = s1.Close()
	if err != nil || mt1 != MsgVoucherRejected {
		t.Fatalf("H7 VIOLATION: unauthenticated client on bonded guard was not rejected: mt=%v err=%v", mt1, err)
	}

	// 2b. Voucher signed by unsigned top-level rogue key MUST be rejected!
	rogueV := mintVoucher(rogueVI)
	rogueJSON, _ := json.Marshal(rogueV)
	c2, err := net.DialTimeout("tcp", bondedGuard.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := HandshakeInitiator(c2, clientID, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = s2.SendFrame(MsgVoucherPresent, 0, rogueJSON)
	mt2, _, _, _, err := s2.RecvFrame()
	_ = s2.Close()
	if err != nil || mt2 != MsgVoucherRejected {
		t.Fatalf("H7 VIOLATION: rogue-key voucher was not rejected by bonded guard: mt=%v err=%v", mt2, err)
	}

	// 2c. Valid voucher signed by signed TierRSAPubDER pro key MUST be accepted!
	proV := mintVoucher(proVI)
	proJSON, _ := json.Marshal(proV)
	c3, err := net.DialTimeout("tcp", bondedGuard.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s3, err := HandshakeInitiator(c3, clientID, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = s3.SendFrame(MsgVoucherPresent, 0, proJSON)
	mt3, _, _, _, err := s3.RecvFrame()
	_ = s3.Close()
	if err != nil || mt3 != MsgVoucherAccepted {
		t.Fatalf("expected valid signed tier pro voucher to be accepted by bonded guard, got mt=%v err=%v", mt3, err)
	}

	// 3. Personal mode Guard auth: personal VoucherIssuer + VoucherVerifier blocks open-relay abuse
	//    and accepts only owner-minted vouchers!
	personalVI, err := NewVoucherIssuer("personal:pro", 2048)
	if err != nil {
		t.Fatal(err)
	}
	personalVV, err := NewVoucherVerifier("personal:pro", personalVI.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	personalMEV := NewMultiEpochVoucherVerifier()
	_ = personalMEV.AddEpoch("personal:pro", personalVI.PublicKey())
	personalGuard, err := StartGuardWithMultiEpochVerifier("127.0.0.1:0", false, personalVV, personalMEV, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer personalGuard.Close()

	// Unauthenticated probe MUST receive MsgVoucherRejected!
	c4, err := net.DialTimeout("tcp", personalGuard.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s4, err := HandshakeInitiator(c4, clientID, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = s4.SendFrame(MsgGuardDialExit, 0, []byte("127.0.0.1:9999"))
	mt4, _, _, _, err := s4.RecvFrame()
	_ = s4.Close()
	if err != nil || mt4 != MsgVoucherRejected {
		t.Fatalf("H7 VIOLATION: personal guard allowed unauthenticated access: mt=%v err=%v", mt4, err)
	}

	// Owner-minted personal voucher MUST be accepted!
	personalV := mintVoucher(personalVI)
	personalJSON, _ := json.Marshal(personalV)
	c5, err := net.DialTimeout("tcp", personalGuard.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s5, err := HandshakeInitiator(c5, clientID, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = s5.SendFrame(MsgVoucherPresent, 0, personalJSON)
	mt5, _, _, _, err := s5.RecvFrame()
	_ = s5.Close()
	if err != nil || mt5 != MsgVoucherAccepted {
		t.Fatalf("expected personal voucher to be accepted by personal guard, got mt=%v err=%v", mt5, err)
	}
}
