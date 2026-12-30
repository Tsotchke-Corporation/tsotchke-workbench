package qveil

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func cloneHTTPResponse(resp *http.Response) *http.Response {
	cp := *resp
	cp.Header = resp.Header.Clone()
	return &cp
}

func mutateDualSigHeader(t *testing.T, hdr http.Header, mutate func(ds *DualSig)) {
	t.Helper()
	raw := hdr.Get(HeaderSignature)
	prefix := qveilHTTPSigLabel + "=:"
	if !strings.HasPrefix(raw, prefix) || !strings.HasSuffix(raw, ":") {
		t.Fatalf("unexpected Signature header format: %q", raw)
	}
	b64 := strings.TrimSuffix(strings.TrimPrefix(raw, prefix), ":")
	sigJSON, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode Signature base64: %v", err)
	}
	var ds DualSig
	if err := json.Unmarshal(sigJSON, &ds); err != nil {
		t.Fatalf("unmarshal DualSig: %v", err)
	}
	mutate(&ds)
	reencoded, err := json.Marshal(ds)
	if err != nil {
		t.Fatalf("marshal mutated DualSig: %v", err)
	}
	hdr.Set(HeaderSignature, prefix+base64.StdEncoding.EncodeToString(reencoded)+":")
}

func TestWave100ClearnetGatewaySignedExchangeAndTamperRejection(t *testing.T) {
	// Fail-closed constructor guards.
	if _, err := NewClearnetGateway(ClearnetGatewayConfig{}); err == nil {
		t.Fatal("expected NewClearnetGateway to reject nil MeshNode")
	}

	rdv, err := StartRendezvousServer("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartRendezvousServer: %v", err)
	}
	defer rdv.Close()
	rdvAddr := rdv.Listener.Addr().String()

	originNode, err := NewMeshNode(MeshConfig{
		MeshName:       "wave100-origin",
		RendezvousAddr: rdvAddr,
		PadCells:       true,
	})
	if err != nil {
		t.Fatalf("NewMeshNode(origin): %v", err)
	}
	defer originNode.Close()

	ln, err := originNode.Listen()
	if err != nil {
		t.Fatalf("originNode.Listen: %v", err)
	}
	defer ln.Close()

	var leakedPrivacyHeader atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		for _, h := range []string{"X-Forwarded-For", "X-Real-IP", "Forwarded", "CF-Connecting-IP", "True-Client-IP"} {
			if r.Header.Get(h) != "" {
				leakedPrivacyHeader.Store(true)
			}
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = fmt.Fprintf(w, `{"ok":true,"service":"%s","nonce_echo":"%s"}`, originNode.Identity.IDHex, r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/api/echo", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(data)
	})

	originHTTP := &http.Server{
		Handler: SignedOriginMiddleware(originNode.Identity, mux),
	}
	go func() { _ = originHTTP.Serve(ln) }()
	defer originHTTP.Close()

	gwNode, err := NewMeshNode(MeshConfig{
		MeshName:       "wave100-gateway",
		RendezvousAddr: rdvAddr,
		PadCells:       true,
	})
	if err != nil {
		t.Fatalf("NewMeshNode(gateway): %v", err)
	}
	defer gwNode.Close()

	gw, err := NewClearnetGateway(ClearnetGatewayConfig{
		Node:                   gwNode,
		DefaultServiceAddr:     originNode.Address(),
		VerifyOriginSignatures: true,
	})
	if err != nil {
		t.Fatalf("NewClearnetGateway: %v", err)
	}
	defer gw.Close()

	// Serve over HTTPS (clearnet browser endpoint) via httptest.NewTLSServer.
	gwServer := httptest.NewTLSServer(gw)
	defer gwServer.Close()
	client := gwServer.Client()
	client.Timeout = 15 * time.Second

	// 1. Dynamic GET through ClearnetGateway -> QVeil-Location + valid Triple-Family RFC 9421 sig.
	req, err := http.NewRequest(http.MethodGet, gwServer.URL+"/api/status?q=hello", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	req.Header.Set("X-Real-IP", "203.0.113.99")
	req.Header.Set("Forwarded", "for=203.0.113.99")
	req.Header.Set("CF-Connecting-IP", "203.0.113.99")
	req.Header.Set("True-Client-IP", "203.0.113.99")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("gateway GET failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read gateway body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d body=%q", resp.StatusCode, string(body))
	}
	if leakedPrivacyHeader.Load() {
		t.Fatal("clearnet privacy header leaked to .qveil origin")
	}
	wantLoc := "http://" + originNode.Address()
	if got := resp.Header.Get(HeaderQVeilLocation); got != wantLoc {
		t.Fatalf("QVeil-Location = %q, want %q", got, wantLoc)
	}
	if !strings.HasPrefix(resp.Header.Get(HeaderContentDigest), "sha3-256=:") {
		t.Fatalf("unexpected Content-Digest: %q", resp.Header.Get(HeaderContentDigest))
	}
	if !strings.HasPrefix(resp.Header.Get(HeaderSignatureInput), qveilHTTPSigLabel+"=") {
		t.Fatalf("unexpected Signature-Input: %q", resp.Header.Get(HeaderSignatureInput))
	}
	if !strings.HasPrefix(resp.Header.Get(HeaderSignature), qveilHTTPSigLabel+"=:") {
		t.Fatalf("unexpected Signature: %q", resp.Header.Get(HeaderSignature))
	}

	// Verify with ExpectedServiceID only (no out-of-band pubkey).
	verifiedPub, err := VerifyHTTPExchange(resp, body, HTTPExchangeVerifyOptions{
		ExpectedServiceID: originNode.Identity.IDHex,
	})
	if err != nil {
		t.Fatalf("VerifyHTTPExchange (serviceID pin) failed: %v", err)
	}
	if verifiedPub.IDHex != originNode.Identity.IDHex {
		t.Fatalf("verified IDHex mismatch: got %s want %s", verifiedPub.IDHex, originNode.Identity.IDHex)
	}

	// Verify with explicit ExpectedPublicKey + replay cache.
	originPub := originNode.Identity.Public()
	replayCache := NewHTTPNonceCache(64)
	if _, err := VerifyHTTPExchange(resp, body, HTTPExchangeVerifyOptions{
		ExpectedServiceID: originNode.Identity.IDHex,
		ExpectedPublicKey: &originPub,
		ReplayCache:       replayCache,
	}); err != nil {
		t.Fatalf("VerifyHTTPExchange (pubkey pin + replay) failed: %v", err)
	}
	// Replay of identical signed exchange MUST fail closed.
	if _, err := VerifyHTTPExchange(resp, body, HTTPExchangeVerifyOptions{
		ExpectedServiceID: originNode.Identity.IDHex,
		ReplayCache:       replayCache,
	}); err == nil {
		t.Fatal("expected ReplayCache to reject replayed signed HTTP response")
	}

	// 2. Malicious clearnet gateway flips 1 byte in the response body -> MUST fail closed!
	evilGW := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, r)
		for k, vals := range rec.Header() {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		tampered := append([]byte(nil), rec.Body.Bytes()...)
		if len(tampered) > 0 {
			tampered[0] ^= 0x01 // Flip 1 single bit of HTTP response body!
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(tampered)
	}))
	defer evilGW.Close()
	evilClient := evilGW.Client()
	evilClient.Timeout = 15 * time.Second

	evilResp, err := evilClient.Get(evilGW.URL + "/api/status?q=evil")
	if err != nil {
		t.Fatalf("evil gateway GET failed: %v", err)
	}
	evilBody, _ := io.ReadAll(evilResp.Body)
	_ = evilResp.Body.Close()
	if evilResp.Header.Get(HeaderQVeilLocation) != wantLoc {
		t.Fatalf("expected QVeil-Location on evil gateway proxy response, got %q", evilResp.Header.Get(HeaderQVeilLocation))
	}
	evilCache := NewHTTPNonceCache(16)
	if _, err := VerifyHTTPExchange(evilResp, evilBody, HTTPExchangeVerifyOptions{
		ExpectedServiceID: originNode.Identity.IDHex,
		ReplayCache:       evilCache,
	}); err == nil {
		t.Fatal("FAIL-CLOSED VIOLATION: VerifyHTTPExchange accepted 1-byte tampered body from malicious gateway!")
	}
	// Failed signature verification MUST NOT poison replay cache.
	freshResp, err := client.Get(gwServer.URL + "/api/status?q=post-evil")
	if err != nil {
		t.Fatalf("fresh GET failed: %v", err)
	}
	freshBody, _ := io.ReadAll(freshResp.Body)
	_ = freshResp.Body.Close()
	if _, err := VerifyHTTPExchange(freshResp, freshBody, HTTPExchangeVerifyOptions{
		ExpectedServiceID: originNode.Identity.IDHex,
		ReplayCache:       evilCache,
	}); err != nil {
		t.Fatalf("valid response after rejected tamper failed: %v", err)
	}

	// 3. Multi-frame POST echo through ClearnetGateway preserves exact binary bytes & valid sig.
	postPayload := bytes.Repeat([]byte("CLEARNET-TO-QVEIL-PQ-"), 500)
	postResp, err := client.Post(gwServer.URL+"/api/echo", "application/octet-stream", bytes.NewReader(postPayload))
	if err != nil {
		t.Fatalf("gateway POST failed: %v", err)
	}
	gotPost, _ := io.ReadAll(postResp.Body)
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK || !bytes.Equal(gotPost, postPayload) {
		t.Fatalf("gateway POST mismatch: status=%d gotLen=%d wantLen=%d", postResp.StatusCode, len(gotPost), len(postPayload))
	}
	if _, err := VerifyHTTPExchange(postResp, gotPost, HTTPExchangeVerifyOptions{
		ExpectedServiceID: originNode.Identity.IDHex,
	}); err != nil {
		t.Fatalf("VerifyHTTPExchange (POST echo) failed: %v", err)
	}

	// 4. Exhaustive single-field & cryptographic-family tamper checks.
	tamperCases := []struct {
		name string
		edit func(r *http.Response, b *[]byte, opts *HTTPExchangeVerifyOptions)
	}{
		{
			name: "body_1byte_and_recomputed_digest",
			edit: func(r *http.Response, b *[]byte, _ *HTTPExchangeVerifyOptions) {
				(*b)[1] ^= 0x01
				r.Header.Set(HeaderContentDigest, formatContentDigestHeader(*b))
			},
		},
		{
			name: "status_code_mutated",
			edit: func(r *http.Response, _ *[]byte, _ *HTTPExchangeVerifyOptions) {
				r.StatusCode = http.StatusCreated
			},
		},
		{
			name: "content_type_mutated",
			edit: func(r *http.Response, _ *[]byte, _ *HTTPExchangeVerifyOptions) {
				r.Header.Set("Content-Type", "text/html")
			},
		},
		{
			name: "nonce_mutated",
			edit: func(r *http.Response, _ *[]byte, _ *HTTPExchangeVerifyOptions) {
				r.Header.Set(HeaderQVeilSigNonce, "deadbeefcafebabe0011223344556677")
			},
		},
		{
			name: "duplicate_content_digest_header",
			edit: func(r *http.Response, _ *[]byte, _ *HTTPExchangeVerifyOptions) {
				r.Header.Add(HeaderContentDigest, r.Header.Get(HeaderContentDigest))
			},
		},
		{
			name: "expired_timestamp",
			edit: func(_ *http.Response, _ *[]byte, opts *HTTPExchangeVerifyOptions) {
				opts.Now = time.Now().UTC().Add(10 * time.Minute)
			},
		},
		{
			name: "future_timestamp",
			edit: func(_ *http.Response, _ *[]byte, opts *HTTPExchangeVerifyOptions) {
				opts.Now = time.Now().UTC().Add(-2 * time.Minute)
			},
		},
		{
			name: "ed25519_sig_bitflip",
			edit: func(r *http.Response, _ *[]byte, _ *HTTPExchangeVerifyOptions) {
				mutateDualSigHeader(t, r.Header, func(ds *DualSig) { ds.EdSig[0] ^= 0x01 })
			},
		},
		{
			name: "slhdsa_sig_bitflip",
			edit: func(r *http.Response, _ *[]byte, _ *HTTPExchangeVerifyOptions) {
				mutateDualSigHeader(t, r.Header, func(ds *DualSig) { ds.SlhSig[0] ^= 0x01 })
			},
		},
		{
			name: "mldsa87_sig_bitflip",
			edit: func(r *http.Response, _ *[]byte, _ *HTTPExchangeVerifyOptions) {
				mutateDualSigHeader(t, r.Header, func(ds *DualSig) { ds.DsaSig[0] ^= 0x01 })
			},
		},
		{
			name: "forged_attacker_resigned_response",
			edit: func(r *http.Response, b *[]byte, _ *HTTPExchangeVerifyOptions) {
				attacker, err := GenerateScopedIdentity("mesh_node:attacker")
				if err != nil {
					t.Fatal(err)
				}
				if err := SignHTTPExchange(attacker, r.StatusCode, r.Header, *b, time.Now().UTC(), ""); err != nil {
					t.Fatal(err)
				}
				// Attacker tries to spoof victim's QVeil-Service-Id header.
				r.Header.Set(HeaderQVeilServiceID, originNode.Identity.IDHex)
			},
		},
	}
	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			rCopy := cloneHTTPResponse(resp)
			bCopy := append([]byte(nil), body...)
			opts := HTTPExchangeVerifyOptions{ExpectedServiceID: originNode.Identity.IDHex}
			tc.edit(rCopy, &bCopy, &opts)
			if _, err := VerifyHTTPExchange(rCopy, bCopy, opts); err == nil {
				t.Fatalf("expected VerifyHTTPExchange to reject tamper case %q", tc.name)
			}
		})
	}

	// 5. Gateway SSRF / method guards.
	otherID, err := GenerateScopedIdentity("mesh_node:disallowed")
	if err != nil {
		t.Fatal(err)
	}
	disallowedReq, _ := http.NewRequest(http.MethodGet, gwServer.URL+"/api/status", nil)
	disallowedReq.Host = FormatQVeilAddress(otherID.IDHex)
	disallowedResp, err := client.Do(disallowedReq)
	if err != nil {
		t.Fatalf("disallowed Host request failed: %v", err)
	}
	_ = disallowedResp.Body.Close()
	if disallowedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed .qveil Host, got %d", disallowedResp.StatusCode)
	}

	connectReq, _ := http.NewRequest(http.MethodConnect, gwServer.URL, nil)
	connectResp, err := client.Do(connectReq)
	if err != nil {
		t.Fatalf("CONNECT request failed: %v", err)
	}
	_ = connectResp.Body.Close()
	if connectResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for CONNECT, got %d", connectResp.StatusCode)
	}

	// 6. VerifyOriginSignatures fails closed with 502 if upstream omits/tampers signature.
	unsignedNode, err := NewMeshNode(MeshConfig{
		MeshName:       "wave100-unsigned",
		RendezvousAddr: rdvAddr,
		PadCells:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unsignedNode.Close()
	uln, err := unsignedNode.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer uln.Close()
	uHTTP := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("unsigned-evil-payload"))
	})}
	go func() { _ = uHTTP.Serve(uln) }()
	defer uHTTP.Close()

	strictGW, err := NewClearnetGateway(ClearnetGatewayConfig{
		Node:                   gwNode,
		DefaultServiceAddr:     unsignedNode.Address(),
		VerifyOriginSignatures: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer strictGW.Close()
	rec := httptest.NewRecorder()
	strictGW.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://clearnet.example/", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 for unsigned upstream origin, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "unsigned-evil-payload") {
		t.Fatal("gateway leaked unsigned upstream body!")
	}
	if rec.Header().Get(HeaderQVeilLocation) != "http://"+unsignedNode.Address() {
		t.Fatalf("expected QVeil-Location on 502 response, got %q", rec.Header().Get(HeaderQVeilLocation))
	}
}

func TestWave100UDPFastPathMACParityAndAllocs(t *testing.T) {
	key32 := make([]byte, 32)
	_, _ = rand.Read(key32)
	sizes := []int{0, 1, 29, 64, 1280, udpFastPathScratchSize, udpFastPathScratchSize + 1}
	for _, sz := range sizes {
		msg := make([]byte, sz)
		_, _ = rand.Read(msg)
		got := computeUDPRoamingMAC(key32, msg)
		h := hmac.New(sha256.New, key32)
		h.Write(msg)
		sum := h.Sum(nil)
		var want [udpRoamingMACLen]byte
		copy(want[:], sum[:udpRoamingMACLen])
		if got != want {
			t.Fatalf("computeUDPRoamingMAC mismatch for size=%d: got=%x want=%x", sz, got, want)
		}
	}
	// Non-32-byte keys must still match stdlib HMAC-SHA256.
	for _, klen := range []int{16, 64, 100} {
		k := make([]byte, klen)
		msg := make([]byte, 128)
		_, _ = rand.Read(k)
		_, _ = rand.Read(msg)
		got := computeUDPRoamingMAC(k, msg)
		h := hmac.New(sha256.New, k)
		h.Write(msg)
		sum := h.Sum(nil)
		var want [udpRoamingMACLen]byte
		copy(want[:], sum[:udpRoamingMACLen])
		if got != want {
			t.Fatalf("computeUDPRoamingMAC mismatch for keyLen=%d", klen)
		}
	}

	pkt := make([]byte, 1280)
	allocs := testing.AllocsPerRun(200, func() {
		_ = computeUDPRoamingMAC(key32, pkt)
	})
	t.Logf("[WAVE 100] computeUDPRoamingMAC(32B key, 1280B pkt) allocs/op = %.2f", allocs)
	if allocs > 0 {
		t.Fatalf("expected 0 allocs/op for pooled computeUDPRoamingMAC, got %.2f", allocs)
	}
}

func TestWave100UDPFastPathConcurrentThroughputAndRoaming(t *testing.T) {
	guardFP, err := StartGuardUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartGuardUDPFastPath: %v", err)
	}
	defer guardFP.Close()

	exitFP, err := StartExitUDPFastPath("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartExitUDPFastPath: %v", err)
	}
	defer exitFP.Close()

	const numSessions = 4
	const pktsPerSession = 128

	type sessCtx struct {
		cliSess   *Session
		exitSess  *Session
		clientFP  *ClientUDPFastPath
		clientRID uint32
		exitRID   uint32
		roamKey   []byte
		rxCount   atomic.Int64
		exitRx    atomic.Int64
		phase1Ch  chan struct{}
		doneCh    chan struct{}
		unregExit func()
	}

	sessions := make([]*sessCtx, numSessions)
	for i := 0; i < numSessions; i++ {
		cConn, sConn := net.Pipe()
		cID, err := GenerateScopedIdentity("client")
		if err != nil {
			t.Fatal(err)
		}
		eID, err := GenerateScopedIdentity("exit")
		if err != nil {
			t.Fatal(err)
		}
		var exitSess *Session
		var hsErr error
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			exitSess, hsErr = HandshakeResponder(sConn, eID, true)
		}()
		cliSess, err := HandshakeInitiator(cConn, cID, true)
		wg.Wait()
		if err != nil || hsErr != nil {
			_ = cConn.Close()
			_ = sConn.Close()
			t.Fatalf("handshake %d failed: cli=%v exit=%v", i, err, hsErr)
		}
		defer cConn.Close()
		defer sConn.Close()
		defer cliSess.Close()
		defer exitSess.Close()

		rk := make([]byte, 32)
		_, _ = rand.Read(rk)

		sc := &sessCtx{
			cliSess:  cliSess,
			exitSess: exitSess,
			roamKey:  rk,
			phase1Ch: make(chan struct{}),
			doneCh:   make(chan struct{}),
		}

		var replyFn atomic.Pointer[func([]byte) error]
		exitRID, _, rFn, unreg := exitFP.RegisterSession(exitSess, func(ipPkt []byte) {
			sc.exitRx.Add(1)
			if fn := replyFn.Load(); fn != nil {
				_ = (*fn)(ipPkt)
			}
		})
		replyFn.Store(&rFn)
		sc.exitRID = exitRID
		sc.unregExit = unreg
		defer unreg()

		clientRID, err := guardFP.RegisterRouteWithKey(exitFP.Addr, exitRID, rk)
		if err != nil {
			t.Fatal(err)
		}
		sc.clientRID = clientRID
		defer guardFP.UnregisterRoute(clientRID)

		var phase1Once, closedOnce sync.Once
		clientFP, err := DialClientUDPFastPathWithKey(guardFP.Addr, clientRID, rk, cliSess, func(ipPkt []byte) {
			n := sc.rxCount.Add(1)
			if n >= pktsPerSession/2 {
				phase1Once.Do(func() { close(sc.phase1Ch) })
			}
			if n >= pktsPerSession {
				closedOnce.Do(func() { close(sc.doneCh) })
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		sc.clientFP = clientFP
		defer clientFP.Close()
		sessions[i] = sc
	}

	// Concurrent spoofed hijack flood against Guard (wrong MAC + huge seq + 4-byte probes).
	stopSpoof := make(chan struct{})
	var spoofWG sync.WaitGroup
	spoofWG.Add(1)
	go func() {
		defer spoofWG.Done()
		gAddr, _ := net.ResolveUDPAddr("udp", guardFP.Addr)
		conn, err := net.DialUDP("udp", nil, gAddr)
		if err != nil {
			return
		}
		defer conn.Close()
		spoof := make([]byte, 4+9+16+udpRoamingMACLen)
		for i := 0; ; i++ {
			select {
			case <-stopSpoof:
				return
			default:
			}
			sc := sessions[i%len(sessions)]
			binary.BigEndian.PutUint32(spoof[:4], sc.clientRID)
			spoof[4] = dgramWireVersion
			binary.BigEndian.PutUint64(spoof[5:13], uint64(10_000_000+i))
			_, _ = rand.Read(spoof[13:])
			_, _ = conn.Write(spoof)
			// Also send 4-byte probe and spoofed exit packet.
			_, _ = conn.Write(spoof[:4])
			binary.BigEndian.PutUint32(spoof[:4], sc.exitRID)
			_, _ = conn.Write(spoof[:29])
			if i%8 == 7 {
				time.Sleep(500 * time.Microsecond)
			}
		}
	}()

	// Concurrent traffic + verified Wi-Fi<->5G Rebind roaming across all sessions under active spoof flood.
	payload := BuildIPv4UDPPacket(net.IPv4(10, 77, 0, 2), net.IPv4(1, 1, 1, 1), 44444, 53, bytes.Repeat([]byte("Q"), 1200))
	var sendWG sync.WaitGroup
	start := time.Now()
	for _, sc := range sessions {
		sendWG.Add(1)
		go func(s *sessCtx) {
			defer sendWG.Done()
			// Phase 1: pre-roam burst (100% must arrive before socket swap).
			for i := 0; i < pktsPerSession/2; i++ {
				if err := s.clientFP.SendIPPacket(payload); err != nil {
					t.Errorf("pre-roam SendIPPacket %d failed: %v", i, err)
					return
				}
				if i%16 == 15 {
					time.Sleep(1 * time.Millisecond)
				}
			}
			select {
			case <-s.phase1Ch:
			case <-time.After(3 * time.Second):
				t.Errorf("pre-roam phase timed out: got %d/%d", s.rxCount.Load(), pktsPerSession/2)
				return
			}
			// Phase 2: Wi-Fi <-> 5G socket swap under active spoof flood.
			if err := s.clientFP.Rebind(); err != nil {
				t.Errorf("Rebind failed: %v", err)
				return
			}
			// Phase 3: post-roam burst (100% must arrive on the new socket!).
			for i := pktsPerSession / 2; i < pktsPerSession; i++ {
				if err := s.clientFP.SendIPPacket(payload); err != nil {
					t.Errorf("post-roam SendIPPacket %d failed: %v", i, err)
					return
				}
				if i%16 == 15 {
					time.Sleep(1 * time.Millisecond)
				}
			}
		}(sc)
	}
	sendWG.Wait()

	deadline := time.After(5 * time.Second)
	for i, sc := range sessions {
		select {
		case <-sc.doneCh:
		case <-deadline:
			t.Fatalf("session %d received %d/%d echoed packets (exitRx=%d guardUp=%d guardDown=%d)",
				i, sc.rxCount.Load(), pktsPerSession, sc.exitRx.Load(), guardFP.FwdUpPkts.Load(), guardFP.FwdDownPkts.Load())
		}
	}
	close(stopSpoof)
	spoofWG.Wait()

	wantFwdUp := uint64(numSessions*(pktsPerSession+2)) // data + initial keepalive + post-rebind keepalive
	if got := guardFP.FwdUpPkts.Load(); got != wantFwdUp {
		t.Fatalf("guard FwdUpPkts = %d, want %d (spoofed packet forwarded or packet dropped!)", got, wantFwdUp)
	}
	if got := guardFP.FwdDownPkts.Load(); got != uint64(numSessions*pktsPerSession) {
		t.Fatalf("guard FwdDownPkts = %d, want %d", got, numSessions*pktsPerSession)
	}

	elapsed := time.Since(start)
	totalPkts := numSessions * pktsPerSession
	mbps := (float64(totalPkts) * float64(len(payload)) * 8.0 * 2.0) / (elapsed.Seconds() * 1e6)
	t.Logf("[WAVE 100 CONCURRENT UDP FASTPATH] %d sessions x %d pkts = %d round-trips in %v (%.1f Mbps) with active spoof flood + roaming",
		numSessions, pktsPerSession, totalPkts, elapsed, mbps)
}
