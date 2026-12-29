package qveil

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestWave22AsyncStreamWriterNoSilentDropNoPanic verifies:
// 1. Saturated writer returns false (never silently drops TCP bytes).
// 2. Concurrent TryPush + Close + CloseGraceful never panics under -race.
// 3. Paused writer + Start() preserves strict banner-first ordering (SOCKS5/HTTP200 before SSH banner).
func TestWave22AsyncStreamWriterNoSilentDropNoPanic(t *testing.T) {
	// 1. Saturation returns false instead of silently dropping
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	sw := newAsyncStreamWriter(c1)
	defer sw.Close()

	payload := bytes.Repeat([]byte("A"), 3968)
	limit := sw.maxBytes/len(payload) + 32
	pushed := 0
	for i := 0; i < limit; i++ {
		if sw.TryPush(payload) {
			pushed++
		} else {
			break
		}
	}
	if pushed == limit {
		t.Fatalf("expected TryPush to return false when saturated, pushed all %d", limit)
	}

	// 2. Concurrent TryPush + Close + CloseGraceful stress (zero send-on-closed-channel panic!)
	for round := 0; round < 20; round++ {
		p1, p2 := net.Pipe()
		w := newAsyncStreamWriter(p1)
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 50; i++ {
					w.TryPush([]byte("hello"))
				}
			}()
		}
		go func() {
			time.Sleep(time.Millisecond)
			if round%2 == 0 {
				w.Close()
			} else {
				w.CloseGraceful()
			}
		}()
		wg.Wait()
		w.Close()
		_ = p2.Close()
	}

	// 3. Banner-first ordering: paused writer queues early SSH banner until Start() runs after SOCKS5 reply
	b1, b2 := net.Pipe()
	defer b1.Close()
	defer b2.Close()
	pw := newAsyncStreamWriterPaused(b1)
	if !pw.TryPush([]byte("SSH-2.0-OpenSSH_9.9\r\n")) {
		t.Fatalf("paused writer failed to buffer early banner")
	}
	readCh := make(chan string, 1)
	go func() {
		buf := make([]byte, 64)
		var got bytes.Buffer
		for got.Len() < 31 {
			n, err := b2.Read(buf)
			if n > 0 {
				got.Write(buf[:n])
			}
			if err != nil {
				break
			}
		}
		readCh <- got.String()
	}()
	// Write 10-byte SOCKS5 success header FIRST, then Start() writer
	socksOK := []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	if _, err := b1.Write(socksOK); err != nil {
		t.Fatalf("socks reply write: %v", err)
	}
	pw.Start()
	pw.CloseGraceful()
	got := <-readCh
	if !strings.HasPrefix(got, string(socksOK)+"SSH-2.0-OpenSSH_9.9") {
		t.Fatalf("banner-first ordering violated: got %q", got)
	}
}

// TestWave22OfflineOracleNeverEscalatesAnnualTier verifies that when DexScreener is offline
// (FallbackUnits returned with spotUSD == 0), SolanaTreasuryVerifier NEVER escalates a starter
// SPL payment into the 30-day or 365-day tier!
func TestWave22OfflineOracleNeverEscalatesAnnualTier(t *testing.T) {
	payerPub, payerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payerB58 := encodeBase58Test(payerPub)
	txSig := "5w22OfflineOracleTestTxSig1111111111111111111111111111111111111"
	treasury := "3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc"
	mint := "4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump"

	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]any{
				"meta": map[string]any{
					"err":          nil,
					"preBalances":  []uint64{1000, 0},
					"postBalances": []uint64{1000, 0},
					"preTokenBalances": []map[string]any{
						{"mint": mint, "owner": treasury, "uiTokenAmount": map[string]any{"amount": "0"}},
					},
					"postTokenBalances": []map[string]any{
						{"mint": mint, "owner": treasury, "uiTokenAmount": map[string]any{"amount": "10000000"}}, // 10 tokens (starter)
					},
				},
				"transaction": map[string]any{
					"message": map[string]any{
						"accountKeys": []string{payerB58, treasury},
					},
				},
			},
		})
	}))
	defer rpcSrv.Close()

	// Offline oracle (returns HTTP 503)
	offlineOracleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "dexscreener down", http.StatusServiceUnavailable)
	}))
	defer offlineOracleSrv.Close()

	oracle := NewTSOTCHKEPriceOracle(mint)
	oracle.EndpointURL = offlineOracleSrv.URL

	verifier := &SolanaTreasuryVerifier{
		RPCURL:           rpcSrv.URL,
		TreasuryAddress:  treasury,
		TokenMintAddress: mint,
		MinTokenUnits:    10_000_000,
		VouchersPerTx:    10,
		PriceOracle:      oracle,
	}

	claimSig := ed25519.Sign(payerPriv, []byte("qveil-claim-v1:"+txSig))
	receipt := "solclaim:" + txSig + ":" + base64.StdEncoding.EncodeToString(claimSig)

	quota, _, err := verifier.VerifyPayment(context.Background(), receipt)
	if err != nil {
		t.Fatalf("VerifyPayment failed unexpectedly: %v", err)
	}
	if quota != 10 {
		t.Fatalf("P0 ECONOMIC BUG: offline oracle escalated starter payment to quota=%d (expected 10)", quota)
	}
}

type wave22StaticVerifier struct{ Quota int }

func (v wave22StaticVerifier) VerifyPayment(_ context.Context, receipt string) (int, string, error) {
	return v.Quota, receipt, nil
}

// TestWave22CrossSchemeReceiptDoubleRedemptionBlocked verifies that ONE payment receipt
// CANNOT be redeemed once at /v1/vouchers/blind-sign (RSA) and again at /v1/pq-vouchers/mint (PQ).
func TestWave22CrossSchemeReceiptDoubleRedemptionBlocked(t *testing.T) {
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("authority")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, wave22StaticVerifier{Quota: 10}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Redeem receipt "shared-paid-receipt-1" via RSA blind-sign
	blinded, _, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	rsaBody, _ := json.Marshal(map[string]any{
		"paymentReceipt":  "shared-paid-receipt-1",
		"blindedMessages": []string{base64.StdEncoding.EncodeToString(blinded)},
	})
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(rsaBody)))
	if rec1.Code != http.StatusOK {
		t.Fatalf("RSA blind-sign failed: %d %s", rec1.Code, rec1.Body.String())
	}

	// 2. Attempt to replay the EXACT SAME receipt at /v1/pq-vouchers/mint -> MUST return 409 Conflict!
	var leaf [32]byte
	_, _ = rand.Read(leaf[:])
	pqBody, _ := json.Marshal(map[string]any{
		"paymentReceipt": "shared-paid-receipt-1",
		"commitments":    []string{hex.EncodeToString(leaf[:])},
	})
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/v1/pq-vouchers/mint", bytes.NewReader(pqBody)))
	if rec2.Code != http.StatusConflict {
		t.Fatalf("P0 DOUBLE-SPEND BUG: same receipt accepted by PQ mint after RSA mint! status=%d body=%s", rec2.Code, rec2.Body.String())
	}
}

// TestWave22LocalhostUIDNSRebindingAndExactCORS verifies Host-header DNS rebinding protection
// on DesktopController and exact Origin hostname matching on IssuerHTTPServer.
func TestWave22LocalhostUIDNSRebindingAndExactCORS(t *testing.T) {
	dc := NewDesktopController()
	dh := dc.Handler()

	// Evil DNS-rebound Host header MUST be rejected with 403 Forbidden
	evilReq := httptest.NewRequest(http.MethodGet, "http://attacker.com:9099/", nil)
	evilReq.Host = "attacker.com:9099"
	evilRec := httptest.NewRecorder()
	dh.ServeHTTP(evilRec, evilReq)
	if evilRec.Code != http.StatusForbidden {
		t.Fatalf("DNS rebinding Host attacker.com was NOT blocked: status=%d", evilRec.Code)
	}

	// Legitimate 127.0.0.1 Host header MUST succeed
	okReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9099/", nil)
	okReq.Host = "127.0.0.1:9099"
	okRec := httptest.NewRecorder()
	dh.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("legitimate 127.0.0.1 Host failed: status=%d", okRec.Code)
	}

	// Exact CORS on IssuerHTTPServer: http://localhost.evil.com MUST NOT be reflected
	issuer, _ := NewVoucherIssuer("2026-12", 2048)
	auth, _ := GenerateScopedIdentity("authority")
	srv, _ := NewIssuerHTTPServer(issuer, auth, nil, wave22StaticVerifier{Quota: 10}, time.Hour)
	ih := srv.Handler()

	corsEvil := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	corsEvil.Header.Set("Origin", "http://localhost.evil.com")
	corsRec := httptest.NewRecorder()
	ih.ServeHTTP(corsRec, corsEvil)
	if acao := corsRec.Header().Get("Access-Control-Allow-Origin"); acao != "" {
		t.Fatalf("CORS prefix bypass allowed %q", acao)
	}
}

// TestWave22PUCBridgeNilDuplicateOverflow verifies nil-safety, duplicate rejection, and uint64 overflow protection.
func TestWave22PUCBridgeNilDuplicateOverflow(t *testing.T) {
	provider, err := GenerateScopedIdentity("relay")
	if err != nil {
		t.Fatal(err)
	}
	inCommit := strings.Repeat("a", 64)
	outCommit := strings.Repeat("b", 64)
	beaconHex := strings.Repeat("c", 64)

	// 1. Nil entry MUST return error, not panic
	if _, err := BuildPUCReceiptBatch("2026-12", []*PUCComputeReceipt{nil}, false); err == nil {
		t.Fatalf("expected error on nil receipt")
	}

	// 2. Duplicate receipt MUST be rejected
	r1, err := SignPUCComputeReceipt(provider, PUCWorkKindRelayTransport, "2026-12", 100, inCommit, outCommit, 1, beaconHex)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildPUCReceiptBatch("2026-12", []*PUCComputeReceipt{r1, r1}, false); err == nil {
		t.Fatalf("expected error on duplicate PUC receipt")
	}

	// 3. uint64 WorkUnits overflow MUST be rejected
	rMax, err := SignPUCComputeReceipt(provider, PUCWorkKindRelayTransport, "2026-12", math.MaxUint64, inCommit, outCommit, 2, beaconHex)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildPUCReceiptBatch("2026-12", []*PUCComputeReceipt{rMax, r1}, false); err == nil {
		t.Fatalf("expected error on uint64 work-unit overflow")
	}
}

// TestWave22ZKProxyValidatesBeforeVoucherSpend verifies malformed path requests do NOT burn paid vouchers.
func TestWave22ZKProxyValidatesBeforeVoucherSpend(t *testing.T) {
	issuer, _ := NewVoucherIssuer("2026-12", 2048)
	vv, _ := NewVoucherVerifier("2026-12", issuer.PublicKey())
	blinded, pending, _ := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	bsig, _ := issuer.BlindSign(blinded)
	voucher, _ := pending.Finalize(bsig)
	vRaw, _ := json.Marshal(voucher)
	vHdr := base64.StdEncoding.EncodeToString(vRaw)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	proxy, err := NewZKInferenceProxy(upstream.URL, vv)
	if err != nil {
		t.Fatal(err)
	}
	h := proxy.Handler()

	// Bad path MUST return 400 WITHOUT redeeming the voucher
	badReq := httptest.NewRequest(http.MethodPost, "/bad/path", strings.NewReader(`{}`))
	badReq.Header.Set("X-QVeil-Voucher", vHdr)
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad path, got %d", badRec.Code)
	}

	// Now send a VALID /v1/chat/completions request with the SAME voucher -> MUST succeed (200)!
	goodReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{}`))
	goodReq.Header.Set("X-QVeil-Voucher", vHdr)
	goodRec := httptest.NewRecorder()
	h.ServeHTTP(goodRec, goodReq)
	if goodRec.Code != http.StatusOK {
		t.Fatalf("voucher was wrongly burned on invalid path! status=%d body=%s", goodRec.Code, goodRec.Body.String())
	}
}

// TestWave22ThreeHopNestedCellsFitOneOuterCell verifies 4096/4050/4008 3-hop framing fits in 1 outer cell (4134 B).
func TestWave22ThreeHopNestedCellsFitOneOuterCell(t *testing.T) {
	sink := &countingWriteCloser{}
	outer := newTestSession(t, sink, true, 0)    // default 4096
	middle := newTestSession(t, &sessionPipe{sess: outer}, true, 4050)
	inner := newTestSession(t, &sessionPipe{sess: middle}, true, 4008)

	payload := bytes.Repeat([]byte{0x5A}, 3968)
	if err := inner.SendFrame(MsgStreamData, 1, payload); err != nil {
		t.Fatalf("3-hop SendFrame failed: %v", err)
	}
	if sink.writes != 1 || sink.bytes != 4134 {
		t.Fatalf("expected 1 outer cell (4134 wire bytes) for 3-hop 3968B payload, got writes=%d bytes=%d", sink.writes, sink.bytes)
	}
}

type countingWriteCloser struct {
	writes int
	bytes  int
}

func (c *countingWriteCloser) Read(p []byte) (int, error)  { return 0, nil }
func (c *countingWriteCloser) Write(p []byte) (int, error) { c.writes++; c.bytes += len(p); return len(p), nil }
func (c *countingWriteCloser) Close() error                { return nil }

func newTestSession(t *testing.T, rw io.ReadWriteCloser, pad bool, cellSize int) *Session {
	t.Helper()
	var ikm, salt [32]byte
	_, _ = rand.Read(ikm[:])
	_, _ = rand.Read(salt[:])
	s, err := newSessionFromIKM(rw, "initiator", PublicIdentity{Role: "test"}, ikm[:], salt[:], pad, false)
	if err != nil {
		t.Fatal(err)
	}
	s.cellSize = cellSize
	return s
}

// TestWave22ForgedIDHexRejectedByDualAndSLHVerify proves C1 is closed: an attacker pairing their
// own keys with a victim's pinned IDHex is ALWAYS rejected by both DualVerify and SLHVerify!
func TestWave22ForgedIDHexRejectedByDualAndSLHVerify(t *testing.T) {
	victim, err := GenerateScopedIdentity("exit_node")
	if err != nil {
		t.Fatal(err)
	}
	attacker, err := GenerateScopedIdentity("exit_node")
	if err != nil {
		t.Fatal(err)
	}
	digest := []byte("qveil-c1-forged-pin-test-digest-32b!")
	forgedPub := attacker.Public()
	forgedPub.IDHex = victim.IDHex // Spoof victim's pinned IDHex with attacker's own keys!

	dualSig := attacker.DualSign(digest)
	if err := DualVerify(forgedPub, digest, dualSig); err == nil {
		t.Fatalf("CRITICAL C1 FAILURE: DualVerify accepted forged IDHex!")
	}
	slhSig := attacker.SLHSign(digest)
	if err := SLHVerify(forgedPub, digest, slhSig); err == nil {
		t.Fatalf("CRITICAL C1 FAILURE: SLHVerify accepted forged IDHex!")
	}
	// Legitimate identity MUST still pass
	if err := DualVerify(victim.Public(), digest, victim.DualSign(digest)); err != nil {
		t.Fatalf("legitimate DualVerify failed: %v", err)
	}
	if err := SLHVerify(victim.Public(), digest, victim.SLHSign(digest)); err != nil {
		t.Fatalf("legitimate SLHVerify failed: %v", err)
	}
}

// TestWave22PoWChallengeReceiptKeyIgnoresNonce proves C6-PoW is closed: solving the same challenge
// with two different nonces yields the EXACT SAME receiptID so only one mint can succeed.
func TestWave22PoWChallengeReceiptKeyIgnoresNonce(t *testing.T) {
	pv := &PoWTrialVerifier{Epoch: "2026-12", DifficultyBits: 8, TrialQuota: 3}
	chal, err := pv.IssueChallenge(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Find two distinct valid nonces for the same challenge at low difficulty (8 bits)
	var receipts []string
	for n := uint64(0); len(receipts) < 2 && n < 100000; n++ {
		cand := fmt.Sprintf("pow:2026-12:%s:%x", chal, n)
		if _, id, err := pv.VerifyPayment(context.Background(), cand); err == nil {
			receipts = append(receipts, id)
		}
	}
	if len(receipts) < 2 {
		t.Fatalf("failed to find 2 valid nonces for 8-bit PoW")
	}
	if receipts[0] != receipts[1] {
		t.Fatalf("CRITICAL C6-PoW FAILURE: distinct nonces produced different receiptIDs %q vs %q", receipts[0], receipts[1])
	}
}

// TestWave22OverlayGossipNeverLeaksBearerVoucher proves H6 is closed: SampleGossipBatch strips Voucher.
func TestWave22OverlayGossipNeverLeaksBearerVoucher(t *testing.T) {
	issuer, _ := NewVoucherIssuer("2026-12", 2048)
	vv, _ := NewVoucherVerifier("2026-12", issuer.PublicKey())
	blinded, pending, _ := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
	bsig, _ := issuer.BlindSign(blinded)
	voucher, _ := pending.Finalize(bsig)

	peerID, _ := GenerateScopedIdentity("overlay_middle")
	ann, err := SignOverlayPeerAnnouncement(peerID, "198.51.100.10:8443", "US", 64512, voucher)
	if err != nil {
		t.Fatal(err)
	}
	tbl := NewOverlayPeerTable(vv)
	if err := tbl.Admit(ann, time.Now()); err != nil {
		t.Fatalf("Admit failed: %v", err)
	}
	batch := tbl.SampleGossipBatch(time.Now())
	if len(batch) != 1 {
		t.Fatalf("expected 1 gossip peer, got %d", len(batch))
	}
	if len(batch[0].Voucher.Signature) != 0 || len(batch[0].Voucher.PreparedMessage) != 0 {
		t.Fatalf("HIGH H6 FAILURE: SampleGossipBatch leaked peer's bearer AccessVoucher!")
	}
}
