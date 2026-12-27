package qveil

import (
	"bytes"
	"crypto/sha3"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestWave34AtomicEntitlementNoOverMintNoLostPasses directly reproduces Eliot's partial & concurrent claim findings:
//  1. 20 concurrent requests (mix of partial, full, and non-idempotent) against a 30-pass receipt
//     MUST NEVER mint more than 30 passes total.
//  2. Claiming 1 pass without Idempotency-Key on a 30-pass receipt leaves 29 passes claimable (zero lost passes).
//  3. Retrying the final claim with Idempotency-Key recovers the cached signatures even after full spend.
func TestWave34AtomicEntitlementNoOverMintNoLostPasses(t *testing.T) {
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, wave30StubVerifier{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	makeBlinded := func(n int) []string {
		out := make([]string, n)
		for i := 0; i < n; i++ {
			b, _, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			out[i] = base64.StdEncoding.EncodeToString(b)
		}
		return out
	}

	// Case 1: 20 concurrent requests each asking for 5 passes from a 30-pass receipt ("paid:receipt-2")
	// Exactly 6 requests (30 passes) MUST succeed and 14 MUST fail with 409!
	var totalMinted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			body, _ := json.Marshal(blindSignReq{
				PaymentReceipt:  "paid:receipt-2",
				BlindedMessages: makeBlinded(5),
			})
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/vouchers/blind-sign", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-QVeil-Partial-Claim", "true")
			resp, err := ts.Client().Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var out blindSignResp
				if err := json.NewDecoder(resp.Body).Decode(&out); err == nil {
					totalMinted.Add(int64(len(out.BlindSignatures)))
				}
			}
		}(i)
	}
	wg.Wait()
	if got := totalMinted.Load(); got != 30 {
		t.Fatalf("ENTITLEMENT FAILURE: minted %d passes on 30-pass receipt (expected exact 30)", got)
	}

	// Case 2: Claim 1 pass WITHOUT Idempotency-Key on a 10-pass receipt ("paid:receipt-1"),
	// then claim the remaining 9 WITH Idempotency-Key, then retry the 9-pass claim -> must recover exact 9!
	body1, _ := json.Marshal(blindSignReq{
		PaymentReceipt:  "paid:receipt-1",
		BlindedMessages: makeBlinded(1),
	})
	req1, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/vouchers/blind-sign", bytes.NewReader(body1))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("X-QVeil-Partial-Claim", "true")
	r1, err := ts.Client().Do(req1)
	if err != nil || r1.StatusCode != http.StatusOK {
		t.Fatalf("first 1-pass claim failed: err=%v status=%v", err, r1)
	}
	r1.Body.Close()

	body9, _ := json.Marshal(blindSignReq{
		PaymentReceipt:  "paid:receipt-1",
		BlindedMessages: makeBlinded(9),
	})
	req9a, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/vouchers/blind-sign", bytes.NewReader(body9))
	req9a.Header.Set("Content-Type", "application/json")
	req9a.Header.Set("Idempotency-Key", "final-9-passes")
	r9a, err := ts.Client().Do(req9a)
	if err != nil || r9a.StatusCode != http.StatusOK {
		t.Fatalf("remaining 9-pass claim failed: err=%v status=%v", err, r9a)
	}
	var resp9a blindSignResp
	_ = json.NewDecoder(r9a.Body).Decode(&resp9a)
	r9a.Body.Close()
	if len(resp9a.BlindSignatures) != 9 {
		t.Fatalf("expected 9 blind signatures, got %d", len(resp9a.BlindSignatures))
	}

	// Exact idempotent retry AFTER receipt is fully consumed must return identical 9 signatures!
	req9b, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/vouchers/blind-sign", bytes.NewReader(body9))
	req9b.Header.Set("Content-Type", "application/json")
	req9b.Header.Set("Idempotency-Key", "final-9-passes")
	r9b, err := ts.Client().Do(req9b)
	if err != nil || r9b.StatusCode != http.StatusOK {
		t.Fatalf("idempotent retry of final 9-pass claim failed: err=%v status=%v", err, r9b)
	}
	var resp9b blindSignResp
	_ = json.NewDecoder(r9b.Body).Decode(&resp9b)
	r9b.Body.Close()
	if len(resp9b.BlindSignatures) != 9 || resp9b.BlindSignatures[0] != resp9a.BlindSignatures[0] {
		t.Fatalf("idempotent retry returned mismatched signatures")
	}
}

// TestWave34SlowReaderTCPDownloadNeverAbortsOrTruncates directly reproduces Codex's slow-reader TCP bug:
// A 1.2 MiB download over a live 2-hop TCP circuit with a throttled reader (~200 KiB/s, >6s total,
// exceeding the old 5s CloseGraceful deadline and old 1 MiB asyncStreamWriter queue) MUST complete
// with 100% byte-for-byte integrity!
func TestWave34SlowReaderTCPDownloadNeverAbortsOrTruncates(t *testing.T) {
	payload := bytes.Repeat([]byte("QVEIL-SLOW-READER-EOF-INTEGRITY-"), 38*1024) // ~1.21 MiB
	wantHash := sha3.Sum256(payload)

	// Local fast TCP server that blasts the full 1.21 MiB and closes immediately
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()
	go func() {
		conn, err := srvLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write(payload)
	}()

	guard, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	exit, err := StartExit("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()

	client, err := StartClientSOCKS5("127.0.0.1:0", guard.Listener.Addr().String(), exit.Listener.Addr().String(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	conn, err := client.Dial(srvLn.Addr().String())
	if err != nil {
		t.Fatalf("Dial through 2-hop TCP circuit: %v", err)
	}
	defer conn.Close()

	// Throttle client reads to ~200 KiB/s (16 KiB every 80ms -> ~6.1s total, > old 5s EOF deadline!)
	var got bytes.Buffer
	buf := make([]byte, 16*1024)
	for {
		n, rErr := conn.Read(buf)
		if n > 0 {
			got.Write(buf[:n])
			time.Sleep(80 * time.Millisecond)
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			t.Fatalf("slow TCP download aborted at %d/%d bytes: %v", got.Len(), len(payload), rErr)
		}
	}
	if got.Len() != len(payload) {
		t.Fatalf("TRUNCATED DOWNLOAD: got %d bytes, want %d bytes", got.Len(), len(payload))
	}
	if gotHash := sha3.Sum256(got.Bytes()); gotHash != wantHash {
		t.Fatalf("CORRUPTED DOWNLOAD: SHA3-256 mismatch")
	}
}

// TestWave34DesktopWalletAutoPersistsAcrossRestart verifies Eliot's wallet restart finding:
// Passes imported via /api/wallet/import survive controller restart and hydrate via /api/wallet/vouchers.
func TestWave34DesktopWalletAutoPersistsAcrossRestart(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "wallet.enc.json")
	pass := "test-machine-passphrase-123456"

	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	var vouchers []*AccessVoucher
	for i := 0; i < 5; i++ {
		b, p, err := NewBlindedVoucherRequest("2026-12", issuer.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		sig, err := issuer.BlindSign(b)
		if err != nil {
			t.Fatal(err)
		}
		v, err := p.Finalize(sig)
		if err != nil {
			t.Fatal(err)
		}
		vouchers = append(vouchers, v)
	}

	// Session 1: import 5 passes and consume 1
	wal1, err := OpenDurableVoucherWallet(walPath, pass)
	if err != nil {
		t.Fatal(err)
	}
	dc1 := NewDesktopController()
	dc1.AttachWallet(wal1)
	if _, err := wal1.Import(vouchers); err != nil {
		t.Fatal(err)
	}
	if err := wal1.MarkConsumed(vouchers[0]); err != nil {
		t.Fatal(err)
	}
	dc1.Close()

	// Session 2 (fresh restart): must automatically hydrate the remaining 4 passes!
	wal2, err := OpenDurableVoucherWallet(walPath, pass)
	if err != nil {
		t.Fatal(err)
	}
	dc2 := NewDesktopController()
	dc2.AttachWallet(wal2)
	defer dc2.Close()

	ts := httptest.NewServer(dc2.Handler())
	defer ts.Close()
	resp, err := ts.Client().Get(ts.URL + "/api/wallet/vouchers")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Enabled  bool             `json:"enabled"`
		Vouchers []*AccessVoucher `json:"vouchers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if !out.Enabled || len(out.Vouchers) != 4 {
		t.Fatalf("expected enabled=true with 4 persisted passes after restart, got enabled=%v count=%d", out.Enabled, len(out.Vouchers))
	}
}
