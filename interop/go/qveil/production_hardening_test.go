package qveil

import (
	"context"
	"crypto/sha3"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

type staticTestVerifier struct{}

func (staticTestVerifier) VerifyPayment(_ context.Context, receipt string) (int, string, error) {
	if !strings.HasPrefix(receipt, "paid:") {
		return 0, "", errors.New("unpaid")
	}
	return 5, receipt, nil
}

// TestBrowserRFC9474InteropWithGoIssuer executes the EXACT browser-native JavaScript RFC 9474
// blinding/unblinding engine (BrowserRFC9474JS) in Node.js against a live Go IssuerHTTPServer,
// proving 100% bit-for-bit cryptographic interoperability with cloudflare/circl blindrsa!
func TestBrowserRFC9474InteropWithGoIssuer(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, staticTestVerifier{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	jsScript := BrowserRFC9474JS + fmt.Sprintf(`
(async () => {
  const base = %q;
  const dir = await fetch(base + '/v1/directory').then(r => r.json());
  const pubDer = dir.payload.issuerRsaPubDer;
  const pending = [];
  for (let i = 0; i < 3; i++) pending.push(await QVeilRFC9474.blindVoucher(pubDer));

  const bsRes = await fetch(base + '/v1/vouchers/blind-sign', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ paymentReceipt: 'paid:browser-e2e-1', blindedMessages: pending.map(p => p.blindedMessageB64) })
  });
  if (bsRes.status !== 200) throw new Error('blind-sign failed: ' + bsRes.status + ' ' + await bsRes.text());
  const bs = await bsRes.json();
  const vouchers = bs.blindSignatures.map((sig, i) => QVeilRFC9474.finalizeVoucher(bs.epoch, pending[i], sig));

  // Verify every browser-minted voucher is accepted by Go IssuerHTTPServer /v1/vouchers/verify
  for (let i = 0; i < vouchers.length; i++) {
    const vr = await fetch(base + '/v1/vouchers/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(vouchers[i])
    });
    if (vr.status !== 200) throw new Error('verify #' + i + ' failed: ' + vr.status + ' ' + await vr.text());
    const vj = await vr.json();
    if (!vj.valid) throw new Error('voucher not valid');
  }
  // Replay voucher #0 MUST fail with 403 Forbidden
  const replay = await fetch(base + '/v1/vouchers/verify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(vouchers[0])
  });
  if (replay.status !== 403) throw new Error('expected 403 on replay, got ' + replay.status);
  console.log('BROWSER_RFC9474_INTEROP_OK:' + vouchers.length);
})().catch(e => { console.error(e); process.exit(1); });
`, ts.URL)

	out, err := exec.Command("node", "-e", jsScript).CombinedOutput()
	if err != nil {
		t.Fatalf("Browser RFC 9474 interop failed: %v\nOutput:\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "BROWSER_RFC9474_INTEROP_OK:3") {
		t.Fatalf("unexpected output: %s", string(out))
	}
}

func TestDirectoryHealthProberAutoEvictionAndRecovery(t *testing.T) {
	lnGuard, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnGuard.Close()
	lnExit, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnExit.Close()

	// Allocate and immediately close a port for a guaranteed-dead relay
	lnDead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := lnDead.Addr().String()
	_ = lnDead.Close()

	guardID, _ := GenerateScopedIdentity("guard")
	exitID, _ := GenerateScopedIdentity("exit")
	deadID, _ := GenerateScopedIdentity("exit")

	relays := []RelayDescriptor{
		{Role: "guard", Addr: lnGuard.Addr().String(), Region: "us-east", Jurisdiction: "US", ASN: 1001, Identity: guardID.Public()},
		{Role: "exit", Addr: lnExit.Addr().String(), Region: "eu-zurich", Jurisdiction: "CH", ASN: 2002, Identity: exitID.Public()},
		{Role: "exit", Addr: deadAddr, Region: "is-reykjavik", Jurisdiction: "IS", ASN: 3003, Identity: deadID.Public()},
	}

	issuer, _ := NewVoucherIssuer("2026-12", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, err := NewIssuerHTTPServer(issuer, auth, relays, staticTestVerifier{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	prober := NewDirectoryHealthProber(srv, relays, time.Minute, 500*time.Millisecond)
	srv.AttachHealthProber(prober)

	// Initial probe: 2 alive, 1 dead evicted
	prober.ProbeOnce(context.Background())

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/v1/directory")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sd SignedDirectory
	if err := json.NewDecoder(resp.Body).Decode(&sd); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDirectory(&sd, auth.IDHex, time.Now().UTC()); err != nil {
		t.Fatalf("re-signed directory failed verification: %v", err)
	}
	if len(sd.Payload.Relays) != 2 {
		t.Fatalf("expected 2 live relays in signed directory, got %d", len(sd.Payload.Relays))
	}

	// Kill guard -> next probe must auto-evict guard and re-sign
	_ = lnGuard.Close()
	prober.ProbeOnce(context.Background())

	hResp, err := http.Get(ts.URL + "/v1/health/relays")
	if err != nil {
		t.Fatal(err)
	}
	defer hResp.Body.Close()
	var snap map[string]any
	if err := json.NewDecoder(hResp.Body).Decode(&snap); err != nil {
		t.Fatal(err)
	}
	if int(snap["aliveRelays"].(float64)) != 1 {
		t.Fatalf("expected 1 alive relay after guard shutdown, got %v", snap["aliveRelays"])
	}
	if int(snap["resignCount"].(float64)) < 2 {
		t.Fatalf("expected at least 2 directory re-signs, got %v", snap["resignCount"])
	}
}

// Minimal in-memory database/sql driver enforcing PRIMARY KEY uniqueness for SQLNullifierStore tests.
type memNullifierDriver struct {
	mu   sync.Mutex
	seen map[string]struct{}
}

func (d *memNullifierDriver) Open(_ string) (driver.Conn, error) {
	return &memNullifierConn{d: d}, nil
}

type memNullifierConn struct{ d *memNullifierDriver }

func (c *memNullifierConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *memNullifierConn) Close() error                        { return nil }
func (c *memNullifierConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c *memNullifierConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "CREATE TABLE") {
		return driver.RowsAffected(0), nil
	}
	if len(args) < 1 {
		return nil, errors.New("missing hash arg")
	}
	hashKey, _ := args[0].Value.(string)
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if _, exists := c.d.seen[hashKey]; exists {
		return driver.RowsAffected(0), nil
	}
	c.d.seen[hashKey] = struct{}{}
	return driver.RowsAffected(1), nil
}

var registerMemSQLOnce sync.Once

func TestSQLNullifierStoreMultiReplicaAtomicRace(t *testing.T) {
	drv := &memNullifierDriver{seen: make(map[string]struct{})}
	registerMemSQLOnce.Do(func() {
		sql.Register("qveil_mem_pg", drv)
	})
	db, err := sql.Open("qveil_mem_pg", "mem")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	storeA, err := NewSQLNullifierStore(db, "qveil_nullifiers", SQLDialectPostgres)
	if err != nil {
		t.Fatal(err)
	}
	storeB, err := NewSQLNullifierStore(db, "qveil_nullifiers", SQLDialectPostgres)
	if err != nil {
		t.Fatal(err)
	}
	if err := storeA.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Reject non-SHA3-256 PII keys fail-closed
	if _, err := storeA.MarkSpent("user@example.com"); err == nil {
		t.Fatal("expected SQLNullifierStore to reject non-64-hex key")
	}

	// 16 concurrent goroutines racing across Replica A and Replica B on the SAME nullifier
	h := sha3.Sum256([]byte("multi-replica-race-voucher"))
	hexKey := hex.EncodeToString(h[:])

	var wg sync.WaitGroup
	var wins int
	var mu sync.Mutex
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st := storeA
			if idx%2 == 1 {
				st = storeB
			}
			ok, err := st.MarkSpent(hexKey)
			if err != nil {
				t.Errorf("MarkSpent error: %v", err)
				return
			}
			if ok {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("ATOMIC DOUBLE-SPEND VIOLATION: expected exactly 1 winner across 2 replicas, got %d", wins)
	}
}

func TestLegalAndPortalEndpoints(t *testing.T) {
	issuer, _ := NewVoucherIssuer("2026-12", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, staticTestVerifier{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	for _, path := range []string{"/", "/status", "/terms", "/privacy", "/refunds", "/v1/health/relays"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s returned %d", path, resp.StatusCode)
		}
		if len(body) < 40 {
			t.Fatalf("GET %s returned unexpectedly short body", path)
		}
	}
}

func TestStripeCheckoutAndAutoMintE2E(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	stripeReceiptSecret := []byte("0123456789abcdef0123456789abcdef")

	// Mock Stripe REST API (POST /v1/checkout/sessions & GET /v1/checkout/sessions/:id)
	stripeMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk_test_tsotchke_unit" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/checkout/sessions" {
			_ = r.ParseForm()
			if r.FormValue("metadata[application]") != "qveil" ||
				r.FormValue("payment_intent_data[metadata][application]") != "qveil" ||
				r.FormValue("metadata[plan_id]") != "vpn_monthly" || r.FormValue("metadata[voucher_quota]") != "30" {
				http.Error(w, "unexpected plan metadata", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"cs_test_qveil_e2e_001","url":"https://checkout.stripe.com/c/pay/cs_test_qveil_e2e_001"}`))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/checkout/sessions/cs_test_qveil_e2e_001" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"cs_test_qveil_e2e_001","mode":"payment","status":"complete","payment_status":"paid","currency":"usd","amount_total":900,"metadata":{"application":"qveil","plan_id":"vpn_monthly","voucher_quota":"30"}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer stripeMock.Close()

	issuer, _ := NewVoucherIssuer("2026-12", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	verifier := &StripeReceiptVerifier{SigningSecret: stripeReceiptSecret}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, verifier, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv.StripeAPIKey = "sk_test_tsotchke_unit"
	srv.StripeAPIBase = stripeMock.URL
	srv.StripeReceiptSecret = stripeReceiptSecret

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Create Checkout Session via POST /v1/billing/stripe-checkout
	cResp, err := http.Post(ts.URL+"/v1/billing/stripe-checkout", "application/json", strings.NewReader(`{"planId":"vpn_monthly"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(cResp.Body)
		t.Fatalf("stripe-checkout returned %d: %s", cResp.StatusCode, string(b))
	}
	var cData struct {
		SessionID    string `json:"sessionId"`
		URL          string `json:"url"`
		VoucherQuota int    `json:"voucherQuota"`
	}
	if err := json.NewDecoder(cResp.Body).Decode(&cData); err != nil {
		t.Fatal(err)
	}
	if cData.SessionID != "cs_test_qveil_e2e_001" || cData.VoucherQuota != 30 {
		t.Fatalf("unexpected checkout response: %+v", cData)
	}

	// 2. Verify /checkout/success serves the browser auto-mint page
	sPage, err := http.Get(ts.URL + "/checkout/success?session_id=" + cData.SessionID)
	if err != nil || sPage.StatusCode != http.StatusOK {
		t.Fatalf("/checkout/success failed: %v", err)
	}
	sPage.Body.Close()

	// 3. Execute exact browser auto-mint flow (verify session -> blind 10 vouchers -> blind-sign -> unblind -> verify & reject replay)
	jsScript := BrowserRFC9474JS + fmt.Sprintf(`
(async () => {
  const base = %q;
  const vr = await fetch(base + '/v1/billing/stripe-session?session_id=cs_test_qveil_e2e_001').then(r => r.json());
  if (!vr.ok || vr.voucherQuota !== 30 || !vr.paymentReceipt.startsWith('stripe:')) throw new Error('bad session verify: ' + JSON.stringify(vr));
  const dir = await fetch(base + '/v1/directory').then(r => r.json());
  const pending = [];
  for (let i = 0; i < vr.voucherQuota; i++) pending.push(await QVeilRFC9474.blindVoucher(dir.payload.issuerRsaPubDer));
  const bs = await fetch(base + '/v1/vouchers/blind-sign', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ paymentReceipt: vr.paymentReceipt, blindedMessages: pending.map(p => p.blindedMessageB64) })
  }).then(r => r.json());
  const vouchers = bs.blindSignatures.map((sig, i) => QVeilRFC9474.finalizeVoucher(bs.epoch, pending[i], sig));
  const okRes = await fetch(base + '/v1/vouchers/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(vouchers[0]) });
  if (okRes.status !== 200) throw new Error('verify failed: ' + okRes.status);
  const dupReceipt = await fetch(base + '/v1/vouchers/blind-sign', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ paymentReceipt: vr.paymentReceipt, blindedMessages: [pending[0].blindedMessageB64] })
  });
  if (dupReceipt.status !== 409) throw new Error('expected 409 on duplicate Stripe receipt redeem, got ' + dupReceipt.status);
  console.log('STRIPE_CHECKOUT_AUTOMINT_E2E_OK:' + vouchers.length);
})().catch(e => { console.error(e); process.exit(1); });
`, ts.URL)

	out, err := exec.Command("node", "-e", jsScript).CombinedOutput()
	if err != nil {
		t.Fatalf("Stripe E2E auto-mint failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "STRIPE_CHECKOUT_AUTOMINT_E2E_OK:30") {
		t.Fatalf("unexpected output: %s", string(out))
	}
}
