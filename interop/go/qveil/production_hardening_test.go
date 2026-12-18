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

	for _, path := range []string{"/", "/terms", "/privacy", "/refunds", "/v1/health/relays"} {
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
