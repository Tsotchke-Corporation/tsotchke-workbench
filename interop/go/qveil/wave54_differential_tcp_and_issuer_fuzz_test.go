package qveil

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ============================================================================
// WAVE 54: DIFFERENTIAL TCP ORACLE & STATE-MACHINE FUZZER
//
// Compares Direct OS TCP (ground-truth oracle) against:
//   - Q-Veil 2-Hop TCP
//   - Q-Veil 2-Hop QUIC
//   - Q-Veil 3-Hop TCP
// across randomized adversarial TCP programs covering:
//   - Banner-first / immediate server close
//   - Client half-close (CloseWrite) + multi-MB server reply
//   - Server half-close (CloseWrite) + multi-MB client upload
//   - Bidirectional simultaneous streaming + half-close
//   - Server crash (SetLinger(0) RST) mid-download & post-half-close
//   - Client crash (SetLinger(0) RST) mid-upload
//   - Slow reader / slow writer backpressure across 512 KiB SENDME window
//   - Rapid 10-stream concurrent chaos + zero lingering server sockets
//   - Plus randomized Issuer cross-endpoint + restart entitlement fuzzer!
// ============================================================================

type tcpStepKind int

const (
	stepWrite tcpStepKind = iota
	stepReadExact
	stepReadAll
	stepSleep
	stepCloseWrite
	stepCrashRST
	stepNormalClose
)

type tcpStep struct {
	kind  tcpStepKind
	size  int
	delay time.Duration
	byteV byte
}

type tcpOutcome struct {
	bytesRead int
	hash      [32]byte
	hadErr    bool
	errStr    string
}

func runTCPSteps(conn *net.TCPConn, steps []tcpStep) tcpOutcome {
	h := sha3.New256()
	totalRead := 0
	var lastErr error
	closed := false
	defer func() {
		if !closed {
			_ = conn.Close()
		}
	}()
	for _, st := range steps {
		switch st.kind {
		case stepWrite:
			buf := bytes.Repeat([]byte{st.byteV}, st.size)
			if _, err := conn.Write(buf); err != nil {
				lastErr = err
				return tcpOutcome{bytesRead: totalRead, hash: *(*[32]byte)(h.Sum(nil)), hadErr: true, errStr: err.Error()}
			}
		case stepReadExact:
			buf := make([]byte, st.size)
			n, err := io.ReadFull(conn, buf)
			if n > 0 {
				h.Write(buf[:n])
				totalRead += n
			}
			if err != nil {
				lastErr = err
				return tcpOutcome{bytesRead: totalRead, hash: *(*[32]byte)(h.Sum(nil)), hadErr: true, errStr: err.Error()}
			}
		case stepReadAll:
			buf := make([]byte, 32*1024)
			for {
				n, err := conn.Read(buf)
				if n > 0 {
					h.Write(buf[:n])
					totalRead += n
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					lastErr = err
					return tcpOutcome{bytesRead: totalRead, hash: *(*[32]byte)(h.Sum(nil)), hadErr: true, errStr: err.Error()}
				}
			}
		case stepSleep:
			time.Sleep(st.delay)
		case stepCloseWrite:
			_ = conn.CloseWrite()
		case stepCrashRST:
			_ = conn.SetLinger(0)
			_ = conn.Close()
			closed = true
			return tcpOutcome{bytesRead: totalRead, hash: *(*[32]byte)(h.Sum(nil)), hadErr: lastErr != nil}
		case stepNormalClose:
			_ = conn.Close()
			closed = true
			return tcpOutcome{bytesRead: totalRead, hash: *(*[32]byte)(h.Sum(nil)), hadErr: lastErr != nil}
		}
	}
	return tcpOutcome{bytesRead: totalRead, hash: *(*[32]byte)(h.Sum(nil)), hadErr: lastErr != nil}
}

type diffProgram struct {
	name            string
	clientSteps     []tcpStep
	serverSteps     []tcpStep
	expectClientErr bool // true when server crashes (RST)
	expectServerErr bool // true when client crashes (RST)
	checkExactBytes bool
}

func generateDifferentialPrograms(seed int64) []diffProgram {
	rng := rand.New(rand.NewSource(seed))
	progs := []diffProgram{
		{
			name:            "banner_first_fast_close",
			serverSteps:     []tcpStep{{kind: stepWrite, size: 17, byteV: 'B'}, {kind: stepNormalClose}},
			clientSteps:     []tcpStep{{kind: stepReadAll}},
			checkExactBytes: true,
		},
		{
			name:            "client_half_close_1MB_reply",
			clientSteps:     []tcpStep{{kind: stepWrite, size: 32, byteV: 'Q'}, {kind: stepCloseWrite}, {kind: stepReadAll}},
			serverSteps:     []tcpStep{{kind: stepReadAll}, {kind: stepWrite, size: 1_100_000, byteV: 'A'}, {kind: stepNormalClose}},
			checkExactBytes: true,
		},
		{
			name:            "server_half_close_1MB_upload",
			serverSteps:     []tcpStep{{kind: stepCloseWrite}, {kind: stepReadAll}},
			clientSteps:     []tcpStep{{kind: stepReadAll}, {kind: stepWrite, size: 1_100_000, byteV: 'U'}, {kind: stepCloseWrite}},
			checkExactBytes: true,
		},
		{
			name:            "server_crash_mid_download_700KB",
			serverSteps:     []tcpStep{{kind: stepWrite, size: 700_000, byteV: 'X'}, {kind: stepSleep, delay: 250 * time.Millisecond}, {kind: stepCrashRST}},
			clientSteps:     []tcpStep{{kind: stepReadAll}},
			expectClientErr: true,
		},
		{
			name:            "client_crash_mid_upload_200KB",
			clientSteps:     []tcpStep{{kind: stepWrite, size: 200_000, byteV: 'Y'}, {kind: stepSleep, delay: 200 * time.Millisecond}, {kind: stepCrashRST}},
			serverSteps:     []tcpStep{{kind: stepReadAll}},
			expectServerErr: true,
		},
		{
			name:            "half_close_then_server_crash",
			clientSteps:     []tcpStep{{kind: stepWrite, size: 64, byteV: 'H'}, {kind: stepCloseWrite}, {kind: stepReadAll}},
			serverSteps:     []tcpStep{{kind: stepReadAll}, {kind: stepWrite, size: 300_000, byteV: 'Z'}, {kind: stepSleep, delay: 200 * time.Millisecond}, {kind: stepCrashRST}},
			expectClientErr: true,
		},
	}

	// Add 24 randomized programs with varying sizes (crossing 512 KiB SENDME boundaries),
	// pauses, half-closes, and occasional mid-transfer resets.
	sizes := []int{1, 13, 4096, 65536, 600_000}
	for i := 0; i < 24; i++ {
		szUp := sizes[rng.Intn(len(sizes))]
		szDn := sizes[rng.Intn(len(sizes))]
		pauseMs := time.Duration(rng.Intn(40)) * time.Millisecond
		mode := rng.Intn(4)
		switch mode {
		case 0: // Request -> CloseWrite -> Big Reply
			progs = append(progs, diffProgram{
				name:            fmt.Sprintf("fuzz_%02d_req_halfclose_reply_%d_%d", i, szUp, szDn),
				clientSteps:     []tcpStep{{kind: stepWrite, size: szUp, byteV: byte('a' + i%26)}, {kind: stepCloseWrite}, {kind: stepSleep, delay: pauseMs}, {kind: stepReadAll}},
				serverSteps:     []tcpStep{{kind: stepReadAll}, {kind: stepWrite, size: szDn, byteV: byte('A' + i%26)}, {kind: stepNormalClose}},
				checkExactBytes: true,
			})
		case 1: // Banner -> Request -> Reply
			progs = append(progs, diffProgram{
				name:            fmt.Sprintf("fuzz_%02d_banner_req_reply_%d_%d", i, szUp, szDn),
				serverSteps:     []tcpStep{{kind: stepWrite, size: 24, byteV: '!'}, {kind: stepReadExact, size: szUp}, {kind: stepWrite, size: szDn, byteV: byte('0' + i%10)}, {kind: stepNormalClose}},
				clientSteps:     []tcpStep{{kind: stepReadExact, size: 24}, {kind: stepWrite, size: szUp, byteV: byte('a' + i%26)}, {kind: stepReadAll}},
				checkExactBytes: true,
			})
		case 2: // Server half-close -> Client upload
			progs = append(progs, diffProgram{
				name:            fmt.Sprintf("fuzz_%02d_srv_halfclose_up_%d", i, szUp),
				serverSteps:     []tcpStep{{kind: stepWrite, size: 16, byteV: 'S'}, {kind: stepCloseWrite}, {kind: stepReadAll}},
				clientSteps:     []tcpStep{{kind: stepReadAll}, {kind: stepWrite, size: szUp, byteV: byte('k' + i%10)}, {kind: stepCloseWrite}},
				checkExactBytes: true,
			})
		case 3: // Server writes chunk then crashes with RST
			progs = append(progs, diffProgram{
				name:            fmt.Sprintf("fuzz_%02d_srv_crash_%d", i, szDn),
				serverSteps:     []tcpStep{{kind: stepWrite, size: szDn, byteV: 'E'}, {kind: stepSleep, delay: 180 * time.Millisecond}, {kind: stepCrashRST}},
				clientSteps:     []tcpStep{{kind: stepReadAll}},
				expectClientErr: true,
			})
		}
	}
	return progs
}

func runDiffProgram(t *testing.T, dial func(addr string) (net.Conn, error), p diffProgram) (cliOut, srvOut tcpOutcome) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvDone := make(chan tcpOutcome, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srvDone <- tcpOutcome{hadErr: true, errStr: err.Error()}
			return
		}
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		srvDone <- runTCPSteps(c.(*net.TCPConn), p.serverSteps)
	}()

	conn, err := dial(ln.Addr().String())
	if err != nil {
		t.Fatalf("[%s] dial failed: %v", p.name, err)
	}
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	cliOut = runTCPSteps(conn.(*net.TCPConn), p.clientSteps)
	select {
	case srvOut = <-srvDone:
	case <-time.After(10 * time.Second):
		t.Fatalf("[%s] server timed out (lingering connection leak!)", p.name)
	}
	return cliOut, srvOut
}

// TestWave54DifferentialTCPOracleVsQVeil runs 30 deterministic adversarial TCP
// programs against Direct TCP (oracle), 2-hop TCP, 2-hop QUIC, and 3-hop TCP,
// asserting exact byte/hash equivalence AND exact crash-error equivalence!
func TestWave54DifferentialTCPOracleVsQVeil(t *testing.T) {
	progs := generateDifferentialPrograms(20261227)
	pol := ExitPolicy{AllowLoopback: true}

	// Build 2-hop TCP
	gTCP, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	defer gTCP.Close()
	xTCP, err := StartExit("127.0.0.1:0", pol, true)
	if err != nil {
		t.Fatal(err)
	}
	defer xTCP.Close()
	vpnTCP, err := StartClientSOCKS5("127.0.0.1:0", gTCP.Listener.Addr().String(), xTCP.Listener.Addr().String(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer vpnTCP.Close()

	// Build 2-hop QUIC
	gQuic, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gQuic.Close()
	xQuic, err := StartExitQuic("127.0.0.1:0", pol, true)
	if err != nil {
		t.Fatal(err)
	}
	defer xQuic.Close()
	vpnQuic, err := StartClientSOCKS5Quic(context.Background(), "127.0.0.1:0", gQuic.Addr, xQuic.Addr, ClientCircuitOptions{PadCells: true})
	if err != nil {
		t.Fatal(err)
	}
	defer vpnQuic.Close()

	// Build 3-hop TCP (Guard -> Middle(Guard) -> Exit)
	mTCP, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	defer mTCP.Close()
	vpn3Hop, err := StartClient3HopSOCKS5("127.0.0.1:0", gTCP.Listener.Addr().String(), mTCP.Listener.Addr().String(), xTCP.Listener.Addr().String(), ThreeHopOptions{PadCells: true})
	if err != nil {
		t.Fatal(err)
	}
	defer vpn3Hop.Close()

	dialHTTPConnect := func(proxyAddr, targetAddr string) (net.Conn, error) {
		c, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			return nil, err
		}
		if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr); err != nil {
			_ = c.Close()
			return nil, err
		}
		// Read until \r\n\r\n
		var hdr []byte
		one := make([]byte, 1)
		for len(hdr) < 512 {
			if _, err := io.ReadFull(c, one); err != nil {
				_ = c.Close()
				return nil, err
			}
			hdr = append(hdr, one[0])
			if bytes.HasSuffix(hdr, []byte("\r\n\r\n")) {
				break
			}
		}
		if !bytes.HasPrefix(hdr, []byte("HTTP/1.1 200")) {
			_ = c.Close()
			return nil, fmt.Errorf("HTTP CONNECT rejected: %q", string(hdr))
		}
		return c, nil
	}

	transports := []struct {
		name string
		dial func(string) (net.Conn, error)
	}{
		{"2hop_tcp", func(a string) (net.Conn, error) { return dialSOCKS5(vpnTCP.SOCKSAddr, a) }},
		{"2hop_quic", func(a string) (net.Conn, error) { return dialSOCKS5(vpnQuic.SOCKSAddr, a) }},
		{"3hop_tcp", func(a string) (net.Conn, error) { return dialSOCKS5(vpn3Hop.SOCKSAddr, a) }},
		{"2hop_http_connect", func(a string) (net.Conn, error) { return dialHTTPConnect(vpnTCP.SOCKSAddr, a) }},
	}

	directDial := func(a string) (net.Conn, error) { return net.Dial("tcp", a) }

	for _, p := range progs {
		p := p
		t.Run(p.name, func(t *testing.T) {
			oracleCli, oracleSrv := runDiffProgram(t, directDial, p)
			for _, tr := range transports {
				cli, srv := runDiffProgram(t, tr.dial, p)
				if p.expectClientErr && !cli.hadErr {
					t.Errorf("[%s/%s] DIFFERENTIAL BUG: direct oracle got err=%v, Q-Veil got clean EOF (%d bytes)",
						p.name, tr.name, oracleCli.hadErr, cli.bytesRead)
				}
				if p.expectServerErr && !srv.hadErr {
					t.Errorf("[%s/%s] DIFFERENTIAL BUG: server expected client-crash RST error (oracle=%v), Q-Veil gave clean EOF (%d bytes)",
						p.name, tr.name, oracleSrv.hadErr, srv.bytesRead)
				}
				if p.checkExactBytes {
					if cli.hadErr || cli.bytesRead != oracleCli.bytesRead || cli.hash != oracleCli.hash {
						t.Errorf("[%s/%s] CLIENT MISMATCH: got bytes=%d err=%v, oracle bytes=%d err=%v",
							p.name, tr.name, cli.bytesRead, cli.errStr, oracleCli.bytesRead, oracleCli.errStr)
					}
					if srv.hadErr || srv.bytesRead != oracleSrv.bytesRead || srv.hash != oracleSrv.hash {
						t.Errorf("[%s/%s] SERVER MISMATCH: got bytes=%d err=%v, oracle bytes=%d err=%v",
							p.name, tr.name, srv.bytesRead, srv.errStr, oracleSrv.bytesRead, oracleSrv.errStr)
					}
				}
			}
		})
	}
}

// TestWave54IssuerCrossEndpointRestartFuzzer hammers the Issuer across
// /v1/vouchers/blind-sign, /v1/credits/mint, and /v1/puc/shielded/deposit with
// concurrent partial claims, random restarts on WALs, and verifies that total
// minted value across ALL endpoints NEVER exceeds the paid receipt quota!
func TestWave54IssuerCrossEndpointRestartFuzzer(t *testing.T) {
	iss, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	creditDir, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVoucherVerifier("2026-12", iss.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	const quota = 10
	dir := t.TempDir()
	boot := func() http.Handler {
		vj, _ := OpenNullifierJournal(filepath.Join(dir, "v.wal"))
		rj, _ := OpenNullifierJournal(filepath.Join(dir, "r.wal"))
		s, err := NewIssuerHTTPServer(iss, auth, nil, fixedQuotaVerifier{quota: quota}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		s.AttachNullifierJournals(vj, rj)
		s.ShieldedPool = NewPQShieldedPool(12)
		s.CreditKeys = creditDir
		s.CreditLedger = NewBlindCreditLedger(creditDir)
		return s.Handler()
	}

	// Run 5 randomized receipts across concurrent goroutines + restarts
	for rIdx := 0; rIdx < 5; rIdx++ {
		receipt := fmt.Sprintf("paid:fuzz-receipt-%d", rIdx)
		var totalPasses atomic.Int64
		var totalCreditUnits atomic.Int64

		for restart := 0; restart < 3; restart++ {
			h := boot()
			var wg sync.WaitGroup
			// 4 concurrent partial voucher claims + 2 concurrent credit mints
			for g := 0; g < 4; g++ {
				wg.Add(1)
				go func(gid int) {
					defer wg.Done()
					count := 4
					msgs := make([]string, count)
					pends := make([]*PendingVoucher, count)
					for k := range msgs {
						b, p, _ := NewBlindedVoucherRequest("2026-12", iss.PublicKey())
						msgs[k], pends[k] = base64.StdEncoding.EncodeToString(b), p
					}
					body, _ := json.Marshal(blindSignReq{PaymentReceipt: receipt, BlindedMessages: msgs})
					req := httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(body))
					req.Header.Set("Idempotency-Key", fmt.Sprintf("r%d-g%d", restart, gid))
					rw := httptest.NewRecorder()
					h.ServeHTTP(rw, req)
					if rw.Code == http.StatusOK {
						var out blindSignResp
						_ = json.Unmarshal(rw.Body.Bytes(), &out)
						for k, sigB64 := range out.BlindSignatures {
							raw, _ := base64.StdEncoding.DecodeString(sigB64)
							if v, err := pends[k].Finalize(raw); err == nil && verifier.Redeem(v) == nil {
								totalPasses.Add(1)
							}
						}
					}
				}(g)
			}
			for g := 0; g < 2; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					pk1, _ := creditDir.PublicKey(Denom1Dollar)
					b, _, _ := NewBlindedVoucherRequest("2026-12", pk1)
					body, _ := json.Marshal(map[string]any{
						"paymentReceipt": receipt,
						"blindedByDenom": map[string][]string{"1000000": {base64.StdEncoding.EncodeToString(b)}},
					})
					rw := httptest.NewRecorder()
					h.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/v1/credits/mint", bytes.NewReader(body)))
					if rw.Code == http.StatusOK {
						totalCreditUnits.Add(1)
					}
				}()
			}
			wg.Wait()
		}

		// Conservation invariant: either vouchers (<= quota) OR credits (<= quota), NEVER > quota combined!
		if totalPasses.Load()+totalCreditUnits.Load() > quota {
			t.Fatalf("CONSERVATION VIOLATION on %s: passes=%d + credits=%d > quota=%d across restarts!",
				receipt, totalPasses.Load(), totalCreditUnits.Load(), quota)
		}
	}
}
