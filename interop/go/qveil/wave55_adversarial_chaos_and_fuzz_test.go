package qveil

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ============================================================================
// WAVE 55: ADVERSARIAL CHAOS, LEAK ORACLE, REKEY-UNDER-LOAD & NATIVE FUZZING
//
// Proactively hunts protocol, concurrency, leak, and wire-parsing bugs BEFORE
// any external tester or adversary can:
//   1. 3-hop QUIC Differential Oracle (parity with Direct OS TCP)
//   2. SPQR In-Band Post-Quantum Rekey DURING heavy bidirectional streaming
//   3. 20-Stream Mixed Chaos + Goroutine & Socket Leak Oracle
//   4. Hostile Wire-Protocol & Duplicate streamID Injection Torture
//   5. Wallet + BlindCreditLedger Torn-WAL Crash & Zombie-Replay Property Fuzzer
//   6. Native Go coverage-guided Fuzz targets (testing.F)
// ============================================================================

// 1. 3-hop QUIC Differential Oracle vs Direct TCP
func TestWave55ThreeHopQuicDifferentialOracle(t *testing.T) {
	pol := ExitPolicy{AllowLoopback: true}
	g, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	m, err := StartGuardQuic("127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	x, err := StartExitQuic("127.0.0.1:0", pol, true)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	vpn, err := StartClient3HopSOCKS5Quic(context.Background(), "127.0.0.1:0", g.Addr, m.Addr, x.Addr, ThreeHopOptions{PadCells: true})
	if err != nil {
		t.Fatal(err)
	}
	defer vpn.Close()

	progs := generateDifferentialPrograms(55555)[:10] // Core 6 + 4 randomized
	directDial := func(a string) (net.Conn, error) { return net.Dial("tcp", a) }
	q3Dial := func(a string) (net.Conn, error) { return dialSOCKS5(vpn.SOCKSAddr, a) }

	for _, p := range progs {
		p := p
		t.Run(p.name, func(t *testing.T) {
			oracleCli, oracleSrv := runDiffProgram(t, directDial, p)
			cli, srv := runDiffProgram(t, q3Dial, p)
			if p.expectClientErr && !cli.hadErr {
				t.Fatalf("[3hop_quic/%s] expected client crash error (oracle=%v), got clean EOF (%d bytes)", p.name, oracleCli.hadErr, cli.bytesRead)
			}
			if p.expectServerErr && !srv.hadErr {
				t.Fatalf("[3hop_quic/%s] expected server crash error (oracle=%v), got clean EOF (%d bytes)", p.name, oracleSrv.hadErr, srv.bytesRead)
			}
			if p.checkExactBytes {
				if cli.hadErr || cli.bytesRead != oracleCli.bytesRead || cli.hash != oracleCli.hash {
					t.Fatalf("[3hop_quic/%s] client mismatch: got=%d/%v want=%d/%v", p.name, cli.bytesRead, cli.errStr, oracleCli.bytesRead, oracleCli.errStr)
				}
				if srv.hadErr || srv.bytesRead != oracleSrv.bytesRead || srv.hash != oracleSrv.hash {
					t.Fatalf("[3hop_quic/%s] server mismatch: got=%d/%v want=%d/%v", p.name, srv.bytesRead, srv.errStr, oracleSrv.bytesRead, oracleSrv.errStr)
				}
			}
		})
	}
}

// 2. SPQR Post-Quantum Rekey DURING Heavy Concurrent Bidirectional Streaming
func TestWave55SPQRRekeyUnderHeavyBidirectionalLoad(t *testing.T) {
	pol := ExitPolicy{AllowLoopback: true}
	g, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	x, err := StartExit("127.0.0.1:0", pol, true)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	vpn, err := StartClientSOCKS5("127.0.0.1:0", g.Listener.Addr().String(), x.Listener.Addr().String(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer vpn.Close()

	// Echo-after-half-close server
	addr := wave53EndingServer(t, func(s *net.TCPConn) {
		defer s.Close()
		data, err := io.ReadAll(s)
		if err != nil {
			return
		}
		_, _ = s.Write(data)
	})

	stopRekey := make(chan struct{})
	var rekeyOK atomic.Int32
	rekeyDone := make(chan struct{})
	go func() {
		defer close(rekeyDone)
		for i := 0; i < 4; i++ {
			select {
			case <-stopRekey:
				return
			case <-time.After(15 * time.Millisecond):
				if err := vpn.TriggerRekey(); err == nil {
					rekeyOK.Add(1)
				}
			}
		}
	}()

	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := bytes.Repeat([]byte{byte('A' + idx)}, 512*1024) // 512 KiB each way
			c, err := dialSOCKS5(vpn.SOCKSAddr, addr)
			if err != nil {
				errCh <- fmt.Errorf("stream %d dial: %w", idx, err)
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			if _, err := c.Write(payload); err != nil {
				errCh <- fmt.Errorf("stream %d write: %w", idx, err)
				return
			}
			_ = c.(*net.TCPConn).CloseWrite()
			got, err := io.ReadAll(c)
			if err != nil || !bytes.Equal(got, payload) {
				errCh <- fmt.Errorf("stream %d echo mismatch: got=%d want=%d err=%v", idx, len(got), len(payload), err)
			}
		}(i)
	}
	wg.Wait()
	close(stopRekey)
	<-rekeyDone
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if rekeyOK.Load() == 0 {
		t.Fatal("expected at least 1 SPQR rekey during active streaming")
	}
	t.Logf("PASS: 4x 512KiB bidirectional streams intact across %d live SPQR PQ rekeys", rekeyOK.Load())
}

// 3. 20-Stream Concurrent Mixed Chaos + Goroutine & Server-Socket Leak Oracle
func TestWave55Concurrent20StreamChaosAndLeakOracle(t *testing.T) {
	pol := ExitPolicy{AllowLoopback: true}
	g, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	x, err := StartExit("127.0.0.1:0", pol, true)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	vpn, err := StartClientSOCKS5("127.0.0.1:0", g.Listener.Addr().String(), x.Listener.Addr().String(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer vpn.Close()

	var openServerConns atomic.Int32
	echoAddr := wave53EndingServer(t, func(s *net.TCPConn) {
		openServerConns.Add(1)
		defer openServerConns.Add(-1)
		defer s.Close()
		b, err := io.ReadAll(s)
		if err == nil {
			_, _ = s.Write(b)
		}
	})
	crashAddr := wave53EndingServer(t, func(s *net.TCPConn) {
		openServerConns.Add(1)
		defer openServerConns.Add(-1)
		_, _ = s.Write(make([]byte, 128*1024))
		time.Sleep(100 * time.Millisecond)
		_ = s.SetLinger(0)
		_ = s.Close()
	})
	bannerAddr := wave53EndingServer(t, func(s *net.TCPConn) {
		openServerConns.Add(1)
		defer openServerConns.Add(-1)
		_, _ = s.Write([]byte("fast-banner"))
		_ = s.Close()
	})

	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	var wg sync.WaitGroup
	errCh := make(chan error, 24)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			switch id % 4 {
			case 0: // Half-close 256 KiB echo
				c, err := dialSOCKS5(vpn.SOCKSAddr, echoAddr)
				if err != nil {
					errCh <- err
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				want := bytes.Repeat([]byte{byte(id + 1)}, 256*1024)
				_, _ = c.Write(want)
				_ = c.(*net.TCPConn).CloseWrite()
				got, err := io.ReadAll(c)
				if err != nil || !bytes.Equal(got, want) {
					errCh <- fmt.Errorf("chaos echo %d failed: got=%d err=%v", id, len(got), err)
				}
			case 1: // Server crash MUST return error
				c, err := dialSOCKS5(vpn.SOCKSAddr, crashAddr)
				if err != nil {
					errCh <- err
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				if _, err := io.Copy(io.Discard, c); err == nil {
					errCh <- fmt.Errorf("chaos crash %d returned false clean EOF", id)
				}
			case 2: // Fast banner-first
				c, err := dialSOCKS5(vpn.SOCKSAddr, bannerAddr)
				if err != nil {
					errCh <- err
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				got, err := io.ReadAll(c)
				if err != nil || string(got) != "fast-banner" {
					errCh <- fmt.Errorf("chaos banner %d failed: got=%q err=%v", id, string(got), err)
				}
			case 3: // Client crash mid-upload
				c, err := dialSOCKS5(vpn.SOCKSAddr, echoAddr)
				if err != nil {
					errCh <- err
					return
				}
				_, _ = c.Write(make([]byte, 32*1024))
				_ = c.(*net.TCPConn).SetLinger(0)
				_ = c.Close()
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Wait up to 3s for all server sockets & stream goroutines to drain cleanly
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && openServerConns.Load() > 0 {
		time.Sleep(50 * time.Millisecond)
	}
	if n := openServerConns.Load(); n != 0 {
		t.Fatalf("SOCKET LEAK: %d server connections still open after 20-stream chaos", n)
	}
	runtime.GC()
	time.Sleep(150 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+12 {
		t.Fatalf("GOROUTINE LEAK: baseline=%d after=%d (+%d)", baseGoroutines, afterGoroutines, afterGoroutines-baseGoroutines)
	}
	t.Logf("PASS: 20-stream chaos clean (openServerConns=0, goroutines %d -> %d)", baseGoroutines, afterGoroutines)
}

// 4. Hostile Wire-Protocol & Duplicate streamID Injection Torture
func TestWave55HostileWireProtocolAndDuplicateStreamID(t *testing.T) {
	pol := ExitPolicy{AllowLoopback: true}
	x, err := StartExit("127.0.0.1:0", pol, true)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()

	// Connect raw QIP-01 Session directly to Exit to inject hostile control frames
	rawConn, err := net.Dial("tcp", x.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	cliID, _ := GenerateScopedIdentity("hostile_client")
	sess, err := HandshakeInitiator(rawConn, cliID, true)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	targetAddr := wave53EndingServer(t, func(s *net.TCPConn) {
		defer s.Close()
		_, _ = io.Copy(s, s)
	})

	// Open sid=7 legitimately
	if err := sess.SendFrame(MsgStreamOpen, 7, []byte(targetAddr)); err != nil {
		t.Fatal(err)
	}
	mt, sid, _, _, err := sess.RecvFrame()
	if err != nil || mt != MsgStreamOpenOK || sid != 7 {
		t.Fatalf("expected MsgStreamOpenOK for sid=7, got mt=%d sid=%d err=%v", mt, sid, err)
	}

	// Inject hostile frames: duplicate sid=7, unknown sid=9999 data/reset, malformed windows
	_ = sess.SendFrame(MsgStreamWindow, 7, []byte{0, 0}) // truncated
	_ = sess.SendFrame(MsgStreamWindow, 7, []byte{0, 0, 0, 0}) // zero
	_ = sess.SendFrame(MsgStreamWindow, 7, []byte{0xFF, 0xFF, 0xFF, 0xFF}) // huge overflow
	_ = sess.SendFrame(MsgStreamData, 9999, []byte("ghost"))
	_ = sess.SendFrame(MsgStreamReset, 9999, nil)
	_ = sess.SendFrame(MsgStreamOpen, 7, []byte(targetAddr)) // DUPLICATE sid=7!

	mt, sid, payload, _, err := sess.RecvFrame()
	if err != nil || mt != MsgStreamOpenEr || sid != 7 {
		t.Fatalf("expected MsgStreamOpenEr for duplicate sid=7, got mt=%d sid=%d payload=%q err=%v", mt, sid, string(payload), err)
	}

	// Original sid=7 MUST STILL BE ALIVE AND ECHOING!
	if err := sess.SendFrame(MsgStreamData, 7, []byte("still-alive")); err != nil {
		t.Fatal(err)
	}
	for {
		mt, sid, payload, _, err := sess.RecvFrame()
		if err != nil {
			t.Fatalf("sid=7 died after hostile frames: %v", err)
		}
		if mt == MsgStreamData && sid == 7 && string(payload) == "still-alive" {
			break
		}
	}
}

// 5. Wallet & BlindCreditLedger Crash/Torn-WAL/Zombie-Replay Property Fuzzer
func TestWave55WalletAndLedgerCrashPropertyFuzzer(t *testing.T) {
	rng := rand.New(rand.NewSource(20261227))
	tmp := t.TempDir()
	walPath := filepath.Join(tmp, "fuzz_credits.wal")

	dir, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	ledger := NewBlindCreditLedger(dir)
	if err := ledger.AttachWAL(walPath); err != nil {
		t.Fatal(err)
	}

	mintNote := func(denom uint64) *DenominatedNote {
		pk, _ := dir.PublicKey(denom)
		b, p, _ := NewBlindedVoucherRequest("2026-12", pk)
		sig, _ := dir.Issuers[denom].BlindSign(b)
		v, _ := p.Finalize(sig)
		return &DenominatedNote{Denomination: denom, Voucher: v}
	}

	var spentNotes []*DenominatedNote
	for step := 0; step < 30; step++ {
		note := mintNote(Denom1Dollar)
		res, err := ledger.Reserve("fuzz_svc", []*DenominatedNote{note}, Denom10Cents)
		if err != nil {
			t.Fatalf("step %d reserve failed: %v", step, err)
		}
		spentNotes = append(spentNotes, note)
		debit := uint64(rng.Intn(int(Denom1Dollar)))
		if _, err := ledger.Settle(res.ID, debit, nil); err != nil {
			t.Fatalf("step %d settle failed: %v", step, err)
		}

		// Periodically inject torn WAL tail bytes & restart ledger!
		if step%7 == 0 {
			f, err := os.OpenFile(walPath, os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString(`{"kind":"settle","corrupted_torn_tail`)
			_ = f.Close()

			ledger = NewBlindCreditLedger(dir)
			if err := ledger.AttachWAL(walPath); err != nil {
				t.Fatalf("step %d WAL torn-tail recovery failed: %v", step, err)
			}
			// Every previously spent note MUST STILL be rejected after crash-restart!
			replayNote := spentNotes[rng.Intn(len(spentNotes))]
			if _, err := ledger.Reserve("fuzz_svc", []*DenominatedNote{replayNote}, Denom1Cent); err == nil {
				t.Fatalf("step %d ZOMBIE REPLAY BUG: spent note accepted after torn-WAL restart!", step)
			}
		}
	}
	if _, _, _, _, err := ledger.AuditValueConservation(); err != nil {
		t.Fatalf("conservation audit failed: %v", err)
	}
}

// 6. Native Go coverage-guided fuzzer for wire codecs & M31 Circle-STARK FRI verifier
func FuzzQVeilWireCodecsAndM31FRI(f *testing.F) {
	f.Add([]byte{0, 0, 1, 0})
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	f.Add([]byte(`{"spend":{"debit":1}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeStreamWindow(data)
		var fri M31CircleFRISpendProof
		if json.Unmarshal(data, &fri) == nil {
			_ = VerifyM31CircleFRISpend(&fri, [4]M31{1, 2, 3, 4})
		}
	})
}
