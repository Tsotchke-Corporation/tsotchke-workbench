package qveil

import (
	"context"
	"crypto/sha3"
	"io"
	"net"
	"testing"
	"time"
)

// TestWave45TCPHalfCloseUploadPreservesServerReply proves that when a client uploads
// 2 MB over Q-Veil (TCP or QUIC), calls CloseWrite() (TCP FIN on upload like nc/git/HTTP1.0),
// and waits for the server's reply, the Exit drains the upload, sends FIN to the origin,
// and streams the complete SHA3-256 reply back without truncation or RST!
func TestWave45TCPHalfCloseUploadPreservesServerReply(t *testing.T) {
	for _, quic := range []bool{false, true} {
		name := "tcp"
		if quic {
			name = "quic"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			// Origin server reads UNTIL EOF (requires real TCP FIN from Exit!), then sends SHA3-256 hash
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				h := sha3.New256()
				_, _ = io.Copy(h, c)
				_, _ = c.Write(h.Sum(nil))
			}()

			pol := ExitPolicy{AllowLoopback: true}
			var vpn *ClientVPN
			if quic {
				g, err := StartGuardQuic("127.0.0.1:0", true, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer g.Close()
				x, err := StartExitQuic("127.0.0.1:0", pol, true)
				if err != nil {
					t.Fatal(err)
				}
				defer x.Close()
				vpn, err = StartClientSOCKS5Quic(context.Background(), "127.0.0.1:0", g.Addr, x.Addr, ClientCircuitOptions{PadCells: true})
				if err != nil {
					t.Fatal(err)
				}
			} else {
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
				vpn, err = StartClientSOCKS5("127.0.0.1:0", g.Listener.Addr().String(), x.Listener.Addr().String(), true)
				if err != nil {
					t.Fatal(err)
				}
			}
			defer vpn.Close()

			conn, err := dialSOCKS5(vpn.SOCKSAddr, ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

			payload := make([]byte, 2_000_000)
			for i := range payload {
				payload[i] = byte(i*17 + i>>7)
			}
			wantHash := sha3.Sum256(payload)

			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("Write 2MB failed: %v", err)
			}
			// Perform real TCP half-close (CloseWrite) while keeping read side open!
			if tc, ok := conn.(*net.TCPConn); ok {
				if err := tc.CloseWrite(); err != nil {
					t.Fatalf("CloseWrite failed: %v", err)
				}
			} else {
				t.Fatal("expected *net.TCPConn from dialSOCKS5")
			}

			var gotHash [32]byte
			if _, err := io.ReadFull(conn, gotHash[:]); err != nil {
				t.Fatalf("ReadFull reply after CloseWrite failed: %v", err)
			}
			if gotHash != wantHash {
				t.Fatalf("SHA3 mismatch after half-close upload: got %x want %x", gotHash, wantHash)
			}
		})
	}
}
