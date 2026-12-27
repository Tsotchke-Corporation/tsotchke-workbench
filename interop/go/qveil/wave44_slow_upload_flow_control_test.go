package qveil

import (
	"context"
	"crypto/sha3"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// Wave 44 regression test based on Marko, Eliot & Codex's slow-upload repro:
// Verifies symmetric SENDME flow control (WaitConsume on client upload loops +
// MsgStreamWindow replenishment from Exit's asyncStreamWriter) so 4 MB and 16 MB
// uploads to slow servers complete 100% intact over both TCP and QUIC!
func runSlowUploadCase(t *testing.T, mode string, n, rate int) (bool, int, error) {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	seen := make(chan int, 1)
	go func() {
		c, e := l.Accept()
		if e != nil {
			seen <- -1
			return
		}
		defer c.Close()
		s, got, st, buf := sha3.New256(), 0, time.Now(), make([]byte, 16384)
		for got < n {
			k, e := c.Read(buf[:min(len(buf), n-got)])
			s.Write(buf[:k])
			got += k
			if e != nil {
				seen <- got
				return
			}
			if rate > 0 {
				if d := time.Duration(float64(got)/float64(rate)*1e9) - time.Since(st); d > 0 {
					time.Sleep(d)
				}
			}
		}
		_, _ = c.Write(s.Sum(nil))
		seen <- got
	}()
	var k net.Conn
	pol := ExitPolicy{AllowLoopback: true}
	switch mode {
	case "direct":
		k, e = net.Dial("tcp", l.Addr().String())
	case "tcp":
		g, e1 := StartGuard("127.0.0.1:0", true)
		x, e2 := StartExit("127.0.0.1:0", pol, true)
		if e1 != nil || e2 != nil {
			t.Fatal(e1, e2)
		}
		defer g.Close()
		defer x.Close()
		c, e3 := StartClientSOCKS5("127.0.0.1:0", g.Listener.Addr().String(), x.Listener.Addr().String(), true)
		if e3 != nil {
			t.Fatal(e3)
		}
		defer c.Close()
		k, e = dialSOCKS5(c.SOCKSAddr, l.Addr().String())
	case "quic":
		g, e1 := StartGuardQuic("127.0.0.1:0", true, nil)
		x, e2 := StartExitQuic("127.0.0.1:0", pol, true)
		if e1 != nil || e2 != nil {
			t.Fatal(e1, e2)
		}
		defer g.Close()
		defer x.Close()
		c, e3 := StartClientSOCKS5Quic(context.Background(), "127.0.0.1:0", g.Addr, x.Addr, ClientCircuitOptions{PadCells: true})
		if e3 != nil {
			t.Fatal(e3)
		}
		defer c.Close()
		k, e = dialSOCKS5(c.SOCKSAddr, l.Addr().String())
	}
	if e != nil {
		t.Fatal(e)
	}
	defer k.Close()
	_ = k.SetDeadline(time.Now().Add(45 * time.Second))
	d := make([]byte, n)
	for i := range d {
		d[i] = byte(i*13 + i>>8)
	}
	var h [32]byte
	if _, e = k.Write(d); e == nil {
		_, e = io.ReadFull(k, h[:])
	}
	ok := e == nil && h == sha3.Sum256(d)
	k.Close()
	select {
	case s := <-seen:
		return ok, s, e
	case <-time.After(3 * time.Second):
		return ok, -2, e
	}
}

func TestWave44EliotSlowUploadFlowControl(t *testing.T) {
	cases := [][2]int{
		{500_000, 1 << 20},
		{4_000_000, 1 << 20},
		{16_000_000, 4 << 20},
		{16_000_000, 1 << 20},
	}
	for _, mode := range []string{"tcp", "quic"} {
		for _, tc := range cases {
			mode, n, rate := mode, tc[0], tc[1]
			name := fmt.Sprintf("%s_%dB_%dKiBs", mode, n, rate>>10)
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				ok, got, err := runSlowUploadCase(t, mode, n, rate)
				if !ok {
					t.Fatalf("slow upload %s failed: intact=%v server_got=%d/%d err=%v", name, ok, got, n, err)
				}
			})
		}
	}
}
