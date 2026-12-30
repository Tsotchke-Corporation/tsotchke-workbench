package qveil

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestWave93_CompareSemver(t *testing.T) {
	if CompareSemver("v1.6.3", "v1.6.2") <= 0 {
		t.Fatal("expected v1.6.3 > v1.6.2")
	}
	if CompareSemver("v1.6.2", "v1.6.2") != 0 {
		t.Fatal("expected v1.6.2 == v1.6.2")
	}
	if CompareSemver("v1.5.9", "v1.6.2") >= 0 {
		t.Fatal("expected v1.5.9 < v1.6.2")
	}
	if CompareSemver("v2.0.0", "v1.9.9") <= 0 {
		t.Fatal("expected v2.0.0 > v1.9.9")
	}
}

func TestWave93_DirectoryHealthProber_QUICTransportSelection(t *testing.T) {
	relays := []RelayDescriptor{
		{Addr: "145.225.90.111:8443", QuicAddr: "145.225.90.111:8443", Role: "guard", Region: "se-sto1", Jurisdiction: "SE", ASN: 202053},
		{Addr: "209.151.149.249:8443", Role: "exit", Region: "us-nyc1", Jurisdiction: "US-NY", ASN: 25697},
	}
	prober := NewDirectoryHealthProber(nil, relays, time.Minute, time.Second)
	var quicCalls, tcpCalls atomic.Int32
	prober.quicDial = func(ctx context.Context, addr string) error {
		quicCalls.Add(1)
		return nil
	}
	prober.dialFn = func(ctx context.Context, addr string) error {
		tcpCalls.Add(1)
		return nil
	}
	statuses := prober.ProbeOnce(context.Background())
	if len(statuses) != 2 || !statuses[0].Alive || !statuses[1].Alive {
		t.Fatalf("unexpected statuses: %+v", statuses)
	}
	if statuses[0].Transport != "quic" || quicCalls.Load() != 1 {
		t.Fatalf("expected QUIC probe for QuicAddr relay, got transport=%q calls=%d", statuses[0].Transport, quicCalls.Load())
	}
	if statuses[1].Transport != "tcp" || tcpCalls.Load() != 1 {
		t.Fatalf("expected TCP probe for non-QUIC relay, got transport=%q calls=%d", statuses[1].Transport, tcpCalls.Load())
	}
}

func TestWave93_BuildGatewayRefreshCmds_MultiOS(t *testing.T) {
	for _, goos := range []string{"darwin", "linux", "windows"} {
		cmds, err := BuildGatewayRefreshCmds(goos, "145.225.90.111", "192.168.1.1", "172.20.10.1")
		if err != nil || len(cmds) == 0 {
			t.Fatalf("%s BuildGatewayRefreshCmds failed: cmds=%v err=%v", goos, cmds, err)
		}
	}
}
