package qveil

import (
	"bytes"
	"net"
	"testing"
	"time"
)

type nopRWC struct{ *bytes.Reader }

func (n nopRWC) Write(p []byte) (int, error) { return len(p), nil }
func (n nopRWC) Close() error                { return nil }

func FuzzLengthPrefixedPacketConnRead(f *testing.F) {
	f.Add([]byte{0x00, 0x04, 0x45, 0x00, 0x00, 0x14})
	f.Add([]byte{0x00, 0x00})
	f.Add([]byte{0xff, 0xff, 0x01, 0x02})
	f.Fuzz(func(t *testing.T, data []byte) {
		c := NewLengthPrefixedPacketConn(nopRWC{bytes.NewReader(data)})
		buf := make([]byte, 2048)
		_, _ = c.Read(buf)
	})
}

func FuzzOpenVoucherVault(f *testing.F) {
	f.Add([]byte("QVEIL-VOUCHER-VAULT-V1:0123456789abcdef0123456789ab0123456789abcdef"), "testpass123")
	f.Add([]byte{}, "")
	f.Fuzz(func(t *testing.T, blob []byte, pass string) {
		_, _ = OpenVoucherVault(blob, pass)
	})
}

func FuzzBuildKillSwitchPlan(f *testing.F) {
	f.Add("darwin", "34.40.123.203", 8443)
	f.Add("linux", "1.2.3.4; rm -rf /", 443)
	f.Add("windows", "::1", 0)
	f.Fuzz(func(t *testing.T, goos, ip string, port int) {
		plan, err := BuildKillSwitchPlan(goos, ip, port)
		if err == nil {
			if net.ParseIP(ip) == nil {
				t.Fatalf("accepted non-IP %q", ip)
			}
			if plan == nil || plan.Rules == "" {
				t.Fatalf("empty plan for valid input")
			}
		}
	})
}

func FuzzL3PacketParsersAndChecksums(f *testing.F) {
	f.Add(BuildIPv4ICMPEcho(net.IPv4(10, 77, 0, 2), net.IPv4(10, 77, 0, 1), 8, 1, 1, []byte("hi")), "127.0.0.1", 80)
	f.Add(BuildIPv4UDPPacket(net.IPv4(10, 77, 0, 2), net.IPv4(1, 1, 1, 1), 12345, 53, []byte("dns")), "169.254.169.254", 80)
	f.Add([]byte{0x60, 0x00, 0x00, 0x00}, "10.0.0.1", 443)
	f.Add([]byte{}, "example.com", 443)
	f.Fuzz(func(t *testing.T, pkt []byte, host string, port int) {
		_ = IPv4Checksum(pkt)
		if len(pkt) <= 1024 {
			_ = BuildIPv4UDPPacket(net.IPv4(10, 77, 0, 2), net.IPv4(1, 1, 1, 1), 1000, 53, pkt)
			_ = BuildIPv4ICMPEcho(net.IPv4(10, 77, 0, 2), net.IPv4(10, 77, 0, 1), 8, 1, 1, pkt)
		}
		// Anti-SSRF ExitPolicy validator must never panic or permit private/link-local/loopback IPs when AllowLoopback=false
		if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
			if _, err := ValidateExitTarget(host, port, ExitPolicy{AllowLoopback: false}); err == nil {
				t.Fatalf("SSRF violation: allowed private/loopback IP %s:%d", host, port)
			}
		}
	})
}

func FuzzHandshakeResponderUntrustedWire(f *testing.F) {
	f.Add([]byte{0x00, 0x00, 0x00, 0x04, '{', '}', '\n', 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0x01, 0x02})
	f.Add([]byte("GET / HTTP/1.1\r\nHost: vpn.tsotchke.net\r\n\r\n"))
	id, err := GenerateScopedIdentity("fuzz_guard")
	if err != nil {
		f.Fatalf("GenerateScopedIdentity: %v", err)
	}
	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > 65536 {
			return
		}
		c1, c2 := net.Pipe()
		_ = c2.SetDeadline(time.Now().Add(200 * time.Millisecond))
		go func() {
			_, _ = c1.Write(wire)
			_ = c1.Close()
		}()
		sess, err := HandshakeResponder(c2, id, true)
		if err == nil && sess != nil {
			_ = sess.Close()
		}
		_ = c2.Close()
	})
}

func FuzzBuildIPv4TCPPacketWithOptions(f *testing.F) {
	f.Add([]byte{0x02, 0x04, 0x05, 0x50}, []byte("hello"))
	f.Add([]byte{0x01}, []byte{})
	f.Fuzz(func(t *testing.T, opts, payload []byte) {
		if len(opts) > 40 || len(payload) > 1360 {
			return
		}
		pkt := BuildIPv4TCPPacketWithOptions(net.IPv4(10, 77, 0, 1), net.IPv4(10, 77, 0, 2), 443, 50000, 1, 2, tcpFlagSYN|tcpFlagACK, 65535, opts, payload)
		if len(pkt) < 40 {
			t.Fatalf("invalid TCP packet length %d", len(pkt))
		}
		if IPv4Checksum(pkt[:20]) != 0 {
			t.Fatalf("IPv4 header checksum failed verification")
		}
	})
}
