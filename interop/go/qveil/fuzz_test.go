package qveil

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"io"
	"testing"
)

type bytesRWC struct {
	*bytes.Reader
}

func (b bytesRWC) Write(p []byte) (int, error) { return len(p), nil }
func (b bytesRWC) Close() error                { return nil }

// FuzzRecvFrameWireParser fuzzes the binary Q-Veil frame header & AEAD parser against arbitrary
// adversarial bytes to guarantee zero panics, zero OOM allocations, and strict fail-closed rejection.
func FuzzRecvFrameWireParser(f *testing.F) {
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 1, 2, 3, 4})
	f.Add([]byte{1, 0xF0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF})
	f.Add([]byte{})

	blk, _ := aes.NewCipher(make([]byte, 32))
	aead, _ := cipher.NewGCM(blk)

	f.Fuzz(func(t *testing.T, wire []byte) {
		s := &Session{
			conn:      bytesRWC{bytes.NewReader(wire)},
			rxAEAD:    aead,
			txAEAD:    aead,
			rxHighest: -1,
		}
		// Must NEVER panic or OOM; arbitrary bytes must cleanly return an error (or EOF).
		_, _, _, _, err := s.RecvFrame()
		if err == nil {
			t.Fatal("arbitrary fuzz input unexpectedly passed AES-256-GCM authentication")
		}
	})
}

// FuzzValidateIPPacketAndKillSwitch fuzzes Layer-3 IP packet validation and OS kill-switch config validation.
func FuzzValidateIPPacketAndKillSwitch(f *testing.F) {
	f.Add([]byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2}, "utun7")
	f.Add([]byte{0x60, 0, 0, 0}, "utun7; rm -rf /")
	f.Fuzz(func(t *testing.T, pkt []byte, iface string) {
		_, _ = ValidateIPPacket(pkt)
		_, _ = GenerateMacOSPFRules(KillSwitchConfig{
			GuardIP:      "198.51.100.1",
			GuardPort:    9101,
			Transport:    "udp",
			TunInterface: iface,
		})
		_, _ = GenerateLinuxNftablesRules(KillSwitchConfig{
			GuardIP:      "198.51.100.1",
			GuardPort:    9101,
			Transport:    "udp",
			TunInterface: iface,
		})
	})
}

var _ io.ReadWriteCloser = bytesRWC{}
