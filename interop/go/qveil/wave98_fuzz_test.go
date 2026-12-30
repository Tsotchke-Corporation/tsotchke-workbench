package qveil

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"
)

// Wave 98 Track C: Permanent Go native fuzzing suite covering untrusted Q-Veil wire inputs.
// Note: FuzzOpenVoucherVault already exists in fuzz_audit_test.go, so the vault + AccessVoucher
// target here is named FuzzOpenVoucherVaultCodec to avoid package symbol collision.

type fuzzSliceConn struct {
	*bytes.Reader
}

func (c fuzzSliceConn) Write(p []byte) (int, error) { return len(p), nil }
func (c fuzzSliceConn) Close() error                { return nil }
func (c fuzzSliceConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
}
func (c fuzzSliceConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 54321}
}
func (c fuzzSliceConn) SetDeadline(t time.Time) error      { return nil }
func (c fuzzSliceConn) SetReadDeadline(t time.Time) error  { return nil }
func (c fuzzSliceConn) SetWriteDeadline(t time.Time) error { return nil }

type fuzzDiscardPacketDev struct {
	last []byte
}

func (d *fuzzDiscardPacketDev) Name() string                       { return "fuzz0" }
func (d *fuzzDiscardPacketDev) MTU() int                           { return 1420 }
func (d *fuzzDiscardPacketDev) ReadPacket(dst []byte) (int, error) { return 0, io.EOF }
func (d *fuzzDiscardPacketDev) WritePacket(pkt []byte) (int, error) {
	d.last = append(d.last[:0], pkt...)
	return len(pkt), nil
}
func (d *fuzzDiscardPacketDev) Close() error { return nil }

func buildSyntheticRealityClientHello(secret, clientRandom []byte, now time.Time) []byte {
	sid, err := MakeRealitySessionID(secret, clientRandom, now)
	if err != nil {
		panic(err)
	}
	// Handshake body: type(1) + len(3) + version(2) + random(32) + sidLen(1) + sid(32) + cipherSuitesLen(2) = 73
	const recLen = 73
	raw := make([]byte, 5+recLen)
	raw[0] = 0x16 // Handshake
	raw[1] = 0x03 // TLS 1.x major
	raw[2] = 0x01 // legacy record version 1.0
	binary.BigEndian.PutUint16(raw[3:5], recLen)
	raw[5] = 0x01 // ClientHello
	raw[6] = 0x00
	binary.BigEndian.PutUint16(raw[7:9], recLen-4)
	raw[9] = 0x03
	raw[10] = 0x03 // legacy TLS 1.2
	copy(raw[11:43], clientRandom)
	raw[43] = 32
	copy(raw[44:76], sid)
	return raw
}

// FuzzRealityClientHelloParser fuzzes TLS 1.3 ClientHello record reading, Random/SessionID extraction,
// and REALITY HMAC-SHA3-256 authentication token verification.
func FuzzRealityClientHelloParser(f *testing.F) {
	now := time.Unix(1798595000, 0).UTC()
	validSecret := bytes.Repeat([]byte{0xA5}, 32)
	validRandom := bytes.Repeat([]byte{0x11}, 32)
	validCH := buildSyntheticRealityClientHello(validSecret, validRandom, now)

	f.Add(validCH, validSecret, int64(0))
	f.Add(validCH, validSecret, int64(realityWindowSecs*2))
	f.Add(validCH[:43], validSecret, int64(0))
	f.Add(validCH[:44], validSecret, int64(0))
	f.Add(validCH[:75], validSecret, int64(0))
	f.Add([]byte{}, validSecret, int64(0))
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x29}, validSecret, int64(0)) // recLen=41 (<42)
	f.Add([]byte{0x16, 0x03, 0x01, 0xFF, 0xFF}, validSecret, int64(0)) // recLen=65535 (>16384)
	f.Add([]byte{0x16, 0x03, 0x01, 0x40, 0x00, 0x01}, validSecret, int64(0))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: cloudflare.com\r\n\r\n"), validSecret[:15], int64(0))

	// Wrong handshake type (ServerHello 0x02) and invalid sidLen values (0, 31, 33, 255).
	for _, mutate := range []struct {
		idx int
		val byte
	}{
		{5, 0x02},
		{43, 0},
		{43, 31},
		{43, 33},
		{43, 255},
	} {
		cp := append([]byte(nil), validCH...)
		cp[mutate.idx] = mutate.val
		f.Add(cp, validSecret, int64(0))
	}

	f.Fuzz(func(t *testing.T, raw, secret []byte, skewSecs int64) {
		if len(raw) > 32768 || len(secret) > 256 {
			return
		}
		// Bound skewSecs to avoid time.Duration overflow while still exercising large epochs.
		if skewSecs > 1<<40 {
			skewSecs = 1 << 40
		} else if skewSecs < -(1 << 40) {
			skewSecs = -(1 << 40)
		}
		ts := time.Unix(now.Unix()+skewSecs, 0).UTC()

		if rec, err := readClientHelloRecord(fuzzSliceConn{bytes.NewReader(raw)}); err == nil {
			if len(rec) < 47 || len(rec) > 5+16384 {
				t.Fatalf("readClientHelloRecord returned out-of-range record length %d", len(rec))
			}
			if rec[0] != 0x16 || rec[1] != 0x03 {
				t.Fatalf("readClientHelloRecord accepted non-TLS header %x %x", rec[0], rec[1])
			}
		}

		cr, sid, ok := parseClientHelloRandomAndSessionID(raw)
		if ok {
			if len(raw) < 76 || raw[0] != 0x16 || raw[5] != 0x01 {
				t.Fatalf("parseClientHelloRandomAndSessionID accepted invalid header len=%d b0=%x b5=%x", len(raw), raw[0], raw[5])
			}
			if len(cr) != 32 || len(sid) != 32 {
				t.Fatalf("unexpected slice lengths cr=%d sid=%d", len(cr), len(sid))
			}
			_ = VerifyRealitySessionID(secret, cr, sid, ts)
		}

		// When inputs meet MakeRealitySessionID preconditions, verify exact bucket-window invariant.
		if len(secret) >= 16 && len(raw) >= 32 {
			tok, err := MakeRealitySessionID(secret, raw[:32], now)
			if err != nil {
				t.Fatalf("MakeRealitySessionID failed on valid lengths: %v", err)
			}
			if !VerifyRealitySessionID(secret, raw[:32], tok, now) {
				t.Fatal("freshly minted REALITY session ID failed verification at current epoch")
			}
			if VerifyRealitySessionID(secret, raw[:32], tok, now.Add(2*realityWindowSecs*time.Second)) {
				t.Fatal("REALITY session ID unexpectedly accepted +2 buckets in the future")
			}
			if VerifyRealitySessionID(secret, raw[:32], tok, now.Add(-2*realityWindowSecs*time.Second)) {
				t.Fatal("REALITY session ID unexpectedly accepted -2 buckets in the past")
			}
		}
	})
}

// FuzzL3UDPInfoCodec fuzzes UDP fast-path control/roaming codecs and PQ datagram wire parsing.
func FuzzL3UDPInfoCodec(f *testing.F) {
	key := bytes.Repeat([]byte{0x42}, 32)
	f.Add(encodeL3UDPInfo(8444, 0x12345678), key)
	f.Add(encodeL3UDPInfoWithKey(8444, 0xDEADBEEF, key), key)
	f.Add([]byte{}, []byte{})
	f.Add([]byte{0x01, 0x02, 0x03, 0x04, 0x05}, key[:16])
	f.Add(make([]byte, 37), key)
	f.Add(make([]byte, 38), key)
	f.Add(make([]byte, 64), key)
	// Datagram parser adversarial seeds (version 0xD1, zero seq, short tag, wrong version).
	f.Add([]byte{dgramWireVersion, 0, 0, 0, 0, 0, 0, 0, 0}, key)
	f.Add(append([]byte{dgramWireVersion, 0, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 16)...), key)
	f.Add(append([]byte{dgramWireVersion, 0, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 64)...), key)
	f.Add(append([]byte{0xD0, 0, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 32)...), key)

	blk, _ := aes.NewCipher(make([]byte, 32))
	aead, _ := cipher.NewGCM(blk)
	sess := &Session{rxAEAD: aead, txAEAD: aead}

	f.Fuzz(func(t *testing.T, data, macKey []byte) {
		port, rid, ok := decodeL3UDPInfo(data)
		if ok != (len(data) >= 6) {
			t.Fatalf("decodeL3UDPInfo ok=%v mismatch for len=%d", ok, len(data))
		}
		if ok && !bytes.Equal(encodeL3UDPInfo(port, rid), data[:6]) {
			t.Fatal("decodeL3UDPInfo / encodeL3UDPInfo round-trip mismatch")
		}

		port2, rid2, gotKey, ok2 := decodeL3UDPInfoWithKey(data)
		if ok2 != (len(data) >= 6) {
			t.Fatalf("decodeL3UDPInfoWithKey ok=%v mismatch for len=%d", ok2, len(data))
		}
		if ok2 {
			if port2 != port || rid2 != rid {
				t.Fatal("decodeL3UDPInfoWithKey diverged from decodeL3UDPInfo")
			}
			if len(data) >= 38 {
				if len(gotKey) != 32 {
					t.Fatalf("expected 32-byte roaming key, got %d", len(gotKey))
				}
				if !bytes.Equal(encodeL3UDPInfoWithKey(port2, rid2, gotKey), data[:38]) {
					t.Fatal("encodeL3UDPInfoWithKey round-trip mismatch")
				}
				// Returned key must be an independent copy so callers cannot mutate the wire buffer.
				orig := data[6]
				gotKey[0] ^= 0xFF
				if data[6] != orig {
					t.Fatal("decodeL3UDPInfoWithKey aliased input buffer")
				}
			} else if gotKey != nil {
				t.Fatalf("expected nil key for len=%d, got len=%d", len(data), len(gotKey))
			}
		}

		m1 := computeUDPRoamingMAC(macKey, data)
		m2 := computeUDPRoamingMAC(macKey, data)
		if m1 != m2 {
			t.Fatal("computeUDPRoamingMAC was non-deterministic")
		}

		// Arbitrary fuzz wire bytes must never pass AEAD authentication in OpenDatagram.
		if _, err := sess.OpenDatagram(data); err == nil {
			t.Fatal("arbitrary fuzz input unexpectedly passed OpenDatagram AEAD verification")
		}
	})
}

// FuzzOpenVoucherVaultCodec fuzzes encrypted voucher vault opening (seeded with a real sealed vault)
// and untrusted AccessVoucher JSON parsing + RFC 9474 signature verification.
func FuzzOpenVoucherVaultCodec(f *testing.F) {
	pass := "correct-horse-battery-staple"
	sample := []*AccessVoucher{{
		Epoch:           "2026-12",
		PreparedMessage: bytes.Repeat([]byte{0x33}, 32),
		Signature:       bytes.Repeat([]byte{0x77}, 256),
	}}
	validVault, err := SealVoucherVault(sample, pass)
	if err != nil {
		f.Fatalf("SealVoucherVault seed failed: %v", err)
	}
	issuerSK, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatalf("rsa.GenerateKey seed failed: %v", err)
	}
	verifier, err := NewVoucherVerifier("2026-12", &issuerSK.PublicKey)
	if err != nil {
		f.Fatalf("NewVoucherVerifier seed failed: %v", err)
	}
	validVoucherJSON, _ := json.Marshal(sample[0])

	// Valid vault + truncated/tampered/wrong-passphrase/header-edge adversarial seeds.
	f.Add(validVault, pass)
	f.Add(validVault, "wrong-passphrase")
	f.Add(validVault[:len(validVault)-1], pass)
	f.Add(validVault[:len(voucherVaultHeader)+16+12+15], pass)
	f.Add([]byte(voucherVaultHeader), pass)
	f.Add([]byte("BAD-HEADER:"+string(validVault[len(voucherVaultHeader):])), pass)
	f.Add([]byte{}, "")
	f.Add(validVoucherJSON, pass)
	f.Add([]byte(`{"epoch":"2026-12","preparedMessage":"!!!","signature":""}`), pass)
	f.Add([]byte(`null`), pass)

	f.Fuzz(func(t *testing.T, blob []byte, passphrase string) {
		if len(blob) > 131072 || len(passphrase) > 1024 {
			return
		}
		if vouchers, err := OpenVoucherVault(blob, passphrase); err == nil {
			if len(blob) < len(voucherVaultHeader)+16+12+16 || string(blob[:len(voucherVaultHeader)]) != voucherVaultHeader {
				t.Fatal("OpenVoucherVault accepted blob without valid header/minimum size")
			}
			for _, v := range vouchers {
				_, _ = verifier.VerifySignatureOnly(v)
			}
		}

		// Also fuzz untrusted AccessVoucher JSON + non-mutating VerifySignatureOnly.
		var av AccessVoucher
		if json.Unmarshal(blob, &av) == nil {
			if _, err := verifier.VerifySignatureOnly(&av); err == nil {
				t.Fatal("arbitrary AccessVoucher JSON unexpectedly passed RSA blind signature verification")
			}
		}
	})
}

// FuzzVerifyDirectoryJSON fuzzes SignedDirectory JSON decoding, pinned dual-signature verification,
// and 2-hop circuit isolation invariants.
func FuzzVerifyDirectoryJSON(f *testing.F) {
	now := time.Unix(1798595000, 0).UTC()
	auth, err := GenerateScopedIdentity("fuzz_dir_auth")
	if err != nil {
		f.Fatalf("GenerateScopedIdentity auth: %v", err)
	}
	guardID, err := GenerateScopedIdentity("fuzz_guard")
	if err != nil {
		f.Fatalf("GenerateScopedIdentity guard: %v", err)
	}
	exitID, err := GenerateScopedIdentity("fuzz_exit")
	if err != nil {
		f.Fatalf("GenerateScopedIdentity exit: %v", err)
	}
	issuerSK, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatalf("rsa.GenerateKey: %v", err)
	}
	rsaDER, err := EncodeRSAPublicKeyDER(&issuerSK.PublicKey)
	if err != nil {
		f.Fatalf("EncodeRSAPublicKeyDER: %v", err)
	}

	validSD, err := SignDirectory(DirectoryPayload{
		Version:         "1",
		Epoch:           "2026-12",
		IssuedAtUnix:    now.Unix() - 60,
		ExpiresAtUnix:   now.Unix() + 3600,
		IssuerRSAPubDER: rsaDER,
		Relays: []RelayDescriptor{
			{Role: "guard", Addr: "198.51.100.1:8443", Region: "eu-zurich", Jurisdiction: "CH", ASN: 1001, Identity: guardID.Public()},
			{Role: "exit", Addr: "198.51.100.2:8443", Region: "is-reykjavik", Jurisdiction: "IS", ASN: 2002, Identity: exitID.Public()},
		},
	}, auth)
	if err != nil {
		f.Fatalf("SignDirectory: %v", err)
	}
	validJSON, _ := json.Marshal(validSD)

	expiredSD, _ := SignDirectory(DirectoryPayload{
		Version:       "1",
		Epoch:         "2026-11",
		IssuedAtUnix:  now.Unix() - 7200,
		ExpiresAtUnix: now.Unix() - 60,
	}, auth)
	expiredJSON, _ := json.Marshal(expiredSD)

	badRSASD, _ := SignDirectory(DirectoryPayload{
		Version:         "1",
		Epoch:           "2026-12",
		IssuedAtUnix:    now.Unix() - 60,
		ExpiresAtUnix:   now.Unix() + 3600,
		IssuerRSAPubDER: "not-valid-base64!!!",
	}, auth)
	badRSAJSON, _ := json.Marshal(badRSASD)

	sameJurisJSON, _ := json.Marshal(DirectoryPayload{
		Relays: []RelayDescriptor{
			{Role: "guard", Addr: "198.51.100.1:8443", Jurisdiction: "CH", ASN: 1001, Identity: guardID.Public()},
			{Role: "exit", Addr: "198.51.100.2:8443", Jurisdiction: "CH", ASN: 2002, Identity: exitID.Public()},
		},
	})

	f.Add(validJSON, auth.IDHex, now.Unix())
	f.Add(expiredJSON, auth.IDHex, now.Unix())
	f.Add(badRSAJSON, auth.IDHex, now.Unix())
	f.Add(sameJurisJSON, auth.IDHex, now.Unix())
	f.Add([]byte(`{}`), "", now.Unix())
	f.Add([]byte(`null`), auth.IDHex, now.Unix())
	f.Add([]byte(`{"payload":null,"authority":{},"sigs":{}}`), auth.IDHex, now.Unix())
	f.Add([]byte(`{"payload":{"relays":[{"role":"guard","asn":0}]}}`), "deadbeef", now.Unix())
	f.Add([]byte(`{{{broken`), auth.IDHex, int64(0))

	f.Fuzz(func(t *testing.T, raw []byte, pinned string, unixNow int64) {
		if len(raw) > 131072 || len(pinned) > 256 {
			return
		}
		var sd SignedDirectory
		if json.Unmarshal(raw, &sd) != nil {
			return
		}
		ts := time.Unix(unixNow, 0).UTC()

		// Empty pinned authority must ALWAYS fail closed.
		if _, err := VerifyDirectory(&sd, "", ts); err == nil {
			t.Fatal("VerifyDirectory accepted empty pinnedAuthorityIDHex")
		}
		if _, err := VerifyDirectory(&sd, pinned, ts); err == nil {
			if sd.Authority.IDHex != pinned {
				t.Fatalf("VerifyDirectory accepted mismatched authority %q != %q", sd.Authority.IDHex, pinned)
			}
			if ts.Unix() > sd.Payload.ExpiresAtUnix {
				t.Fatalf("VerifyDirectory accepted expired directory %d > %d", ts.Unix(), sd.Payload.ExpiresAtUnix)
			}
		}

		// Check SelectTwoHopCircuit privacy invariants regardless of signature validity.
		if g, e, err := SelectTwoHopCircuit(&sd.Payload, "", ""); err == nil {
			if g.Role != "guard" || e.Role != "exit" {
				t.Fatalf("invalid roles guard=%q exit=%q", g.Role, e.Role)
			}
			if g.Draining || e.Draining {
				t.Fatal("SelectTwoHopCircuit selected draining relay")
			}
			if g.Addr == e.Addr || g.Identity.IDHex == e.Identity.IDHex {
				t.Fatal("SelectTwoHopCircuit violated distinct NodeID/Addr invariant")
			}
			if g.Jurisdiction == "" || e.Jurisdiction == "" || g.Jurisdiction == e.Jurisdiction {
				t.Fatal("SelectTwoHopCircuit violated distinct Jurisdiction invariant")
			}
			if g.ASN == 0 || e.ASN == 0 || g.ASN == e.ASN {
				t.Fatal("SelectTwoHopCircuit violated distinct ASN invariant")
			}
		}
	})
}

// FuzzValidateExitTarget fuzzes Exit SSRF literal IP validation (IPv4, IPv6, IPv4-mapped IPv6)
// and ExitKernelTUNRouter's IPv4 header/fragment/SSRF/port-25 packet filter & checksum rewriter.
func FuzzValidateExitTarget(f *testing.F) {
	validTCP := BuildIPv4TCPPacketWithOptions(net.IPv4(10, 77, 0, 2), net.IPv4(1, 1, 1, 1), 50000, 443, 1, 0, tcpFlagSYN, 65535, nil, []byte("hi"))
	smtpTCP := BuildIPv4TCPPacketWithOptions(net.IPv4(10, 77, 0, 2), net.IPv4(1, 1, 1, 1), 50000, 25, 1, 0, tcpFlagSYN, 65535, nil, nil)
	metaTCP := BuildIPv4TCPPacketWithOptions(net.IPv4(10, 77, 0, 2), net.IPv4(169, 254, 169, 254), 50000, 80, 1, 0, tcpFlagSYN, 65535, nil, nil)
	udpDNS := BuildIPv4UDPPacket(net.IPv4(10, 77, 0, 2), net.IPv4(1, 1, 1, 1), 12345, 53, []byte("dns"))
	fragPkt := append([]byte(nil), validTCP...)
	binary.BigEndian.PutUint16(fragPkt[6:8], 0x2000) // MF=1
	optPkt := append([]byte(nil), validTCP...)
	optPkt[0] = 0x46 // IHL=6 (24 bytes with IP options)

	f.Add([]byte{1, 1, 1, 1}, "1.1.1.1", 443, validTCP, false, true)
	f.Add([]byte{127, 0, 0, 1}, "127.0.0.1", 80, metaTCP, false, true)
	f.Add([]byte{169, 254, 169, 254}, "169.254.169.254", 80, metaTCP, false, true)
	f.Add([]byte{10, 77, 1, 2}, "10.77.1.2", 443, smtpTCP, false, true)
	f.Add([]byte{100, 64, 0, 1}, "100.64.0.1", 25, udpDNS, false, true)
	f.Add([]byte{172, 16, 0, 1}, "172.16.0.1", 0, fragPkt, false, true)
	f.Add([]byte{192, 168, 1, 1}, "192.168.1.1", 65536, optPkt, false, true)
	f.Add([]byte{0, 0, 0, 0}, "0.0.0.0", -1, []byte{0x45, 0, 0, 10}, false, true)
	f.Add([]byte{224, 0, 0, 1}, "::ffff:127.0.0.1", 443, []byte{0x60, 0, 0, 0}, false, true)
	f.Add([]byte(net.ParseIP("fe80::1").To16()), "::ffff:169.254.169.254", 80, []byte{}, false, true)
	f.Add([]byte(net.ParseIP("fc00::1").To16()), "fd00::1", 443, []byte{0x44, 0, 0, 20}, false, true)
	f.Add([]byte{255, 255, 255, 255}, "[::1]", 25, []byte{0x45}, true, true)
	f.Add([]byte{240, 0, 0, 1}, "127.0.0.1%lo0", 80, []byte{}, false, false)

	f.Fuzz(func(t *testing.T, rawIP []byte, host string, port int, pkt []byte, allowLoopback, blockSMTP bool) {
		strictPolicy := ExitPolicy{AllowLoopback: false, BlockSMTPPort25: true}
		dynPolicy := ExitPolicy{AllowLoopback: allowLoopback, BlockSMTPPort25: blockSMTP}

		checkLiteralIP := func(ip net.IP) {
			if ip == nil {
				return
			}
			s := ip.String()
			_, errStrict := ValidateExitTarget(s, port, strictPolicy)
			if port == 25 && errStrict == nil {
				t.Fatalf("ValidateExitTarget allowed SMTP port 25 for %s", s)
			}
			if IsPrivateOrMetadataIP(ip) && errStrict == nil {
				t.Fatalf("SSRF violation: ValidateExitTarget allowed %s:%d", s, port)
			}
			_, _ = ValidateExitTarget(s, port, dynPolicy)
		}

		// Synthesize literal IPv4/IPv6 addresses from fuzz bytes (zero DNS I/O, high execs/sec).
		if len(rawIP) >= 4 {
			checkLiteralIP(net.IPv4(rawIP[0], rawIP[1], rawIP[2], rawIP[3]))
			_ = isBlockedL3DestIPv4(rawIP[0], rawIP[1], rawIP[2], rawIP[3])
		}
		if len(rawIP) == 16 {
			checkLiteralIP(net.IP(rawIP))
		}
		// Only call ValidateExitTarget on host when it parses as a literal IP to avoid network DNS stalls.
		if ip := net.ParseIP(host); ip != nil {
			checkLiteralIP(ip)
		} else if host != "" {
			_ = IsPrivateOrMetadataIP(nil)
		}

		// Exercise ExitKernelSession.InjectFromClient and RFC 1624 checksum rewriter with zero goroutines.
		if len(pkt) > 4096 {
			return
		}
		dev := &fuzzDiscardPacketDev{}
		router := &ExitKernelTUNRouter{dev: dev, sessions: make(map[[4]byte]*ExitKernelSession)}
		assigned := [4]byte{10, 77, 1, 1}
		ks := &ExitKernelSession{router: router, assignedIP: assigned}
		_ = ks.InjectFromClient(pkt)
		if out := dev.last; len(out) > 0 {
			if len(out) < 20 || (out[0]>>4) != 4 {
				t.Fatalf("InjectFromClient emitted non-IPv4 packet len=%d", len(out))
			}
			if int(out[0]&0x0f)*4 != 20 {
				t.Fatalf("InjectFromClient emitted non-20B IPv4 header ihl=%d", int(out[0]&0x0f)*4)
			}
			if int(binary.BigEndian.Uint16(out[2:4])) != len(out) {
				t.Fatalf("InjectFromClient emitted mismatched totalLen=%d actual=%d", binary.BigEndian.Uint16(out[2:4]), len(out))
			}
			if (binary.BigEndian.Uint16(out[6:8]) & 0x3fff) != 0 {
				t.Fatalf("InjectFromClient emitted fragmented IPv4 packet flags=0x%x", binary.BigEndian.Uint16(out[6:8]))
			}
			if isBlockedL3DestIPv4(out[16], out[17], out[18], out[19]) {
				t.Fatalf("L3 SSRF violation: InjectFromClient emitted blocked dst %d.%d.%d.%d", out[16], out[17], out[18], out[19])
			}
			if out[9] == 6 && len(out) >= 24 && binary.BigEndian.Uint16(out[22:24]) == 25 {
				t.Fatal("InjectFromClient emitted blocked TCP port 25 packet")
			}
			if [4]byte{out[12], out[13], out[14], out[15]} != assigned {
				t.Fatalf("InjectFromClient failed to rewrite src IP to %v", assigned)
			}
		}

		cp12 := append([]byte(nil), pkt...)
		rewriteIPv4AddrAndChecksums(cp12, 12, assigned)
		cp16 := append([]byte(nil), pkt...)
		rewriteIPv4AddrAndChecksums(cp16, 16, [4]byte{10, 77, 0, 2})
	})
}
