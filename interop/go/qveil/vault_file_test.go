package qveil

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestQVeilVaultStreamSealOpenAndTamperRejection(t *testing.T) {
	recip, err := GenerateHybridKEMKeypair()
	if err != nil {
		t.Fatal(err)
	}
	sender, err := GenerateScopedIdentity("vault_sender")
	if err != nil {
		t.Fatal(err)
	}

	// Multi-chunk payload (150 KiB -> 3 chunks)
	plain := make([]byte, 150*1024+137)
	_, _ = rand.Read(plain)

	var enc bytes.Buffer
	h1, err := SealVaultStream(bytes.NewReader(plain), &enc, recip.Public(), sender)
	if err != nil {
		t.Fatalf("SealVaultStream failed: %v", err)
	}

	var dec bytes.Buffer
	h2, err := OpenVaultStream(bytes.NewReader(enc.Bytes()), &dec, recip, sender.IDHex)
	if err != nil {
		t.Fatalf("OpenVaultStream failed: %v", err)
	}
	if h1 != h2 || !bytes.Equal(plain, dec.Bytes()) {
		t.Fatal("decrypted vault stream did not match original plaintext")
	}

	// Adversarial 1: Truncation attack MUST fail closed
	truncated := enc.Bytes()[:len(enc.Bytes())-100]
	var decTrunc bytes.Buffer
	if _, err := OpenVaultStream(bytes.NewReader(truncated), &decTrunc, recip, sender.IDHex); err == nil {
		t.Fatal("SECURITY FAILURE: truncated vault stream was accepted!")
	}

	// Adversarial 2: Bit-flip tamper in ciphertext MUST fail closed
	tampered := bytes.Clone(enc.Bytes())
	tampered[len(tampered)-20] ^= 0x01
	var decTamp bytes.Buffer
	if _, err := OpenVaultStream(bytes.NewReader(tampered), &decTamp, recip, sender.IDHex); err == nil {
		t.Fatal("SECURITY FAILURE: tampered vault ciphertext was accepted!")
	}

	// Adversarial 3: Wrong expected sender ID MUST fail closed
	var decWrongSender bytes.Buffer
	if _, err := OpenVaultStream(bytes.NewReader(enc.Bytes()), &decWrongSender, recip, "deadbeef"); err == nil {
		t.Fatal("SECURITY FAILURE: mismatched sender ID was accepted!")
	}
}
