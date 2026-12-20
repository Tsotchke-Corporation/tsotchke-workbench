package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

// qveil-vault: Production Streaming Post-Quantum File & Model Weight CLI
// (X25519 + HQC-256 + ML-KEM-1024 + 64 KiB XChaCha20-Poly1305 chunks + Triple-Family Signatures).
//
// Subcommands:
//   qveil-vault keygen -out my_vault.key
//   qveil-vault seal   -in model.glcu -out model.glcu.qvault -pub my_vault.key.pub [-signer sender.key]
//   qveil-vault open   -in model.glcu.qvault -out model.glcu -key my_vault.key [-expect-sender <idHex>]
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: qveil-vault <keygen|seal|open> [flags]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)

	switch cmd {
	case "keygen":
		outPath := fs.String("out", "qveil_vault.key", "Output private key path (0600); writes <out>.pub alongside")
		_ = fs.Parse(os.Args[2:])
		kp, err := qveil.GenerateHybridKEMKeypair()
		if err != nil {
			log.Fatal(err)
		}
		privBytes, err := qveil.MarshalHybridKEMKeypair(kp)
		if err != nil {
			log.Fatal(err)
		}
		pubBytes, err := json.MarshalIndent(kp.Public(), "", "  ")
		if err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(*outPath, privBytes, 0600); err != nil {
			log.Fatal(err)
		}
		pubPath := *outPath + ".pub"
		if err := os.WriteFile(pubPath, pubBytes, 0644); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("GENERATED Q-VEIL VAULT KEYPAIR (X25519 + HQC-256 + ML-KEM-1024)\n  Private (0600): %s\n  Public  (0644): %s\n", *outPath, pubPath)

	case "seal":
		inPath := fs.String("in", "", "Input plaintext file path")
		outPath := fs.String("out", "", "Output encrypted .qvault file path")
		pubPath := fs.String("pub", "", "Recipient .pub JSON path")
		signerPath := fs.String("signer", "", "Optional Triple-Family sender signing key path (0600)")
		_ = fs.Parse(os.Args[2:])
		if *inPath == "" || *outPath == "" || *pubPath == "" {
			log.Fatal("seal requires -in, -out, and -pub")
		}
		pubRaw, err := os.ReadFile(*pubPath)
		if err != nil {
			log.Fatalf("read pubkey: %v", err)
		}
		var pub qveil.HybridKEMPublic
		if err := json.Unmarshal(pubRaw, &pub); err != nil {
			log.Fatalf("parse pubkey: %v", err)
		}
		var signer *qveil.ScopedIdentity
		if *signerPath != "" {
			signer, err = qveil.LoadOrCreateAuthorityKey(*signerPath, "vault_sender")
			if err != nil {
				log.Fatalf("load signer: %v", err)
			}
		}
		inF, err := os.Open(*inPath)
		if err != nil {
			log.Fatal(err)
		}
		defer inF.Close()
		outF, err := os.OpenFile(*outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			log.Fatal(err)
		}
		defer outF.Close()
		digest, err := qveil.SealVaultStream(inF, outF, pub, signer)
		if err != nil {
			log.Fatalf("seal failed: %v", err)
		}
		fmt.Printf("SEALED %s -> %s | plaintext_sha3_256=%s\n", *inPath, *outPath, digest)

	case "open":
		inPath := fs.String("in", "", "Input encrypted .qvault file path")
		outPath := fs.String("out", "", "Output decrypted file path")
		keyPath := fs.String("key", "", "Recipient private key file path")
		expectSender := fs.String("expect-sender", "", "Optional pinned sender IDHex to require")
		_ = fs.Parse(os.Args[2:])
		if *inPath == "" || *outPath == "" || *keyPath == "" {
			log.Fatal("open requires -in, -out, and -key")
		}
		keyRaw, err := os.ReadFile(*keyPath)
		if err != nil {
			log.Fatalf("read key: %v", err)
		}
		kp, err := qveil.UnmarshalHybridKEMKeypair(keyRaw)
		if err != nil {
			log.Fatalf("parse key: %v", err)
		}
		inF, err := os.Open(*inPath)
		if err != nil {
			log.Fatal(err)
		}
		defer inF.Close()
		outF, err := os.OpenFile(*outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			log.Fatal(err)
		}
		defer outF.Close()
		digest, err := qveil.OpenVaultStream(inF, outF, kp, *expectSender)
		if err != nil {
			_ = os.Remove(*outPath)
			log.Fatalf("open failed: %v", err)
		}
		fmt.Printf("OPENED %s -> %s | verified_sha3_256=%s\n", *inPath, *outPath, digest)

	default:
		log.Fatalf("unknown subcommand %q (use keygen, seal, or open)", cmd)
	}
}
