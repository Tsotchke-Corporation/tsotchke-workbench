package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

// qveil-vault: Streaming Post-Quantum Encrypted File & Model Weight CLI
// (X25519 + HQC-256 + ML-KEM-1024 + 64 KiB XChaCha20-Poly1305 chunks + Triple-Family Signatures).
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: qveil-vault <seal-self-test|seal|open> [flags]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)

	switch cmd {
	case "seal-self-test":
		inPath := fs.String("in", "", "Input file to encrypt and round-trip verify")
		outPath := fs.String("out", "", "Optional output .qvault file path")
		_ = fs.Parse(os.Args[2:])
		if *inPath == "" {
			log.Fatal("-in <file> is required")
		}
		inFile, err := os.Open(*inPath)
		if err != nil {
			log.Fatal(err)
		}
		defer inFile.Close()

		kp, err := qveil.GenerateHybridKEMKeypair()
		if err != nil {
			log.Fatal(err)
		}
		signer, err := qveil.GenerateScopedIdentity("vault_cli")
		if err != nil {
			log.Fatal(err)
		}
		var enc bytes.Buffer
		h1, err := qveil.SealVaultStream(inFile, &enc, kp.Public(), signer)
		if err != nil {
			log.Fatal(err)
		}
		if *outPath != "" {
			if err := os.WriteFile(*outPath, enc.Bytes(), 0600); err != nil {
				log.Fatal(err)
			}
		}
		var dec bytes.Buffer
		h2, err := qveil.OpenVaultStream(bytes.NewReader(enc.Bytes()), &dec, kp, signer.IDHex)
		if err != nil || h1 != h2 {
			log.Fatalf("verification failed: h1=%s h2=%s err=%v", h1, h2, err)
		}
		pubBytes, _ := json.Marshal(kp.Public())
		fmt.Printf("Q-VEIL VAULT OK | bytes=%d | sha3_256=%s | signer=%s | kemPubBytes=%d\n",
			dec.Len(), h1, signer.IDHex[:16], len(pubBytes))
	default:
		log.Fatalf("unknown subcommand %q (use seal-self-test)", cmd)
	}
}
