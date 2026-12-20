package main

import (
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

// tsotchke-certify: Offline-verifiable B2B Model Certification CLI.
// Wraps any Mothra / Facet v2 benchmark receipt JSON into a DSSE + in-toto v1
// Statement signed with Triple-Family (Ed25519 + SLH-DSA FIPS-205 + ML-DSA-87 FIPS-204),
// emitting a deterministic SHA3-256 root hash ready for Solana Mainnet PQ-Anchor.
type InTotoStatement struct {
	Type          string                 `json:"_type"`
	Subject       []map[string]any       `json:"subject"`
	PredicateType string                 `json:"predicateType"`
	Predicate     map[string]any         `json:"predicate"`
}

type PQDSSECard struct {
	PayloadType   string               `json:"payloadType"`
	PayloadBase64 string               `json:"payload"`
	RootHashHex   string               `json:"rootHashHex"`
	SolanaProgram string               `json:"solanaAnchorProgram"`
	Signer        qveil.PublicIdentity `json:"signer"`
	Signatures    qveil.DualSig        `json:"signatures"`
}

func dssePAE(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload)) + string(payload))
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: tsotchke-certify <sign|verify> [flags]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)

	switch cmd {
	case "sign":
		inPath := fs.String("in", "", "Input Mothra/Facet benchmark receipt JSON file")
		outPath := fs.String("out", "certification_card.dsse.json", "Output signed DSSE card JSON path")
		keyPath := fs.String("key", "tsotchke_certifier.key", "Persistent Triple-Family signer key file (0600)")
		modelName := fs.String("model", "facet-v2", "Subject model identifier")
		_ = fs.Parse(os.Args[2:])
		if *inPath == "" {
			log.Fatal("-in <receipt.json> is required")
		}
		raw, err := os.ReadFile(*inPath)
		if err != nil {
			log.Fatalf("read input: %v", err)
		}
		var receipt map[string]any
		if err := json.Unmarshal(raw, &receipt); err != nil {
			log.Fatalf("parse receipt JSON: %v", err)
		}
		rawSum := sha3.Sum256(raw)
		stmt := InTotoStatement{
			Type: "https://in-toto.io/Statement/v1",
			Subject: []map[string]any{{
				"name":   *modelName,
				"digest": map[string]string{"sha3_256": hex.EncodeToString(rawSum[:])},
			}},
			PredicateType: "https://tsotchke.ai/certification/mothra-benchmark/v1",
			Predicate: map[string]any{
				"certifiedAtUtc": time.Now().UTC().Format(time.RFC3339),
				"receipt":        receipt,
			},
		}
		payload, _ := json.Marshal(stmt)
		const pType = "application/vnd.in-toto+json"
		pae := dssePAE(pType, payload)
		rootSum := sha3.Sum256(pae)

		signer, err := qveil.LoadOrCreateAuthorityKey(*keyPath, "b2b_certifier")
		if err != nil {
			log.Fatalf("load signer key: %v", err)
		}
		card := PQDSSECard{
			PayloadType:   pType,
			PayloadBase64: base64.StdEncoding.EncodeToString(payload),
			RootHashHex:   hex.EncodeToString(rootSum[:]),
			SolanaProgram: "3TKLCyovEdQQ8aqgFZUpKaA6dn88dNsiWkWRS7qXGaNu",
			Signer:        signer.Public(),
			Signatures:    signer.DualSign(pae),
		}
		outBytes, _ := json.MarshalIndent(card, "", "  ")
		if err := os.WriteFile(*outPath, outBytes, 0644); err != nil {
			log.Fatalf("write card: %v", err)
		}
		fmt.Printf("SIGNED B2B DSSE CARD -> %s\n  Signer ID : %s\n  Root Hash : %s\n  Suite     : Ed25519 + SLH-DSA (FIPS-205) + ML-DSA-87 (FIPS-204)\n",
			*outPath, card.Signer.IDHex, card.RootHashHex)

	case "verify":
		inPath := fs.String("in", "", "Signed DSSE card JSON path")
		_ = fs.Parse(os.Args[2:])
		if *inPath == "" {
			log.Fatal("-in <card.dsse.json> is required")
		}
		raw, err := os.ReadFile(*inPath)
		if err != nil {
			log.Fatalf("read card: %v", err)
		}
		var card PQDSSECard
		if err := json.Unmarshal(raw, &card); err != nil {
			log.Fatalf("parse card: %v", err)
		}
		payload, err := base64.StdEncoding.DecodeString(card.PayloadBase64)
		if err != nil {
			log.Fatalf("decode payload: %v", err)
		}
		pae := dssePAE(card.PayloadType, payload)
		rootSum := sha3.Sum256(pae)
		if hex.EncodeToString(rootSum[:]) != card.RootHashHex {
			log.Fatal("FAIL-CLOSED: rootHashHex mismatch (payload tampered)")
		}
		if err := qveil.DualVerify(card.Signer, pae, card.Signatures); err != nil {
			log.Fatalf("FAIL-CLOSED: triple-family signature invalid: %v", err)
		}
		fmt.Printf("VALID OFFLINE B2B CERTIFICATION CARD\n  Signer ID : %s\n  Root Hash : %s\n  Anchor    : %s\n",
			card.Signer.IDHex, card.RootHashHex, card.SolanaProgram)

	default:
		log.Fatalf("unknown subcommand %q (use sign or verify)", cmd)
	}
}
