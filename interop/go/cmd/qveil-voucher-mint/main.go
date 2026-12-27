package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

// qveil-voucher-mint fetches the signed directory from qveil-issuer, blinds N fresh nullifiers
// under the issuer's RSA public key (RFC 9474), exchanges a Stripe or Solana payment receipt
// for blind signatures, unblinds them locally, and prints the unlinkable AccessVouchers as JSON.
func main() {
	issuerURL := flag.String("issuer", "http://127.0.0.1:8443", "qveil-issuer base URL")
	receipt := flag.String("receipt", "", "Signed Stripe receipt or finalized Solana tx signature")
	count := flag.Int("count", 3, "Number of blind vouchers to mint")
	shielded := flag.Bool("shielded", false, "Route payment through Layer 4 PUC Post-Quantum Shielded Note Pool (deposit -> 12-slot maturity -> Merkle spend -> blind mint)")
	flag.Parse()

	if *receipt == "" || *count < 1 || *count > 365 {
		log.Fatal("usage: qveil-voucher-mint -issuer URL -receipt RECEIPT -count 1..365 [-shielded]")
	}

	dirResp, err := http.Get(*issuerURL + "/v1/directory")
	if err != nil {
		log.Fatalf("GET /v1/directory: %v", err)
	}
	defer dirResp.Body.Close()
	var sd qveil.SignedDirectory
	if err := json.NewDecoder(dirResp.Body).Decode(&sd); err != nil {
		log.Fatalf("decode directory: %v", err)
	}
	derBytes, err := base64.StdEncoding.DecodeString(sd.Payload.IssuerRSAPubDER)
	if err != nil {
		log.Fatalf("decode issuer RSA pubkey b64: %v", err)
	}
	pubAny, err := x509.ParsePKIXPublicKey(derBytes)
	if err != nil {
		log.Fatalf("parse issuer RSA pubkey: %v", err)
	}
	pk, ok := pubAny.(*rsa.PublicKey)
	if !ok {
		log.Fatal("issuer public key is not RSA")
	}

	if *shielded {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		sc := qveil.NewShieldedPoolClient(*issuerURL, nil)
		dep, err := sc.DepositPaidReceipt(ctx, *receipt, uint64(*count))
		if err != nil {
			log.Fatalf("shielded deposit: %v", err)
		}
		log.Printf("deposited shielded note leaf=%d root=%s (waiting for maturity slot %d)...", dep.LeafIndex, dep.MerkleRootHex[:16], dep.MatureAtSlot)
		vouchers, nfHex, err := sc.SpendAndMintVouchers(ctx, dep, sd.Payload.Epoch, pk, *count, true)
		if err != nil {
			log.Fatalf("shielded spend & mint: %v", err)
		}
		log.Printf("spent shielded nullifier=%s -> minted %d unlinkable vouchers", nfHex[:16], len(vouchers))
		out, _ := json.Marshal(vouchers)
		fmt.Println(string(out))
		return
	}

	blindedB64 := make([]string, 0, *count)
	pending := make([]*qveil.PendingVoucher, 0, *count)
	for i := 0; i < *count; i++ {
		b, p, err := qveil.NewBlindedVoucherRequest(sd.Payload.Epoch, pk)
		if err != nil {
			log.Fatalf("blind request %d: %v", i, err)
		}
		blindedB64 = append(blindedB64, base64.StdEncoding.EncodeToString(b))
		pending = append(pending, p)
	}

	reqBody, _ := json.Marshal(map[string]any{
		"paymentReceipt":  *receipt,
		"blindedMessages": blindedB64,
	})
	resp, err := http.Post(*issuerURL+"/v1/vouchers/blind-sign", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		log.Fatalf("POST /v1/vouchers/blind-sign: %v", err)
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("blind-sign HTTP %d: %s", resp.StatusCode, string(rawResp))
	}
	var bsResp struct {
		Epoch           string   `json:"epoch"`
		BlindSignatures []string `json:"blindSignatures"`
	}
	if err := json.Unmarshal(rawResp, &bsResp); err != nil {
		log.Fatalf("decode blind-sign resp: %v", err)
	}

	vouchers := make([]*qveil.AccessVoucher, 0, len(pending))
	for i, p := range pending {
		bsBytes, err := base64.StdEncoding.DecodeString(bsResp.BlindSignatures[i])
		if err != nil {
			log.Fatalf("decode bsig %d: %v", i, err)
		}
		v, err := p.Finalize(bsBytes)
		if err != nil {
			log.Fatalf("finalize %d: %v", i, err)
		}
		vouchers = append(vouchers, v)
	}
	out, _ := json.Marshal(vouchers)
	fmt.Println(string(out))
}
