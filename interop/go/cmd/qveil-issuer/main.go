package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

type devReceiptVerifier struct {
	prefix string
}

func (d *devReceiptVerifier) VerifyPayment(_ context.Context, receipt string) (int, string, error) {
	if d.prefix == "" || len(receipt) <= len(d.prefix) || receipt[:len(d.prefix)] != d.prefix {
		return 0, "", errors.New("unauthorized payment receipt")
	}
	return 8, "dev:" + receipt, nil
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8443", "HTTP listen address for qveil-issuer")
	epoch := flag.String("epoch", time.Now().UTC().Format("2006-01"), "Billing epoch for RFC 9474 blind vouchers")
	relaysFile := flag.String("relays", "", "Optional JSON file listing RelayDescriptor entries")
	solanaRPC := flag.String("solana-rpc", "", "Solana JSON-RPC URL for live $TSOTCHKE Squads treasury verification")
	treasury := flag.String("treasury", "3vuKcjP2p6fW9jY9qW7k8v9L2m8nN5o6P7q8R9s0T1u2", "Squads treasury address for Solana payment verification")
	stripeSecret := flag.String("stripe-secret", "", "HMAC-SHA256 signing secret for commercial Stripe checkout receipts")
	devPrefix := flag.String("dev-receipt-prefix", "", "Optional dev/staging receipt prefix (disabled if empty)")
	flag.Parse()

	issuer, err := qveil.NewVoucherIssuer(*epoch, 2048)
	if err != nil {
		log.Fatalf("voucher issuer init: %v", err)
	}
	authority, err := qveil.GenerateScopedIdentity("directory_authority")
	if err != nil {
		log.Fatalf("directory authority init: %v", err)
	}

	var relays []qveil.RelayDescriptor
	if *relaysFile != "" {
		raw, err := os.ReadFile(*relaysFile)
		if err != nil {
			log.Fatalf("read relays file: %v", err)
		}
		if err := json.Unmarshal(raw, &relays); err != nil {
			log.Fatalf("parse relays JSON: %v", err)
		}
	}

	var verifiers []qveil.PaymentVerifier
	if *stripeSecret != "" {
		verifiers = append(verifiers, &qveil.StripeReceiptVerifier{SigningSecret: []byte(*stripeSecret)})
	}
	if *solanaRPC != "" {
		verifiers = append(verifiers, &qveil.SolanaTreasuryVerifier{
			RPCURL:          *solanaRPC,
			TreasuryAddress: *treasury,
			VouchersPerTx:   10,
		})
	}
	if *devPrefix != "" {
		verifiers = append(verifiers, &devReceiptVerifier{prefix: *devPrefix})
	}
	if len(verifiers) == 0 {
		log.Fatal("must specify at least one payment rail: -stripe-secret, -solana-rpc, or -dev-receipt-prefix")
	}
	verifier := &qveil.CompositePaymentVerifier{Verifiers: verifiers}

	srv, err := qveil.NewIssuerHTTPServer(issuer, authority, relays, verifier, 24*time.Hour)
	if err != nil {
		log.Fatalf("issuer server init: %v", err)
	}

	fmt.Printf("qveil-issuer listening on http://%s | epoch=%s | authorityId=%s | relays=%d\n",
		*listen, *epoch, authority.IDHex, len(relays))
	log.Fatal(http.ListenAndServe(*listen, srv.Handler()))
}
