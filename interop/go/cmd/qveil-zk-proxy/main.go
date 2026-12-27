package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8090", "HTTP listen address for Q-Veil Zero-Knowledge Inference Proxy")
	backend := flag.String("backend", "http://127.0.0.1:8000", "Upstream OpenAI-compatible inference backend (e.g. Mothra openai_gateway_v1.py)")
	epoch := flag.String("epoch", time.Now().UTC().Format("2006-01"), "Active RFC 9474 blind voucher billing epoch")
	issuerPubDERB64 := flag.String("issuer-rsa-pub-b64", "", "Base64 PKIX DER RSA public key from qveil-issuer /v1/directory")
	enableCredits := flag.Bool("enable-blind-credits", true, "Enable token-metered Denominated Blind Credit Notes with blind change settlement")
	microcreditsPerToken := flag.Uint64("microcredits-per-token", 100, "Microcredits charged per output token ($0.0001/tok = 100 uC)")
	creditWAL := flag.String("credit-wal", "", "Optional crash-safe fsynced WAL path for spent blind-credit serials & reservations")
	flag.Parse()

	if *issuerPubDERB64 == "" {
		log.Fatal("must provide -issuer-rsa-pub-b64 (from qveil-issuer /v1/directory)")
	}
	der, err := base64.StdEncoding.DecodeString(*issuerPubDERB64)
	if err != nil {
		log.Fatalf("decode issuer RSA pubkey: %v", err)
	}
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		log.Fatalf("parse issuer RSA pubkey: %v", err)
	}
	rsaPub, ok := pubAny.(*rsa.PublicKey)
	if !ok {
		log.Fatal("issuer public key is not RSA")
	}

	vv, err := qveil.NewVoucherVerifier(*epoch, rsaPub)
	if err != nil {
		log.Fatalf("voucher verifier init: %v", err)
	}
	proxy, err := qveil.NewZKInferenceProxy(*backend, vv)
	if err != nil {
		log.Fatalf("zk inference proxy init: %v", err)
	}
	if *enableCredits {
		dir, err := qveil.NewDenominatedKeyDirectory(*epoch, 2048)
		if err != nil {
			log.Fatalf("denominated credit directory init: %v", err)
		}
		proxy.CreditLedger = qveil.NewBlindCreditLedger(dir)
		if *creditWAL != "" {
			if err := proxy.CreditLedger.AttachWAL(*creditWAL); err != nil {
				log.Fatalf("attach blind-credit WAL %s: %v", *creditWAL, err)
			}
		}
		proxy.MicrocreditsPerToken = *microcreditsPerToken
	}

	fmt.Printf("qveil-zk-proxy listening on http://%s -> backend %s | epoch=%s | SSE-pad=%d B | blind-credits=%v (%d uC/tok)\n",
		*listen, *backend, *epoch, qveil.SSEPadBlockSize, *enableCredits, *microcreditsPerToken)
	log.Fatal(http.ListenAndServe(*listen, proxy.Handler()))
}
