package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8090", "HTTP listen address for qveil-compute coordinator & WebGPU worker portal")
	maxNorm := flag.Float64("max-delta-norm", 100.0, "Maximum accepted L2 norm per DiLoCo delta fragment")
	enableCredits := flag.Bool("enable-blind-credits", false, "Enable denominated RFC 9474 BlindCreditLedger metering")
	requireFunding := flag.Bool("require-funding", true, "Require prepaid blind-credit fundingNotes for paid compute tasks")
	creditWAL := flag.String("credit-wal", "", "Path to crash-safe fsync WAL for BlindCreditLedger")
	marketWAL := flag.String("market-wal", "", "Path to crash-safe fsync WAL for ComputeMarketplace worker payouts")
	epoch := flag.String("epoch", time.Now().UTC().Format("2006-01"), "Blind-credit denomination epoch")
	flag.Parse()

	coord := qveil.NewComputeCoordinator(*maxNorm)
	var credits *qveil.BlindCreditLedger
	var creditKeys *qveil.DenominatedKeyDirectory
	if *enableCredits {
		dir, err := qveil.NewDenominatedKeyDirectory(*epoch, 2048)
		if err != nil {
			log.Fatalf("[qveil-compute] credit directory init failed: %v", err)
		}
		creditKeys = dir
		credits = qveil.NewBlindCreditLedger(dir)
		if *creditWAL != "" {
			if err := credits.AttachWAL(*creditWAL); err != nil {
				log.Fatalf("[qveil-compute] attach credit WAL failed: %v", err)
			}
		}
	}

	srv := qveil.NewComputeHTTPServer(coord, credits)
	srv.CreditKeys = creditKeys
	srv.RequireTaskFunding = *requireFunding
	if *marketWAL != "" {
		if err := srv.Market.AttachWAL(*marketWAL); err != nil {
			log.Fatalf("[qveil-compute] attach marketplace WAL failed: %v", err)
		}
	}

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("[qveil-compute] listening on %s (WebGPU UI: http://%s/worker | blindCredits=%v | requireFunding=%v | maxDeltaL2Norm=%.1f)",
		*listen, *listen, *enableCredits, *requireFunding, *maxNorm)
	if err := httpSrv.ListenAndServe(); err != nil {
		log.Fatalf("[qveil-compute] fatal: %v", err)
	}
}
