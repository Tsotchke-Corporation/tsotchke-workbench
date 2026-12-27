package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8090", "HTTP listen address for qveil-compute coordinator")
	maxNorm := flag.Float64("max-delta-norm", 100.0, "Maximum accepted L2 norm per DiLoCo delta fragment")
	flag.Parse()

	coord := qveil.NewComputeCoordinator(*maxNorm)
	srv := qveil.NewComputeHTTPServer(coord, nil)

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("[qveil-compute] listening on %s (primitives: LEASE/BLOB/RESULT/COMMIT, maxDeltaL2Norm=%.1f)", *listen, *maxNorm)
	if err := httpSrv.ListenAndServe(); err != nil {
		log.Fatalf("[qveil-compute] fatal: %v", err)
	}
}
