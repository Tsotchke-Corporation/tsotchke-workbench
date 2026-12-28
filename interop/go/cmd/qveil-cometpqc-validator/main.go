package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

func main() {
	listen := flag.String("listen", "0.0.0.0:9443", "HTTP listen address for CometPQC nullifier validator")
	validatorID := flag.String("id", "val-local", "Validator identifier (e.g. val-us-east)")
	walPath := flag.String("wal", "/var/lib/qveil/cometpqc-nullifiers.wal", "Crash-safe fsync WAL path")
	token := flag.String("token", os.Getenv("QVEIL_COMETPQC_TOKEN"), "Required X-CometPQC-Token auth secret")
	flag.Parse()

	var wal qveil.NullifierStore
	if *walPath != "" {
		w, err := qveil.OpenNullifierJournal(*walPath)
		if err != nil {
			log.Fatalf("[cometpqc-validator] open WAL %s: %v", *walPath, err)
		}
		wal = w
	}

	node := qveil.NewCometPQCValidatorNode(*validatorID, wal)
	node.BearerToken = *token

	srv := &http.Server{
		Addr:              *listen,
		Handler:           node.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("[cometpqc-validator] id=%s listening on %s (wal=%s auth=%v)", *validatorID, *listen, *walPath, *token != "")
	log.Fatal(srv.ListenAndServe())
}
