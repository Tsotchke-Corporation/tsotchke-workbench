package main

import (
	"flag"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:9600", "HTTP JSON-RPC listen address for tsotchke-pucd")
	chainID := flag.String("chain-id", "tsotchke-puc-devnet-1", "PUC chain identifier")
	dataDir := flag.String("data-dir", "", "Optional directory for crash-safe blocks.jsonl & shielded_pool.jsonl")
	keyFile := flag.String("validator-key", "", "Optional path to persist triple-PQ validator identity (0600)")
	peersCSV := flag.String("peers", "", "Comma-separated peer validator base URLs for block gossip")
	blockTime := flag.Duration("block-time", 0, "Optional automatic block production interval (e.g. 5s; 0 = manual/RPC)")
	flag.Parse()

	var id *qveil.ScopedIdentity
	var err error
	if *keyFile != "" {
		id, err = qveil.LoadOrCreateAuthorityKey(*keyFile, "puc_validator")
	} else {
		id, err = qveil.GenerateScopedIdentity("puc_validator")
	}
	if err != nil {
		log.Fatalf("validator identity init: %v", err)
	}

	var peers []string
	for _, p := range strings.Split(*peersCSV, ",") {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			peers = append(peers, trimmed)
		}
	}

	node, err := qveil.NewPUCNode(*chainID, id, peers, *dataDir)
	if err != nil {
		log.Fatalf("puc node init: %v", err)
	}

	if *blockTime > 0 {
		go func() {
			t := time.NewTicker(*blockTime)
			defer t.Stop()
			for range t.C {
				if blk, err := node.ProduceBlock(); err == nil {
					log.Printf("PUC block #%d sealed hash=%s work=%d", blk.Height, blk.BlockHashHex[:16], len(blk.WorkReceipts))
				}
			}
		}()
	}

	log.Printf("tsotchke-pucd listening on %s (chain=%s validator=%s peers=%d)", *listen, *chainID, id.IDHex[:16], len(peers))
	if err := http.ListenAndServe(*listen, node.Handler()); err != nil {
		log.Fatalf("http server: %v", err)
	}
}
