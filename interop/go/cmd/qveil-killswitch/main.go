// qveil-killswitch is a minimal, auditable privileged helper daemon (launchd / systemd)
// that arms and disarms the fail-closed OS firewall kill-switch (macOS pf / Linux nftables)
// over a restricted local Unix domain socket without requiring the desktop UI to run as root.
package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

type ksRequest struct {
	Action    string `json:"action"` // "apply" or "remove"
	GuardIP   string `json:"guardIp"`
	GuardPort int    `json:"guardPort"`
}

func main() {
	sockPath := flag.String("socket", "/var/run/qveil-killswitch.sock", "Unix socket path for local kill-switch control")
	flag.Parse()

	_ = os.Remove(*sockPath)
	ln, err := net.Listen("unix", *sockPath)
	if err != nil {
		log.Fatalf("listen unix %s: %v", *sockPath, err)
	}
	// Restrict to owner + wheel/staff group; never world-writable
	if err := os.Chmod(*sockPath, 0660); err != nil {
		log.Fatalf("chmod unix socket: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/killswitch", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req ksRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Action {
		case "apply":
			if req.GuardPort <= 0 {
				req.GuardPort = 8443
			}
			plan, err := qveil.BuildKillSwitchPlan(runtime.GOOS, req.GuardIP, req.GuardPort)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := qveil.ApplyKillSwitch(plan); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "armed": true, "guardIp": req.GuardIP, "guardPort": req.GuardPort})
		case "remove":
			plan, err := qveil.BuildKillSwitchPlan(runtime.GOOS, "127.0.0.1", 8443)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if err := qveil.RemoveKillSwitch(plan); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "armed": false})
		default:
			http.Error(w, "action must be apply or remove", http.StatusBadRequest)
		}
	})

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		_ = ln.Close()
		_ = os.Remove(*sockPath)
		os.Exit(0)
	}()

	log.Printf("qveil-killswitch helper listening on unix://%s (%s)", *sockPath, runtime.GOOS)
	log.Fatal(http.Serve(ln, mux))
}
