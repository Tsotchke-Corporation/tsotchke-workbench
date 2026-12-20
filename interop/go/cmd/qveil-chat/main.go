package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

// qveil-chat: Self-sovereign Post-Quantum P2P & Dead-Drop Messenger (Q-Veil Whisper).
// Supports two modes:
//   -mode relay  : Runs a zero-metadata, RAM-only blinded dead-drop mailbox node
//   -mode client : Runs a local encrypted messenger API + browser UI on 127.0.0.1:8787
func main() {
	mode := flag.String("mode", "client", "Mode: client | relay")
	listen := flag.String("listen", "127.0.0.1:8787", "HTTP listen address")
	relayURL := flag.String("relay", "", "Dead-drop mailbox relay URL (e.g. http://127.0.0.1:8788)")
	boxTTL := flag.Duration("ttl", 24*time.Hour, "Dead-drop RAM mailbox retention TTL (relay mode)")
	flag.Parse()

	if *mode == "relay" {
		dd := qveil.NewWhisperDeadDropServer(*boxTTL)
		log.Printf("qveil-chat [whisper-deaddrop-relay] listening on http://%s | ram-only=true | ttl=%s", *listen, *boxTTL)
		log.Fatal(http.ListenAndServe(*listen, dd.Handler()))
	}

	profile, err := qveil.NewWhisperProfile()
	if err != nil {
		log.Fatalf("init whisper profile: %v", err)
	}
	var mu sync.Mutex
	sessions := make(map[string]*qveil.WhisperRatchetSession)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/bundle", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"idHex":      profile.Identity.IDHex,
			"mailboxTag": qveil.WhisperMailboxTag(profile.Identity.IDHex, time.Now().UTC().Format("2006-01-02")),
			"bundle":     profile.Bundle,
		})
	})

	mux.HandleFunc("/api/send", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			PeerBundle qveil.WhisperPreKeyBundle `json:"peerBundle"`
			Message    string                    `json:"message"`
			Ratchet    bool                      `json:"ratchet"`
			RelayURL   string                    `json:"relayUrl"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		mu.Lock()
		sess, ok := sessions[req.PeerBundle.Identity.IDHex]
		if !ok {
			var err error
			sess, err = qveil.NewWhisperInitiatorSession(profile, req.PeerBundle)
			if err != nil {
				mu.Unlock()
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			sessions[req.PeerBundle.Identity.IDHex] = sess
		}
		mu.Unlock()

		env, err := sess.Encrypt([]byte(req.Message), req.Ratchet)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		envBytes, _ := json.Marshal(env)
		targetRelay := req.RelayURL
		if targetRelay == "" {
			targetRelay = *relayURL
		}
		if targetRelay != "" {
			tag := qveil.WhisperMailboxTag(req.PeerBundle.Identity.IDHex, time.Now().UTC().Format("2006-01-02"))
			resp, err := http.Post(targetRelay+"/v1/whisper/drop/"+tag, "application/json", bytes.NewReader(envBytes))
			if err != nil || resp.StatusCode != http.StatusOK {
				http.Error(w, fmt.Sprintf("relay drop failed: %v", err), http.StatusBadGateway)
				return
			}
			resp.Body.Close()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(envBytes)
	})

	mux.HandleFunc("/api/decrypt", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			PeerIDHex string                `json:"peerIdHex"`
			Envelope  qveil.WhisperEnvelope `json:"envelope"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		peerID := req.PeerIDHex
		if peerID == "" && req.Envelope.SenderPub != nil {
			peerID = req.Envelope.SenderPub.IDHex
		}
		mu.Lock()
		sess, ok := sessions[peerID]
		if !ok {
			var err error
			sess, err = qveil.NewWhisperResponderSession(profile, peerID)
			if err != nil {
				mu.Unlock()
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			sessions[peerID] = sess
		}
		mu.Unlock()

		pt, err := sess.Decrypt(&req.Envelope)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"from":    peerID,
			"epoch":   req.Envelope.Epoch,
			"msgNum":  req.Envelope.MsgNum,
			"message": string(pt),
		})
	})

	log.Printf("qveil-chat [whisper-client] listening on http://%s | id=%s | pqc=X25519+HQC-256+ML-KEM-1024",
		*listen, profile.Identity.IDHex[:16])
	if err := http.ListenAndServe(*listen, mux); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
