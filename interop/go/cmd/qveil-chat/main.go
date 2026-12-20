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
	relayURL := flag.String("relay", "https://qveil-issuer-production.up.railway.app", "Dead-drop mailbox relay URL")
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
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, whisperUIHTML)
	})
	mux.HandleFunc("/api/bundle", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"idHex":      profile.Identity.IDHex,
			"relayUrl":   *relayURL,
			"mailboxTag": qveil.WhisperMailboxTag(profile.Identity.IDHex, time.Now().UTC().Format("2006-01-02")),
			"bundle":     profile.Bundle,
		})
	})

	mux.HandleFunc("/api/fetch-inbox", func(w http.ResponseWriter, r *http.Request) {
		targetRelay := r.URL.Query().Get("relay")
		if targetRelay == "" {
			targetRelay = *relayURL
		}
		tag := qveil.WhisperMailboxTag(profile.Identity.IDHex, time.Now().UTC().Format("2006-01-02"))
		resp, err := http.Get(targetRelay + "/v1/whisper/fetch/" + tag + "?burn=1")
		if err != nil {
			http.Error(w, "fetch relay failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		var rawInbox struct {
			Messages []struct {
				ID       string                `json:"id"`
				Envelope qveil.WhisperEnvelope `json:"envelope"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&rawInbox); err != nil {
			http.Error(w, "decode inbox failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		decrypted := make([]map[string]any, 0, len(rawInbox.Messages))
		for _, item := range rawInbox.Messages {
			peerID := ""
			if item.Envelope.SenderPub != nil {
				peerID = item.Envelope.SenderPub.IDHex
			}
			mu.Lock()
			sess, ok := sessions[peerID]
			if !ok && peerID != "" {
				sess, _ = qveil.NewWhisperResponderSession(profile, peerID)
				if sess != nil {
					sessions[peerID] = sess
				}
			}
			mu.Unlock()
			if sess == nil {
				continue
			}
			pt, err := sess.Decrypt(&item.Envelope)
			if err != nil {
				continue
			}
			decrypted = append(decrypted, map[string]any{
				"id":      item.ID,
				"from":    peerID,
				"epoch":   item.Envelope.Epoch,
				"msgNum":  item.Envelope.MsgNum,
				"message": string(pt),
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"messages": decrypted})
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

const whisperUIHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Q-Veil Whisper — Post-Quantum P2P Messenger</title>
<style>
  :root { --bg:#090d16; --card:#111827; --border:#1f2937; --fg:#f3f4f6; --muted:#9ca3af; --accent:#10b981; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--fg); padding:24px; }
  .wrap { max-width:960px; margin:0 auto; }
  h1 { margin:0 0 6px; font-size:1.5rem; }
  .sub { color:var(--muted); margin:0 0 20px; font-size:.92rem; }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
  @media (max-width:760px) { .grid { grid-template-columns:1fr; } }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; }
  .badge { display:inline-block; background:#064e3b; color:#6ee7b7; padding:3px 8px; border-radius:999px; font-size:.75rem; font-weight:600; }
  textarea, input { width:100%; background:#0b1220; color:var(--fg); border:1px solid var(--border); border-radius:8px; padding:10px; font-family:ui-monospace,SFMono-Regular,monospace; font-size:.82rem; margin-top:6px; }
  button { background:var(--accent); color:#052e16; border:0; border-radius:8px; padding:9px 14px; font-weight:700; cursor:pointer; margin-top:10px; }
  button.ghost { background:#1f2937; color:var(--fg); }
  .msg { background:#0b1220; border:1px solid var(--border); border-radius:8px; padding:10px; margin-top:8px; }
  .meta { color:var(--muted); font-size:.75rem; font-family:monospace; }
</style>
</head>
<body>
<div class="wrap">
  <span class="badge">X25519 + HQC-256 + ML-KEM-1024 · SPQR RATCHET · ZERO PHONE NUMBER</span>
  <h1>Q-Veil Whisper</h1>
  <p class="sub">Zero-metadata Post-Quantum P2P &amp; RAM-only dead-drop messenger. Every envelope is padded to an exact 4112-byte uniform cell.</p>

  <div class="card" style="margin-bottom:16px;">
    <strong>Your Self-Sovereign PQ PreKey Bundle</strong> (share with contacts — signed by Ed25519 + SLH-DSA + ML-DSA-87)
    <div class="meta" id="my-id" style="margin-top:4px;">Loading identity…</div>
    <textarea id="my-bundle" rows="4" readonly></textarea>
    <button class="ghost" onclick="navigator.clipboard.writeText(document.getElementById('my-bundle').value)">Copy My PreKey Bundle</button>
  </div>

  <div class="grid">
    <div class="card">
      <strong>Send PQ Encrypted Message</strong>
      <textarea id="peer-bundle" rows="4" placeholder="Paste contact's PreKey Bundle JSON…"></textarea>
      <textarea id="msg-text" rows="3" placeholder="Type confidential message (padded to uniform 4096B cell)…"></textarea>
      <label style="display:flex;align-items:center;gap:8px;margin-top:8px;font-size:.85rem;color:var(--muted);">
        <input type="checkbox" id="force-ratchet" style="width:auto;margin:0;" /> Force fresh X25519 + HQC-256 + ML-KEM-1024 SPQR ratchet step
      </label>
      <button onclick="sendMsg()">Encrypt &amp; Drop (Zero Metadata)</button>
      <div class="meta" id="send-status" style="margin-top:8px;"></div>
    </div>

    <div class="card">
      <strong>Burn-On-Fetch Dead-Drop Inbox</strong>
      <p class="meta">Fetches from your rotating daily SHA3-256 blinded mailbox and burns RAM copy immediately.</p>
      <button onclick="fetchInbox()">Fetch &amp; Decrypt Inbox</button>
      <div id="inbox"></div>
    </div>
  </div>
</div>
<script>
async function init() {
  const r = await fetch('/api/bundle').then(x => x.json());
  document.getElementById('my-id').textContent = 'ID: ' + r.idHex + ' | Relay: ' + r.relayUrl;
  document.getElementById('my-bundle').value = JSON.stringify(r.bundle);
}
async function sendMsg() {
  const st = document.getElementById('send-status');
  st.textContent = 'Encrypting with X25519 + HQC-256 + ML-KEM-1024…';
  try {
    const peerBundle = JSON.parse(document.getElementById('peer-bundle').value);
    const message = document.getElementById('msg-text').value;
    const ratchet = document.getElementById('force-ratchet').checked;
    const res = await fetch('/api/send', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ peerBundle, message, ratchet })
    });
    if (!res.ok) throw new Error(await res.text());
    const env = await res.json();
    st.textContent = 'Sent! Epoch=' + env.epoch + ' Msg#' + env.msgNum + ' (4112-byte uniform cell)';
    document.getElementById('msg-text').value = '';
  } catch (e) { st.textContent = 'Error: ' + e.message; }
}
async function fetchInbox() {
  const box = document.getElementById('inbox');
  const res = await fetch('/api/fetch-inbox');
  const data = await res.json();
  if (!data.messages || !data.messages.length) {
    box.innerHTML = '<div class="meta" style="margin-top:10px;">No new messages in blinded dead-drop.</div>';
    return;
  }
  box.innerHTML = data.messages.map(m =>
    '<div class="msg"><div class="meta">From ' + m.from.slice(0,16) + '… · Epoch ' + m.epoch + ' · #' + m.msgNum + '</div><div>' +
    m.message.replace(/</g,'&lt;') + '</div></div>'
  ).join('');
}
init();
</script>
</body>
</html>`
