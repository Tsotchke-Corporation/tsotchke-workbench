package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// qveil-ai-proxy: 1-Line Local OpenAI-Compatible Proxy for Zero-Knowledge Private AI.
// Point Cursor, Cline, Claude Code, or OpenWebUI at http://127.0.0.1:11435/v1.
// Automatically rotates unblinded RFC 9474 AccessVouchers (X-QVeil-Voucher) per request
// and optionally tunnels all upstream traffic through a 3-hop Q-Veil SOCKS5 VPN!
type voucherPool struct {
	mu       sync.Mutex
	vouchers []json.RawMessage
	path     string
}

func loadVoucherPool(path string) (*voucherPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	var list []json.RawMessage
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, err
		}
	} else {
		list = []json.RawMessage{json.RawMessage(trimmed)}
	}
	return &voucherPool{vouchers: list, path: path}, nil
}

func (p *voucherPool) pop() (string, int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.vouchers) == 0 {
		return "", 0, fmt.Errorf("voucher pool exhausted (mint more at https://pq.tsotchke.net/stake)")
	}
	v := p.vouchers[0]
	p.vouchers = p.vouchers[1:]
	if p.path != "" {
		if out, err := json.MarshalIndent(p.vouchers, "", "  "); err == nil {
			_ = os.WriteFile(p.path, out, 0600)
		}
	}
	return base64.StdEncoding.EncodeToString(v), len(p.vouchers), nil
}

func main() {
	listen := flag.String("listen", "127.0.0.1:11435", "Local OpenAI-compatible HTTP bind address")
	upstream := flag.String("upstream", "https://api.tsotchke.ai", "Upstream Mothra Private AI base URL")
	vouchersFile := flag.String("vouchers", "qveil_vouchers.json", "Path to unblinded RFC 9474 AccessVoucher JSON file")
	socks5 := flag.String("socks5", "", "Optional Q-Veil 3-hop SOCKS5 proxy (e.g. 127.0.0.1:1080)")
	flag.Parse()

	pool, err := loadVoucherPool(*vouchersFile)
	if err != nil {
		log.Fatalf("load vouchers (%s): %v", *vouchersFile, err)
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
	}
	if *socks5 != "" {
		proxyAddr := *socks5
		if !strings.Contains(proxyAddr, "://") {
			proxyAddr = "socks5h://" + proxyAddr
		}
		u, err := url.Parse(proxyAddr)
		if err != nil {
			log.Fatalf("invalid -socks5 URL: %v", err)
		}
		transport.Proxy = http.ProxyURL(u)
	}
	client := &http.Client{Transport: transport, Timeout: 120 * time.Second}
	base := strings.TrimRight(*upstream, "/")

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
		if err != nil {
			http.Error(w, "read body failed", http.StatusBadRequest)
			return
		}
		upReq, err := http.NewRequestWithContext(r.Context(), r.Method, base+r.URL.RequestURI(), bytes.NewReader(body))
		if err != nil {
			http.Error(w, "upstream request build failed", http.StatusInternalServerError)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "" {
			upReq.Header.Set("Content-Type", ct)
		}
		upReq.Header.Set("X-ZDR", "1")
		// Attach a fresh unlinkable blind voucher on inference POSTs
		if r.Method == http.MethodPost {
			vB64, remaining, err := pool.pop()
			if err != nil {
				http.Error(w, err.Error(), http.StatusPaymentRequired)
				return
			}
			upReq.Header.Set("X-QVeil-Voucher", vB64)
			log.Printf("[qveil-ai-proxy] %s %s -> rotated blind voucher (%d remaining)", r.Method, r.URL.Path, remaining)
		}

		resp, err := client.Do(upReq)
		if err != nil {
			http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		flusher, _ := w.(http.Flusher)
		buf := make([]byte, 4096)
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
				if flusher != nil {
					flusher.Flush()
				}
			}
			if rerr != nil {
				break
			}
		}
	})

	log.Printf("qveil-ai-proxy listening on http://%s/v1 -> %s | socks5=%q | vouchers=%d",
		*listen, base, *socks5, len(pool.vouchers))
	log.Fatal(http.ListenAndServe(*listen, handler))
}
