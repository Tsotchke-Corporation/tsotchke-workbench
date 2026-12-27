package qveil

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SSEPadBlockSize pads every Server-Sent Events (SSE) token chunk to a uniform 256-byte boundary
// using valid SSE comment padding (": <pad>\n"), defeating encrypted token-length side-channel
// attacks (Weiss et al. 2024) without breaking standard OpenAI SDK / EventSource parsers!
const SSEPadBlockSize = 256

// PadSSEChunk pads an SSE event line ("data: {...}\n\n") to an exact multiple of SSEPadBlockSize
// using a valid RFC 8895 SSE comment line (ignored by all OpenAI clients).
// Replaces embedded CR/LF characters with spaces to defeat SSE event-splitting side-channel injection.
func PadSSEChunk(eventLine string) []byte {
	trimmed := strings.TrimRight(eventLine, "\r\n")
	trimmed = strings.ReplaceAll(trimmed, "\r", " ")
	trimmed = strings.ReplaceAll(trimmed, "\n", " ")
	base := trimmed + "\n"
	// Need at least 3 bytes for ":\n\n" or ":<pad>\n\n"
	rem := (len(base) + 3) % SSEPadBlockSize
	padLen := 0
	if rem != 0 {
		padLen = SSEPadBlockSize - rem
	}
	var buf bytes.Buffer
	buf.Grow(len(base) + 3 + padLen)
	buf.WriteString(base)
	buf.WriteByte(':')
	for i := 0; i < padLen; i++ {
		buf.WriteByte('0')
	}
	buf.WriteString("\n\n")
	return buf.Bytes()
}

// ZKInferenceProxy sits in front of an OpenAI-compatible LLM backend (e.g. Mothra openai_gateway_v1.py)
// and enforces:
// 1. RFC 9474 blind voucher admission via X-QVeil-Voucher (base64-encoded AccessVoucher JSON)
// 2. Complete stripping of client-identifying headers (IP, Cookie, User-Agent, Origin, Referer)
// 3. Uniform 256-byte SSE chunk padding to defeat encrypted token-length side-channel attacks
type ZKInferenceProxy struct {
	BackendURL      string
	VoucherVerifier *VoucherVerifier
	HTTPClient      *http.Client

	RequestsServed  atomic.Uint64
	VouchersRejected atomic.Uint64
}

func NewZKInferenceProxy(backendURL string, vv *VoucherVerifier) (*ZKInferenceProxy, error) {
	if backendURL == "" || vv == nil {
		return nil, errors.New("backendURL and VoucherVerifier are required")
	}
	return &ZKInferenceProxy{
		BackendURL:      strings.TrimRight(backendURL, "/"),
		VoucherVerifier: vv,
		HTTPClient:      &http.Client{},
	}, nil
}

func (p *ZKInferenceProxy) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":               true,
			"service":          "qveil-zk-inference-proxy",
			"blindScheme":      "RFC9474-RSABSSA-SHA384-PSS-Randomized",
			"ssePadBlockBytes": SSEPadBlockSize,
			"requestsServed":   p.RequestsServed.Load(),
		})
	})
	mux.HandleFunc("/", p.handleInference)
	return mux
}

func (p *ZKInferenceProxy) handleInference(w http.ResponseWriter, r *http.Request) {
	rawHdr := strings.TrimSpace(r.Header.Get("X-QVeil-Voucher"))
	if rawHdr == "" {
		p.VouchersRejected.Add(1)
		http.Error(w, "missing X-QVeil-Voucher (RFC 9474 blind voucher required for ZK inference)", http.StatusUnauthorized)
		return
	}
	vBytes, err := base64.StdEncoding.DecodeString(rawHdr)
	if err != nil {
		p.VouchersRejected.Add(1)
		http.Error(w, "invalid base64 X-QVeil-Voucher", http.StatusBadRequest)
		return
	}
	var voucher AccessVoucher
	if err := json.Unmarshal(vBytes, &voucher); err != nil {
		p.VouchersRejected.Add(1)
		http.Error(w, "malformed AccessVoucher JSON", http.StatusBadRequest)
		return
	}
	// Validate request path & body size BEFORE redeeming the user's paid blind voucher!
	cleanPath := path.Clean("/" + r.URL.Path)
	if strings.Contains(r.URL.Path, "..") || strings.Contains(r.URL.RequestURI(), "@") || !strings.HasPrefix(cleanPath, "/v1/") {
		http.Error(w, "invalid inference endpoint path", http.StatusBadRequest)
		return
	}
	const maxReqBody = 16 * 1024 * 1024
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxReqBody+1))
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	if len(bodyBytes) > maxReqBody {
		http.Error(w, "request body exceeds 16 MiB limit", http.StatusRequestEntityTooLarge)
		return
	}

	if err := p.VoucherVerifier.Redeem(&voucher); err != nil {
		p.VouchersRejected.Add(1)
		http.Error(w, "voucher rejected: "+err.Error(), http.StatusForbidden)
		return
	}

	// Build sanitized upstream request: strip ALL client-identifying headers (zero IP/UA/cookie leakage!)
	targetURL := p.BackendURL + cleanPath
	if r.URL.RawQuery != "" {
		targetURL += "?" + r.URL.RawQuery
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		http.Error(w, "upstream request build failed", http.StatusInternalServerError)
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		upReq.Header.Set("Content-Type", ct)
	}
	if acc := r.Header.Get("Accept"); acc != "" {
		upReq.Header.Set("Accept", acc)
	}
	upReq.Header.Set("X-QVeil-ZK-Verified", "true")

	upResp, err := p.HTTPClient.Do(upReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream backend error: %v", err), http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()

	ct := upResp.Header.Get("Content-Type")
	if strings.Contains(ct, "text/event-stream") {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-QVeil-SSE-Padded", fmt.Sprintf("%d", SSEPadBlockSize))
		w.WriteHeader(upResp.StatusCode)

		flusher, _ := w.(http.Flusher)
		var wMu sync.Mutex
		stopDecoy := make(chan struct{})
		decoyDone := make(chan struct{})
		// Background Poisson-timed 256-byte SSE comment cover traffic hides prefill stalls
		// and speculative-decoding token bursts from passive network observers.
		go func() {
			defer close(decoyDone)
			for {
				waitMs := SamplePoissonDelayMs(180)
				if waitMs < 40 {
					waitMs = 40
				}
				select {
				case <-stopDecoy:
					return
				case <-r.Context().Done():
					return
				case <-time.After(time.Duration(waitMs) * time.Millisecond):
					wMu.Lock()
					_, _ = w.Write(PadSSEChunk(":"))
					if flusher != nil {
						flusher.Flush()
					}
					wMu.Unlock()
				}
			}
		}()

		scanner := bufio.NewScanner(upResp.Body)
		scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data:") {
				wMu.Lock()
				_, _ = w.Write(PadSSEChunk(line))
				if flusher != nil {
					flusher.Flush()
				}
				wMu.Unlock()
			}
		}
		close(stopDecoy)
		<-decoyDone
		if scanner.Err() == nil {
			p.RequestsServed.Add(1)
		}
		return
	}

	// Pad non-streaming JSON responses to uniform 4096-byte multiples (trailing JSON whitespace)
	// so response Content-Length cannot fingerprint model or answer length.
	const jsonPadBlock = 4096
	rawResp, readErr := io.ReadAll(io.LimitReader(upResp.Body, 16*1024*1024))
	if readErr != nil {
		http.Error(w, "upstream response read failed", http.StatusBadGateway)
		return
	}
	if ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	if strings.Contains(ct, "application/json") && len(rawResp) > 0 {
		rem := len(rawResp) % jsonPadBlock
		if rem != 0 {
			pad := bytes.Repeat([]byte(" "), jsonPadBlock-rem)
			rawResp = append(rawResp, pad...)
		}
		w.Header().Set("X-QVeil-Padded", fmt.Sprintf("%d", jsonPadBlock))
	}
	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(rawResp)
	p.RequestsServed.Add(1)
}
