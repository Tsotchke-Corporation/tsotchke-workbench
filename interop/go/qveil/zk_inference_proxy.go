package qveil

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"path"
	"strconv"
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
	BackendURL           string
	UpstreamBearerToken  string // Optional server-side Bearer API key injected to upstream (never exposed to client)
	VoucherVerifier      *VoucherVerifier
	CreditLedger         *BlindCreditLedger // Optional: enables metered denominated blind-credit streaming + blind change
	MicrocreditsPerToken uint64             // Default 100 uC ($0.0001/token) when CreditLedger is enabled
	HTTPClient           *http.Client

	RequestsServed   atomic.Uint64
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
			"creditsMetered":   p.CreditLedger != nil,
			"ssePadBlockBytes": SSEPadBlockSize,
			"requestsServed":   p.RequestsServed.Load(),
		})
	})
	mux.HandleFunc("/", p.handleInference)
	return mux
}

func (p *ZKInferenceProxy) handleInference(w http.ResponseWriter, r *http.Request) {
	rawHdr := strings.TrimSpace(r.Header.Get("X-QVeil-Voucher"))
	rawCreditsHdr := strings.TrimSpace(r.Header.Get("X-QVeil-Credit-Notes"))
	if rawHdr == "" && rawCreditsHdr == "" {
		p.VouchersRejected.Add(1)
		http.Error(w, "missing X-QVeil-Voucher or X-QVeil-Credit-Notes", http.StatusUnauthorized)
		return
	}

	var voucher AccessVoucher
	var creditNotes []*DenominatedNote
	var blindedChange map[uint64][][]byte
	useCredits := rawCreditsHdr != ""

	if useCredits {
		if p.CreditLedger == nil {
			http.Error(w, "blind-credit metering not enabled on this proxy", http.StatusServiceUnavailable)
			return
		}
		cBytes, err := base64.StdEncoding.DecodeString(rawCreditsHdr)
		if err != nil {
			p.VouchersRejected.Add(1)
			http.Error(w, "invalid base64 X-QVeil-Credit-Notes", http.StatusBadRequest)
			return
		}
		if err := json.Unmarshal(cBytes, &creditNotes); err != nil || len(creditNotes) == 0 {
			p.VouchersRejected.Add(1)
			http.Error(w, "malformed DenominatedNote JSON array", http.StatusBadRequest)
			return
		}
		if chHdr := strings.TrimSpace(r.Header.Get("X-QVeil-Blinded-Change")); chHdr != "" {
			chRaw, err := base64.StdEncoding.DecodeString(chHdr)
			if err != nil {
				http.Error(w, "invalid base64 X-QVeil-Blinded-Change", http.StatusBadRequest)
				return
			}
			var rawMap map[string][]string
			if err := json.Unmarshal(chRaw, &rawMap); err != nil {
				http.Error(w, "malformed X-QVeil-Blinded-Change JSON", http.StatusBadRequest)
				return
			}
			blindedChange = make(map[uint64][][]byte, len(rawMap))
			for k, list := range rawMap {
				d, err := strconv.ParseUint(k, 10, 64)
				if err != nil {
					http.Error(w, "invalid denomination key in X-QVeil-Blinded-Change", http.StatusBadRequest)
					return
				}
				for _, b64 := range list {
					b, err := base64.StdEncoding.DecodeString(b64)
					if err != nil {
						http.Error(w, "invalid base64 change entry", http.StatusBadRequest)
						return
					}
					blindedChange[d] = append(blindedChange[d], b)
				}
			}
		}
	} else {
		vBytes, err := base64.StdEncoding.DecodeString(rawHdr)
		if err != nil {
			p.VouchersRejected.Add(1)
			http.Error(w, "invalid base64 X-QVeil-Voucher", http.StatusBadRequest)
			return
		}
		if err := json.Unmarshal(vBytes, &voucher); err != nil {
			p.VouchersRejected.Add(1)
			http.Error(w, "malformed AccessVoucher JSON", http.StatusBadRequest)
			return
		}
	}
	// Validate request path & body size BEFORE redeeming the user's paid blind voucher/credits!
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

	var creditRes *CreditReservation
	pricePerTok := p.MicrocreditsPerToken
	if pricePerTok == 0 {
		pricePerTok = 100 // $0.0001/token default
	}
	if useCredits {
		res, err := p.CreditLedger.Reserve("selene_zk_inference", creditNotes, pricePerTok)
		if err != nil {
			p.VouchersRejected.Add(1)
			http.Error(w, "credit reservation rejected: "+err.Error(), http.StatusPaymentRequired)
			return
		}
		creditRes = res
	} else {
		if err := p.VoucherVerifier.Redeem(&voucher); err != nil {
			p.VouchersRejected.Add(1)
			http.Error(w, "voucher rejected: "+err.Error(), http.StatusForbidden)
			return
		}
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
	if p.UpstreamBearerToken != "" {
		upReq.Header.Set("Authorization", "Bearer "+p.UpstreamBearerToken)
	}
	upReq.Header.Set("X-QVeil-ZK-Verified", "true")

	upResp, err := p.HTTPClient.Do(upReq)
	if err != nil {
		if creditRes != nil {
			// Upstream failed before delivering any tokens: 0-debit settlement (100% blind change refund)
			_, _ = p.CreditLedger.Settle(creditRes.ID, 0, blindedChange)
		}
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
		var tokensStreamed uint64
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data:") {
				payloadStr := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
				isDone := payloadStr == "[DONE]"
				if creditRes != nil && !isDone {
					if (tokensStreamed+1)*pricePerTok > creditRes.Tendered {
						break // Hard prepaid budget cap — never overrun tendered credits!
					}
					tokensStreamed++
				}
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
		if creditRes != nil {
			actualDebit := tokensStreamed * pricePerTok
			if settled, sErr := p.CreditLedger.Settle(creditRes.ID, actualDebit, blindedChange); sErr == nil {
				if metaBytes, mErr := json.Marshal(map[string]any{"qveil_settlement": settled}); mErr == nil {
					wMu.Lock()
					_, _ = w.Write(PadSSEChunk("data: " + string(metaBytes)))
					if flusher != nil {
						flusher.Flush()
					}
					wMu.Unlock()
				}
			}
		}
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
		if creditRes != nil {
			// Upstream response failed before delivery: settle 0 debit for full blind change refund.
			_, _ = p.CreditLedger.Settle(creditRes.ID, 0, blindedChange)
		}
		http.Error(w, "upstream response read failed", http.StatusBadGateway)
		return
	}
	if creditRes != nil {
		var actualDebit uint64
		if upResp.StatusCode >= 200 && upResp.StatusCode < 300 {
			var usageWrap struct {
				Usage struct {
					PromptTokens     uint64 `json:"prompt_tokens"`
					CompletionTokens uint64 `json:"completion_tokens"`
					TotalTokens      uint64 `json:"total_tokens"`
				} `json:"usage"`
			}
			var tokens uint64
			if json.Unmarshal(rawResp, &usageWrap) == nil {
				if usageWrap.Usage.TotalTokens > 0 {
					tokens = usageWrap.Usage.TotalTokens
				} else if usageWrap.Usage.PromptTokens > math.MaxUint64-usageWrap.Usage.CompletionTokens {
					tokens = math.MaxUint64
				} else {
					tokens = usageWrap.Usage.PromptTokens + usageWrap.Usage.CompletionTokens
				}
			}
			if tokens == 0 {
				tokens = 1
			}
			if pricePerTok > 0 && tokens > math.MaxUint64/pricePerTok {
				actualDebit = creditRes.Tendered
			} else {
				actualDebit = tokens * pricePerTok
			}
			if actualDebit > creditRes.Tendered {
				actualDebit = creditRes.Tendered
			}
		}
		if settled, sErr := p.CreditLedger.Settle(creditRes.ID, actualDebit, blindedChange); sErr == nil {
			if metaBytes, mErr := json.Marshal(settled); mErr == nil {
				w.Header().Set("X-QVeil-Settlement", base64.StdEncoding.EncodeToString(metaBytes))
			}
		}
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
