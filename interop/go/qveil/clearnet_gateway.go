package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// Phase 2: Uncensorable Clearnet Gateway with RFC 9421 Triple-Family PQ Signing
//
// Disposable, stateless clearnet-to-`.qveil` HTTP reverse-proxy gateway:
//   1. Accepts ordinary clearnet browser HTTP/HTTPS requests.
//   2. Forwards them strictly over a Q-Veil MeshNode (`.qveil` E2E PQ tunnel)
//      while stripping clearnet client IP headers — origin IP is NEVER exposed.
//   3. Injects `QVeil-Location: http://<serviceID>.qveil` on every response so
//      Q-Veil clients/extensions auto-upgrade to native `.qveil`.
//   4. Origin signs every dynamic HTTP response (status, content-type,
//      sha3-256(body), qveil-service-id, timestamp, nonce) with Triple-Family
//      DualSig (Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87) in RFC 9421 / RFC 9530
//      headers (`Signature-Input`, `Signature`, `Content-Digest`), so a rogue or
//      compromised gateway CANNOT tamper with or forge dynamic responses!
// ============================================================================

const (
	HeaderQVeilLocation  = "QVeil-Location"
	HeaderQVeilServiceID = "QVeil-Service-Id"
	HeaderQVeilPublicKey = "QVeil-Public-Key"
	HeaderQVeilSigNonce  = "QVeil-Sig-Nonce"
	HeaderContentDigest  = "Content-Digest"
	HeaderSignatureInput = "Signature-Input"
	HeaderSignature      = "Signature"

	qveilHTTPSigLabel      = "qveil-pq-v1"
	qveilHTTPSigAlg        = "ed25519-slhdsa128f-mldsa87"
	qveilHTTPSigDomain     = "QVEIL-RFC9421-HTTP-V1"
	qveilHTTPSigComponents = `("@status" "content-type" "content-digest" "qveil-service-id" "qveil-sig-nonce")`

	defaultGatewayMaxBody       = 16 * 1024 * 1024 // 16 MiB
	defaultGatewayReqTimeout    = 30 * time.Second
	defaultGatewayMaxSigAge     = 5 * time.Minute
	defaultGatewayMaxClockSkew  = 60 * time.Second
	defaultGatewayMaxRespHdrB   = 256 * 1024 // Accommodates PQ PublicIdentity + DualSig headers
	defaultHTTPNonceCacheMaxCap = 8192
)

// HTTPNonceCache provides optional bounded replay protection for RFC 9421 signed
// `.qveil` HTTP responses keyed by `(serviceID, nonce)`.
type HTTPNonceCache struct {
	mu      sync.Mutex
	entries map[string]int64 // "<serviceID>:<nonce>" -> expiry Unix seconds
	maxCap  int
}

// NewHTTPNonceCache returns a bounded replay cache for signed HTTP exchanges.
func NewHTTPNonceCache(maxEntries int) *HTTPNonceCache {
	if maxEntries <= 0 {
		maxEntries = defaultHTTPNonceCacheMaxCap
	}
	return &HTTPNonceCache{
		entries: make(map[string]int64),
		maxCap:  maxEntries,
	}
}

func (c *HTTPNonceCache) checkAndRecord(serviceID, nonce string, nowUnix, expiryUnix int64) error {
	key := serviceID + ":" + nonce
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, seen := c.entries[key]; seen {
		return errors.New("FAIL-CLOSED: replayed Q-Veil HTTP signature nonce")
	}
	if len(c.entries) >= c.maxCap {
		for k, exp := range c.entries {
			if exp <= nowUnix {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.maxCap {
			return errors.New("FAIL-CLOSED: Q-Veil HTTP nonce replay cache full")
		}
	}
	c.entries[key] = expiryUnix
	return nil
}

// HTTPExchangeVerifyOptions configures RFC 9421 Triple-Family response verification.
type HTTPExchangeVerifyOptions struct {
	// ExpectedServiceID pins the expected 64-hex `.qveil` origin ID.
	ExpectedServiceID string

	// ExpectedPublicKey optionally pins the exact origin PublicIdentity. When nil,
	// the verifier parses `QVeil-Public-Key`, recomputes IDHex from the keys via
	// PublicIdentity.Validate(), and requires constant-time match with ExpectedServiceID.
	ExpectedPublicKey *PublicIdentity

	// Now overrides the verification clock (defaults to time.Now().UTC()).
	Now time.Time

	// MaxAge limits how old `created` may be (defaults to 5m).
	MaxAge time.Duration

	// MaxClockSkew limits how far in the future `created` may be (defaults to 60s).
	MaxClockSkew time.Duration

	// ReplayCache optionally rejects replayed `(serviceID, nonce)` responses.
	ReplayCache *HTTPNonceCache
}

func validateSigNonce(nonce string) error {
	if len(nonce) < 8 || len(nonce) > 128 {
		return fmt.Errorf("invalid signature nonce length %d (must be 8..128)", len(nonce))
	}
	for i := 0; i < len(nonce); i++ {
		ch := nonce[i]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if !isAlphaNum && ch != '_' && ch != '-' {
			return fmt.Errorf("invalid character %q in signature nonce", ch)
		}
	}
	return nil
}

func hasCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

func formatContentDigestHeader(body []byte) string {
	sum := sha3.Sum256(body)
	return "sha3-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

func formatSignatureParams(createdUnix int64, serviceID, nonce string) string {
	return fmt.Sprintf(`%s;created=%d;keyid="%s";alg="%s";nonce="%s"`,
		qveilHTTPSigComponents, createdUnix, serviceID, qveilHTTPSigAlg, nonce)
}

func buildHTTPExchangeSignatureBase(statusCode int, contentType, contentDigest, serviceID, nonce, sigParams string) []byte {
	var b bytes.Buffer
	b.WriteString(`"qveil-domain": `)
	b.WriteString(qveilHTTPSigDomain)
	b.WriteByte('\n')
	b.WriteString(`"@status": `)
	b.WriteString(strconv.Itoa(statusCode))
	b.WriteByte('\n')
	b.WriteString(`"content-type": `)
	b.WriteString(contentType)
	b.WriteByte('\n')
	b.WriteString(`"content-digest": `)
	b.WriteString(contentDigest)
	b.WriteByte('\n')
	b.WriteString(`"qveil-service-id": `)
	b.WriteString(serviceID)
	b.WriteByte('\n')
	b.WriteString(`"qveil-sig-nonce": `)
	b.WriteString(nonce)
	b.WriteByte('\n')
	b.WriteString(`"@signature-params": `)
	b.WriteString(sigParams)
	return b.Bytes()
}

func singleHeaderValue(hdr http.Header, key string) (string, bool, error) {
	if hdr == nil {
		return "", false, nil
	}
	vals := hdr.Values(key)
	if len(vals) == 0 {
		return "", false, nil
	}
	if len(vals) > 1 {
		return "", true, fmt.Errorf("FAIL-CLOSED: duplicate header %q rejected", key)
	}
	return vals[0], true, nil
}

// SignHTTPExchange signs an HTTP response using the origin's Triple-Family DualSig
// (Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87) and writes RFC 9421 / RFC 9530 headers
// (`Content-Digest`, `QVeil-Service-Id`, `QVeil-Sig-Nonce`, `QVeil-Public-Key`,
// `Signature-Input`, `Signature`) into hdr.
func SignHTTPExchange(origin *ScopedIdentity, statusCode int, hdr http.Header, body []byte, now time.Time, nonce string) error {
	if origin == nil {
		return errors.New("qveil http sig: origin identity is nil")
	}
	if hdr == nil {
		return errors.New("qveil http sig: headers map is nil")
	}
	serviceID, err := ParseQVeilAddress(origin.IDHex)
	if err != nil {
		return fmt.Errorf("qveil http sig: invalid origin IDHex: %w", err)
	}
	if statusCode < 100 || statusCode > 599 {
		return fmt.Errorf("qveil http sig: invalid HTTP status code %d", statusCode)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if nonce == "" {
		var raw [16]byte
		if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
			return fmt.Errorf("qveil http sig: generate nonce: %w", err)
		}
		nonce = hex.EncodeToString(raw[:])
	}
	if err := validateSigNonce(nonce); err != nil {
		return fmt.Errorf("qveil http sig: %w", err)
	}
	ctRaw, _, err := singleHeaderValue(hdr, "Content-Type")
	if err != nil {
		return err
	}
	contentType := strings.TrimSpace(ctRaw)
	if hasCRLF(contentType) {
		return errors.New("qveil http sig: CRLF rejected in Content-Type")
	}

	pubJSON, err := json.Marshal(origin.Public())
	if err != nil {
		return fmt.Errorf("qveil http sig: marshal public identity: %w", err)
	}
	contentDigest := formatContentDigestHeader(body)
	sigParams := formatSignatureParams(now.UTC().Unix(), serviceID, nonce)
	sigBase := buildHTTPExchangeSignatureBase(statusCode, contentType, contentDigest, serviceID, nonce, sigParams)
	digest := sha3.Sum256(sigBase)
	dualSig := origin.DualSign(digest[:])

	sigJSON, err := json.Marshal(dualSig)
	if err != nil {
		return fmt.Errorf("qveil http sig: marshal DualSig: %w", err)
	}

	hdr.Set(HeaderContentDigest, contentDigest)
	hdr.Set(HeaderQVeilServiceID, serviceID)
	hdr.Set(HeaderQVeilSigNonce, nonce)
	hdr.Set(HeaderQVeilPublicKey, base64.StdEncoding.EncodeToString(pubJSON))
	hdr.Set(HeaderSignatureInput, qveilHTTPSigLabel+"="+sigParams)
	hdr.Set(HeaderSignature, qveilHTTPSigLabel+"=:"+base64.StdEncoding.EncodeToString(sigJSON)+":")
	return nil
}

// VerifyHTTPExchange strictly verifies an RFC 9421 Triple-Family signed `.qveil` HTTP
// response (status, content-type, sha3-256(body), qveil-service-id, timestamp, nonce,
// and Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87 signatures). Fail-closed on any mismatch,
// missing/duplicate header, expired timestamp, replay, or single-byte body mutation.
func VerifyHTTPExchange(resp *http.Response, body []byte, opts HTTPExchangeVerifyOptions) (*PublicIdentity, error) {
	if resp == nil {
		return nil, errors.New("FAIL-CLOSED: nil HTTP response")
	}

	var expectedID string
	if strings.TrimSpace(opts.ExpectedServiceID) != "" {
		id, err := ParseQVeilAddress(opts.ExpectedServiceID)
		if err != nil {
			return nil, fmt.Errorf("FAIL-CLOSED: invalid ExpectedServiceID: %w", err)
		}
		expectedID = id
	}
	if opts.ExpectedPublicKey != nil {
		if err := opts.ExpectedPublicKey.Validate(); err != nil {
			return nil, fmt.Errorf("FAIL-CLOSED: invalid ExpectedPublicKey: %w", err)
		}
		if expectedID == "" {
			expectedID = opts.ExpectedPublicKey.IDHex
		} else if len(expectedID) != len(opts.ExpectedPublicKey.IDHex) ||
			subtle.ConstantTimeCompare([]byte(expectedID), []byte(opts.ExpectedPublicKey.IDHex)) != 1 {
			return nil, errors.New("FAIL-CLOSED: ExpectedPublicKey IDHex does not match ExpectedServiceID")
		}
	}
	if expectedID == "" {
		return nil, errors.New("FAIL-CLOSED: VerifyHTTPExchange requires ExpectedServiceID or ExpectedPublicKey")
	}

	// Reject duplicate headers across all covered/security fields.
	ctRaw, _, err := singleHeaderValue(resp.Header, "Content-Type")
	if err != nil {
		return nil, err
	}
	contentType := strings.TrimSpace(ctRaw)
	if hasCRLF(contentType) {
		return nil, errors.New("FAIL-CLOSED: CRLF rejected in Content-Type")
	}

	hdrServiceID, ok, err := singleHeaderValue(resp.Header, HeaderQVeilServiceID)
	if err != nil || !ok {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("FAIL-CLOSED: missing QVeil-Service-Id header")
	}
	if hdrServiceID != expectedID || subtle.ConstantTimeCompare([]byte(hdrServiceID), []byte(expectedID)) != 1 {
		return nil, errors.New("FAIL-CLOSED: QVeil-Service-Id header does not match pinned .qveil service")
	}

	nonce, ok, err := singleHeaderValue(resp.Header, HeaderQVeilSigNonce)
	if err != nil || !ok {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("FAIL-CLOSED: missing QVeil-Sig-Nonce header")
	}
	if err := validateSigNonce(nonce); err != nil {
		return nil, fmt.Errorf("FAIL-CLOSED: %w", err)
	}

	// Verify Content-Digest strictly matches SHA3-256(body).
	digestHdr, ok, err := singleHeaderValue(resp.Header, HeaderContentDigest)
	if err != nil || !ok {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("FAIL-CLOSED: missing Content-Digest header")
	}
	wantDigestHdr := formatContentDigestHeader(body)
	if !strings.HasPrefix(digestHdr, "sha3-256=:") || !strings.HasSuffix(digestHdr, ":") ||
		len(digestHdr) != len(wantDigestHdr) ||
		subtle.ConstantTimeCompare([]byte(digestHdr), []byte(wantDigestHdr)) != 1 {
		return nil, errors.New("FAIL-CLOSED: Content-Digest mismatch (body tampered or unsupported digest)")
	}

	// Resolve and pin origin PublicIdentity.
	hdrPubB64, hasHdrPub, err := singleHeaderValue(resp.Header, HeaderQVeilPublicKey)
	if err != nil {
		return nil, err
	}
	var pub PublicIdentity
	if hasHdrPub {
		pubJSON, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdrPubB64))
		if err != nil {
			return nil, fmt.Errorf("FAIL-CLOSED: malformed QVeil-Public-Key base64: %w", err)
		}
		if err := unmarshalStrictJSON(pubJSON, &pub); err != nil {
			return nil, fmt.Errorf("FAIL-CLOSED: malformed QVeil-Public-Key JSON: %w", err)
		}
		if err := pub.Validate(); err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare([]byte(pub.IDHex), []byte(expectedID)) != 1 {
			return nil, errors.New("FAIL-CLOSED: QVeil-Public-Key IDHex does not match pinned .qveil service")
		}
		if opts.ExpectedPublicKey != nil && !publicIdentitiesEqual(pub, *opts.ExpectedPublicKey) {
			return nil, errors.New("FAIL-CLOSED: QVeil-Public-Key header conflicts with pinned ExpectedPublicKey")
		}
	} else if opts.ExpectedPublicKey != nil {
		pub = *opts.ExpectedPublicKey
	} else {
		return nil, errors.New("FAIL-CLOSED: missing QVeil-Public-Key header")
	}

	// Parse and validate RFC 9421 Signature-Input.
	sigInputHdr, ok, err := singleHeaderValue(resp.Header, HeaderSignatureInput)
	if err != nil || !ok {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("FAIL-CLOSED: missing Signature-Input header")
	}
	prefix := qveilHTTPSigLabel + "="
	if !strings.HasPrefix(sigInputHdr, prefix) {
		return nil, errors.New("FAIL-CLOSED: unsupported Signature-Input label")
	}
	sigParams := strings.TrimPrefix(sigInputHdr, prefix)
	createdUnix, paramKeyID, paramAlg, paramNonce, err := parseQVeilSignatureParams(sigParams)
	if err != nil {
		return nil, fmt.Errorf("FAIL-CLOSED: %w", err)
	}
	if paramAlg != qveilHTTPSigAlg {
		return nil, fmt.Errorf("FAIL-CLOSED: unsupported signature algorithm %q", paramAlg)
	}
	if subtle.ConstantTimeCompare([]byte(paramKeyID), []byte(expectedID)) != 1 {
		return nil, errors.New("FAIL-CLOSED: Signature-Input keyid does not match pinned .qveil service")
	}
	if paramNonce != nonce {
		return nil, errors.New("FAIL-CLOSED: Signature-Input nonce does not match QVeil-Sig-Nonce")
	}
	// Require canonical parameter serialization (prevents whitespace/parameter smuggling).
	if sigParams != formatSignatureParams(createdUnix, expectedID, nonce) {
		return nil, errors.New("FAIL-CLOSED: non-canonical Signature-Input parameters")
	}

	// Freshness window check.
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	maxAge := opts.MaxAge
	if maxAge <= 0 {
		maxAge = defaultGatewayMaxSigAge
	}
	maxSkew := opts.MaxClockSkew
	if maxSkew <= 0 {
		maxSkew = defaultGatewayMaxClockSkew
	}
	nowUnix := now.UTC().Unix()
	age := nowUnix - createdUnix
	if age > int64(maxAge/time.Second) {
		return nil, fmt.Errorf("FAIL-CLOSED: Q-Veil HTTP signature expired (age=%ds max=%s)", age, maxAge)
	}
	if age < -int64(maxSkew/time.Second) {
		return nil, fmt.Errorf("FAIL-CLOSED: Q-Veil HTTP signature created too far in future (delta=%ds)", -age)
	}

	// Parse RFC 9421 Signature byte sequence (`qveil-pq-v1=:<b64>:`).
	sigHdr, ok, err := singleHeaderValue(resp.Header, HeaderSignature)
	if err != nil || !ok {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("FAIL-CLOSED: missing Signature header")
	}
	sigPrefix := qveilHTTPSigLabel + "=:"
	if !strings.HasPrefix(sigHdr, sigPrefix) || !strings.HasSuffix(sigHdr, ":") {
		return nil, errors.New("FAIL-CLOSED: malformed Signature header syntax")
	}
	sigB64 := strings.TrimSuffix(strings.TrimPrefix(sigHdr, sigPrefix), ":")
	sigJSON, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return nil, fmt.Errorf("FAIL-CLOSED: malformed Signature base64: %w", err)
	}
	var dualSig DualSig
	if err := unmarshalStrictJSON(sigJSON, &dualSig); err != nil {
		return nil, fmt.Errorf("FAIL-CLOSED: malformed DualSig JSON: %w", err)
	}

	// Recompute canonical signature base and verify ALL THREE signature families.
	sigBase := buildHTTPExchangeSignatureBase(resp.StatusCode, contentType, digestHdr, expectedID, nonce, sigParams)
	digest := sha3.Sum256(sigBase)
	if err := DualVerify(pub, digest[:], dualSig); err != nil {
		return nil, fmt.Errorf("FAIL-CLOSED: Triple-Family HTTP signature verification failed: %w", err)
	}

	if opts.ReplayCache != nil {
		expiry := createdUnix + int64(maxAge/time.Second) + int64(maxSkew/time.Second)
		if err := opts.ReplayCache.checkAndRecord(expectedID, nonce, nowUnix, expiry); err != nil {
			return nil, err
		}
	}
	return &pub, nil
}

func parseQVeilSignatureParams(sigParams string) (createdUnix int64, keyID, alg, nonce string, err error) {
	if !strings.HasPrefix(sigParams, qveilHTTPSigComponents+";") {
		return 0, "", "", "", errors.New("Signature-Input missing required covered component list")
	}
	rest := strings.TrimPrefix(sigParams, qveilHTTPSigComponents+";")
	parts := strings.Split(rest, ";")
	if len(parts) != 4 {
		return 0, "", "", "", fmt.Errorf("expected 4 Signature-Input parameters, got %d", len(parts))
	}
	var hasCreated, hasKeyID, hasAlg, hasNonce bool
	for _, p := range parts {
		kv := strings.SplitN(p, "=", 2)
		if len(kv) != 2 {
			return 0, "", "", "", fmt.Errorf("malformed Signature-Input parameter %q", p)
		}
		k, v := kv[0], kv[1]
		switch k {
		case "created":
			if hasCreated {
				return 0, "", "", "", errors.New("duplicate created parameter")
			}
			ts, perr := strconv.ParseInt(v, 10, 64)
			if perr != nil || ts <= 0 {
				return 0, "", "", "", fmt.Errorf("invalid created timestamp %q", v)
			}
			createdUnix = ts
			hasCreated = true
		case "keyid":
			if hasKeyID {
				return 0, "", "", "", errors.New("duplicate keyid parameter")
			}
			unq, ok := unquoteSFString(v)
			if !ok {
				return 0, "", "", "", fmt.Errorf("invalid keyid parameter %q", v)
			}
			keyID = unq
			hasKeyID = true
		case "alg":
			if hasAlg {
				return 0, "", "", "", errors.New("duplicate alg parameter")
			}
			unq, ok := unquoteSFString(v)
			if !ok {
				return 0, "", "", "", fmt.Errorf("invalid alg parameter %q", v)
			}
			alg = unq
			hasAlg = true
		case "nonce":
			if hasNonce {
				return 0, "", "", "", errors.New("duplicate nonce parameter")
			}
			unq, ok := unquoteSFString(v)
			if !ok {
				return 0, "", "", "", fmt.Errorf("invalid nonce parameter %q", v)
			}
			nonce = unq
			hasNonce = true
		default:
			return 0, "", "", "", fmt.Errorf("unexpected Signature-Input parameter %q", k)
		}
	}
	if !hasCreated || !hasKeyID || !hasAlg || !hasNonce {
		return 0, "", "", "", errors.New("missing required Signature-Input parameter")
	}
	return createdUnix, keyID, alg, nonce, nil
}

func unquoteSFString(s string) (string, bool) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", false
	}
	inner := s[1 : len(s)-1]
	if strings.ContainsAny(inner, "\"\\\r\n") {
		return "", false
	}
	return inner, true
}

func unmarshalStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func publicIdentitiesEqual(a, b PublicIdentity) bool {
	return a.Role == b.Role &&
		a.IDHex == b.IDHex &&
		bytes.Equal(a.EdPub, b.EdPub) &&
		bytes.Equal(a.SlhPub, b.SlhPub) &&
		bytes.Equal(a.DsaPub, b.DsaPub)
}

type bufferedOriginWriter struct {
	hdr      http.Header
	status   int
	buf      bytes.Buffer
	maxBytes int64
	overflow bool
}

func (bw *bufferedOriginWriter) Header() http.Header { return bw.hdr }

func (bw *bufferedOriginWriter) WriteHeader(code int) {
	if bw.status == 0 {
		bw.status = code
	}
}

func (bw *bufferedOriginWriter) Write(p []byte) (int, error) {
	if bw.status == 0 {
		bw.status = http.StatusOK
	}
	if int64(bw.buf.Len())+int64(len(p)) > bw.maxBytes {
		bw.overflow = true
		return 0, errors.New("signed origin response body exceeds max buffer limit")
	}
	return bw.buf.Write(p)
}

// SignedOriginMiddleware wraps a `.qveil` HTTP handler so every response is
// automatically signed with Triple-Family DualSig RFC 9421 headers before leaving
// the origin.
func SignedOriginMiddleware(origin *ScopedIdentity, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bw := &bufferedOriginWriter{
			hdr:      make(http.Header),
			maxBytes: defaultGatewayMaxBody,
		}
		next.ServeHTTP(bw, r)
		if bw.overflow {
			http.Error(w, "response body too large to sign", http.StatusInternalServerError)
			return
		}
		status := bw.status
		if status == 0 {
			status = http.StatusOK
		}
		body := bw.buf.Bytes()
		if bw.hdr.Get("Content-Type") == "" && len(body) > 0 {
			bw.hdr.Set("Content-Type", http.DetectContentType(body))
		}
		if err := SignHTTPExchange(origin, status, bw.hdr, body, time.Now().UTC(), ""); err != nil {
			http.Error(w, "origin signing failed", http.StatusInternalServerError)
			return
		}
		for k, vals := range bw.hdr {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(status)
		_, _ = w.Write(body)
	})
}

// ClearnetGatewayConfig configures a disposable, stateless clearnet-to-`.qveil`
// HTTP reverse-proxy gateway.
type ClearnetGatewayConfig struct {
	// Node forwards all upstream requests strictly over `.qveil` E2E PQ tunnels.
	// Required (fail-closed if nil).
	Node *MeshNode

	// DefaultServiceAddr is the default `<64-hex>.qveil` origin address.
	DefaultServiceAddr string

	// AllowedServices optionally whitelists `<64-hex>.qveil` origins this gateway
	// may proxy to (SSRF defense). When empty, only DefaultServiceAddr is allowed.
	AllowedServices []string

	// VerifyOriginSignatures makes the gateway buffer and verify every upstream
	// Triple-Family RFC 9421 response signature before forwarding to clearnet clients.
	VerifyOriginSignatures bool

	// MaxBodyBytes caps buffered response body size when VerifyOriginSignatures is true
	// (defaults to 16 MiB).
	MaxBodyBytes int64

	// RequestTimeout bounds each upstream `.qveil` request (defaults to 30s).
	RequestTimeout time.Duration

	// MaxSignatureAge / MaxClockSkew tune verification freshness when VerifyOriginSignatures is true.
	MaxSignatureAge time.Duration
	MaxClockSkew    time.Duration
}

// ClearnetGateway is a disposable, stateless HTTP reverse proxy that exposes a
// `.qveil` hidden service to ordinary clearnet browsers without revealing the
// origin's IP address. Every response carries `QVeil-Location: http://<serviceID>.qveil`
// and preserves the origin's RFC 9421 Triple-Family signature headers verbatim.
type ClearnetGateway struct {
	node           *MeshNode
	defaultID      string
	allowedIDs     map[string]struct{}
	verifyOrigin   bool
	maxBodyBytes   int64
	requestTimeout time.Duration
	maxSigAge      time.Duration
	maxClockSkew   time.Duration
	transport      *http.Transport
}

// NewClearnetGateway validates cfg and constructs a stateless ClearnetGateway.
func NewClearnetGateway(cfg ClearnetGatewayConfig) (*ClearnetGateway, error) {
	if cfg.Node == nil {
		return nil, errors.New("FAIL-CLOSED: ClearnetGateway requires a non-nil MeshNode")
	}
	var defaultID string
	if strings.TrimSpace(cfg.DefaultServiceAddr) != "" {
		id, err := ParseQVeilAddress(cfg.DefaultServiceAddr)
		if err != nil {
			return nil, fmt.Errorf("qveil gateway: invalid DefaultServiceAddr: %w", err)
		}
		defaultID = id
	}
	allowed := make(map[string]struct{}, len(cfg.AllowedServices)+1)
	for _, entry := range cfg.AllowedServices {
		id, err := ParseQVeilAddress(entry)
		if err != nil {
			return nil, fmt.Errorf("qveil gateway: invalid AllowedServices entry %q: %w", entry, err)
		}
		allowed[id] = struct{}{}
	}
	if defaultID != "" {
		allowed[defaultID] = struct{}{}
	}
	if len(allowed) == 0 {
		return nil, errors.New("FAIL-CLOSED: ClearnetGateway requires DefaultServiceAddr or AllowedServices")
	}

	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultGatewayMaxBody
	}
	reqTimeout := cfg.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = defaultGatewayReqTimeout
	}
	maxSigAge := cfg.MaxSignatureAge
	if maxSigAge <= 0 {
		maxSigAge = defaultGatewayMaxSigAge
	}
	maxSkew := cfg.MaxClockSkew
	if maxSkew <= 0 {
		maxSkew = defaultGatewayMaxClockSkew
	}

	g := &ClearnetGateway{
		node:           cfg.Node,
		defaultID:      defaultID,
		allowedIDs:     allowed,
		verifyOrigin:   cfg.VerifyOriginSignatures,
		maxBodyBytes:   maxBody,
		requestTimeout: reqTimeout,
		maxSigAge:      maxSigAge,
		maxClockSkew:   maxSkew,
	}
	g.transport = &http.Transport{
		DisableCompression:     true, // Preserve exact origin bytes for Content-Digest & DualSig verification.
		MaxResponseHeaderBytes: defaultGatewayMaxRespHdrB,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			targetID, err := parseMeshTargetID(addr)
			if err != nil {
				return nil, fmt.Errorf("FAIL-CLOSED: clearnet gateway forbids non-.qveil dial %q: %w", addr, err)
			}
			if _, ok := g.allowedIDs[targetID]; !ok {
				return nil, fmt.Errorf("FAIL-CLOSED: .qveil target %s not allowed by gateway policy", targetID)
			}
			return g.node.Dial(ctx, FormatQVeilAddress(targetID))
		},
	}
	return g, nil
}

// Close releases idle upstream `.qveil` connections held by the gateway transport.
func (g *ClearnetGateway) Close() error {
	g.transport.CloseIdleConnections()
	return nil
}

func (g *ClearnetGateway) resolveTargetID(r *http.Request) (string, error) {
	host := strings.TrimSpace(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if strings.HasSuffix(strings.ToLower(host), ".qveil") {
		id, err := ParseQVeilAddress(host)
		if err != nil {
			return "", err
		}
		if _, ok := g.allowedIDs[id]; !ok {
			return "", fmt.Errorf("service %s not allowed by gateway", FormatQVeilAddress(id))
		}
		return id, nil
	}
	if g.defaultID != "" {
		return g.defaultID, nil
	}
	return "", errors.New("missing allowed .qveil Host header")
}

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

var privacyStripRequestHeaders = map[string]struct{}{
	"X-Forwarded-For":  {},
	"X-Real-Ip":        {},
	"Forwarded":        {},
	"Cf-Connecting-Ip": {},
	"True-Client-Ip":   {},
}

func collectConnectionTokens(hdr http.Header) map[string]struct{} {
	var extra map[string]struct{}
	for _, val := range hdr.Values("Connection") {
		for _, tok := range strings.Split(val, ",") {
			name := http.CanonicalHeaderKey(strings.TrimSpace(tok))
			if name == "" {
				continue
			}
			if extra == nil {
				extra = make(map[string]struct{})
			}
			extra[name] = struct{}{}
		}
	}
	return extra
}

func copyFilteredHeaders(dst, src http.Header, extraSkip map[string]struct{}, stripPrivacy bool) {
	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		if _, skip := hopByHopHeaders[ck]; skip {
			continue
		}
		if extraSkip != nil {
			if _, skip := extraSkip[ck]; skip {
				continue
			}
		}
		if stripPrivacy {
			if _, skip := privacyStripRequestHeaders[ck]; skip {
				continue
			}
		}
		for _, v := range vals {
			dst.Add(ck, v)
		}
	}
}

// ServeHTTP proxies an ordinary clearnet HTTP/HTTPS request strictly over the
// configured MeshNode `.qveil` tunnel and injects `QVeil-Location: http://<serviceID>.qveil`
// on every response.
func (g *ClearnetGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")

	if r.Method == http.MethodConnect {
		http.Error(w, "CONNECT not supported on clearnet gateway", http.StatusMethodNotAllowed)
		return
	}

	targetID, err := g.resolveTargetID(r)
	if err != nil {
		http.Error(w, "invalid or disallowed .qveil target", http.StatusForbidden)
		return
	}
	targetAddr := FormatQVeilAddress(targetID)
	qveilLoc := "http://" + targetAddr
	w.Header().Set(HeaderQVeilLocation, qveilLoc)

	ctx, cancel := context.WithTimeout(r.Context(), g.requestTimeout)
	defer cancel()

	outURL := *r.URL
	outURL.Scheme = "http"
	outURL.Host = targetAddr
	outURL.Opaque = ""

	outReq, err := http.NewRequestWithContext(ctx, r.Method, outURL.String(), r.Body)
	if err != nil {
		http.Error(w, "failed to construct upstream .qveil request", http.StatusBadRequest)
		return
	}
	outReq.Host = targetAddr
	outReq.ContentLength = r.ContentLength
	connTokens := collectConnectionTokens(r.Header)
	copyFilteredHeaders(outReq.Header, r.Header, connTokens, true)

	resp, err := g.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "upstream .qveil origin unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respConnTokens := collectConnectionTokens(resp.Header)

	if g.verifyOrigin {
		body, err := io.ReadAll(io.LimitReader(resp.Body, g.maxBodyBytes+1))
		if err != nil {
			http.Error(w, "failed reading upstream .qveil response", http.StatusBadGateway)
			return
		}
		if int64(len(body)) > g.maxBodyBytes {
			http.Error(w, "upstream .qveil response exceeds max body limit", http.StatusBadGateway)
			return
		}
		if _, err := VerifyHTTPExchange(resp, body, HTTPExchangeVerifyOptions{
			ExpectedServiceID: targetID,
			MaxAge:            g.maxSigAge,
			MaxClockSkew:      g.maxClockSkew,
		}); err != nil {
			http.Error(w, "FAIL-CLOSED: upstream .qveil response signature verification failed", http.StatusBadGateway)
			return
		}
		copyFilteredHeaders(w.Header(), resp.Header, respConnTokens, false)
		w.Header().Set(HeaderQVeilLocation, qveilLoc)
		if resp.Header.Get("Content-Type") == "" && len(body) > 0 {
			w.Header()["Content-Type"] = nil
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
		return
	}

	copyFilteredHeaders(w.Header(), resp.Header, respConnTokens, false)
	w.Header().Set(HeaderQVeilLocation, qveilLoc)
	if resp.Header.Get("Content-Type") == "" {
		w.Header()["Content-Type"] = nil
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
