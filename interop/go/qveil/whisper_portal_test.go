package qveil

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWhisperPortalHostAndPathRouting(t *testing.T) {
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, &PoWTrialVerifier{Epoch: "2026-12", DifficultyBits: 16}, 15*time.Minute)
	if err != nil {
		t.Fatalf("NewIssuerHTTPServer: %v", err)
	}
	srv.WhisperDeadDrop = NewWhisperDeadDropServer(15 * time.Minute)
	h := srv.Handler()

	// 1. Host: whisper.tsotchke.net on "/" serves Whisper Portal
	req := httptest.NewRequest(http.MethodGet, "https://whisper.tsotchke.net/", nil)
	req.Host = "whisper.tsotchke.net"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("whisper host /: got %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Q-Veil Whisper") || !strings.Contains(body, "qveil-whisper_1.6.4_amd64.deb") || !strings.Contains(body, "Q-Veil-Whisper-v1.6.4-macos-arm64.app.zip") {
		t.Fatalf("whisper host / did not render Whisper portal")
	}
	if strings.Contains(strings.ToLower(body), "gcp") || strings.Contains(strings.ToLower(body), "hyperscaler") || strings.Contains(strings.ToLower(body), "computer_mesh") {
		t.Fatalf("whisper portal leaked internal jargon")
	}
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("missing HSTS header")
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "https://whisper.tsotchke.net") {
		t.Fatalf("CSP missing https://whisper.tsotchke.net: %q", rec.Header().Get("Content-Security-Policy"))
	}

	// 2. Host: vpn.tsotchke.net on "/" still serves VPN Portal, while "/whisper" serves Whisper Portal
	reqVPN := httptest.NewRequest(http.MethodGet, "https://vpn.tsotchke.net/", nil)
	reqVPN.Host = "vpn.tsotchke.net"
	recVPN := httptest.NewRecorder()
	h.ServeHTTP(recVPN, reqVPN)
	if recVPN.Code != http.StatusOK || !strings.Contains(recVPN.Body.String(), "Q-Veil VPN") {
		t.Fatalf("vpn host / regression: status=%d", recVPN.Code)
	}

	reqPath := httptest.NewRequest(http.MethodGet, "https://vpn.tsotchke.net/whisper", nil)
	reqPath.Host = "vpn.tsotchke.net"
	recPath := httptest.NewRecorder()
	h.ServeHTTP(recPath, reqPath)
	if recPath.Code != http.StatusOK || !strings.Contains(recPath.Body.String(), "Q-Veil Whisper") {
		t.Fatalf("/whisper path: status=%d", recPath.Code)
	}

	// 3. /v1/whisper/info JSON + CORS allowlist
	reqInfo := httptest.NewRequest(http.MethodGet, "https://whisper.tsotchke.net/v1/whisper/info", nil)
	reqInfo.Host = "whisper.tsotchke.net"
	reqInfo.Header.Set("Origin", "https://whisper.tsotchke.net")
	recInfo := httptest.NewRecorder()
	h.ServeHTTP(recInfo, reqInfo)
	if recInfo.Code != http.StatusOK {
		t.Fatalf("/v1/whisper/info: status=%d", recInfo.Code)
	}
	if got := recInfo.Header().Get("Access-Control-Allow-Origin"); got != "https://whisper.tsotchke.net" {
		t.Fatalf("CORS ACAO got %q, want https://whisper.tsotchke.net", got)
	}
	var payload map[string]any
	if err := json.Unmarshal(recInfo.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode info json: %v", err)
	}
	if payload["product"] != "Q-Veil Whisper" || payload["deadDropOnline"] != true {
		t.Fatalf("unexpected /v1/whisper/info payload: %#v", payload)
	}
}
