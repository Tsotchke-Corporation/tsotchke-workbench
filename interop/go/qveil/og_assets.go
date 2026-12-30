package qveil

import (
	_ "embed"
	"net/http"
	"strconv"
)

//go:embed og_assets/og-vpn.jpg
var ogVPNImageBytes []byte

//go:embed og_assets/og-whisper.jpg
var ogWhisperImageBytes []byte

func writeEmbeddedOGImage(w http.ResponseWriter, r *http.Request, data []byte) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(data)
}

func (s *IssuerHTTPServer) handleOGVPNImage(w http.ResponseWriter, r *http.Request) {
	writeEmbeddedOGImage(w, r, ogVPNImageBytes)
}

func (s *IssuerHTTPServer) handleOGWhisperImage(w http.ResponseWriter, r *http.Request) {
	writeEmbeddedOGImage(w, r, ogWhisperImageBytes)
}
