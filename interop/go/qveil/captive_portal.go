package qveil

import (
	"context"
	"net/http"
	"time"
)

// CaptivePortalResult reports whether the local network (e.g. hotel/airport Wi-Fi)
// is intercepting HTTP traffic behind a captive login wall before Q-Veil connects.
type CaptivePortalResult struct {
	Detected  bool   `json:"detected"`
	LoginURL  string `json:"loginUrl,omitempty"`
	Detail    string `json:"detail"`
	ProbeHost string `json:"probeHost"`
}

// DetectCaptivePortal performs a minimal, zero-cookie, non-redirect-following HTTP probe
// (RFC 8910 / standard connectivity check) so users on hotel/airport Wi-Fi get a clear
// "Sign into Wi-Fi portal first" message instead of a cryptic handshake timeout.
func DetectCaptivePortal(ctx context.Context, probeURL string) CaptivePortalResult {
	if probeURL == "" {
		probeURL = "http://connectivitycheck.gstatic.com/generate_204"
	}
	client := &http.Client{
		Timeout: 4 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return CaptivePortalResult{Detected: false, Detail: "invalid probe url", ProbeHost: probeURL}
	}
	resp, err := client.Do(req)
	if err != nil {
		return CaptivePortalResult{Detected: false, Detail: "network unreachable or offline", ProbeHost: probeURL}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		return CaptivePortalResult{Detected: false, Detail: "open internet connectivity", ProbeHost: probeURL}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := resp.Header.Get("Location")
		return CaptivePortalResult{
			Detected:  true,
			LoginURL:  loc,
			Detail:    "Captive portal redirect detected — complete Wi-Fi sign-in before connecting Q-Veil",
			ProbeHost: probeURL,
		}
	}
	return CaptivePortalResult{
		Detected:  true,
		Detail:    "Unexpected HTTP status from connectivity probe (possible captive portal or MITM proxy)",
		ProbeHost: probeURL,
	}
}
