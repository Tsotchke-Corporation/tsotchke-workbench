package qveil

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFederatedQuorumAndHardwareTEEAttestationEndpoints(t *testing.T) {
	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth1, _ := GenerateScopedIdentity("fed_auth_us")
	auth2, _ := GenerateScopedIdentity("fed_auth_ch")
	auth3, _ := GenerateScopedIdentity("fed_auth_is")
	rogue, _ := GenerateScopedIdentity("rogue_attacker")

	srv, err := NewIssuerHTTPServer(issuer, auth1, nil, pqDepinTestVerifier{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// --- PART 1: 2-of-3 Federated Triple-Family Quorum ---
	pinnedIDs := []string{auth1.Public().IDHex, auth2.Public().IDHex, auth3.Public().IDHex}
	cp := ThresholdCheckpoint{
		Version:    "QVEIL-QUORUM-V1",
		Epoch:      "2026-12",
		Subject:    "directory-root",
		DigestHex:  strings.Repeat("ab", 32),
		IssuedUnix: time.Now().UTC().Unix(),
		Threshold:  2,
	}
	_ = CoSignThresholdCheckpoint(&cp, auth1)
	_ = CoSignThresholdCheckpoint(&cp, auth2)

	body, _ := json.Marshal(map[string]any{
		"checkpoint":         cp,
		"pinnedAuthorityIds": pinnedIDs,
		"threshold":          2,
	})
	resp, err := http.Post(ts.URL+"/v1/federated/verify-quorum", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("valid 2-of-3 quorum rejected: err=%v status=%v", err, resp)
	}
	resp.Body.Close()

	// Adversarial: duplicate signer (auth1 + auth1) MUST FAIL CLOSED
	dupCP := cp
	dupCP.Signatures = []QuorumSignature{cp.Signatures[0], cp.Signatures[0]}
	dupBody, _ := json.Marshal(map[string]any{"checkpoint": dupCP, "pinnedAuthorityIds": pinnedIDs, "threshold": 2})
	dupResp, _ := http.Post(ts.URL+"/v1/federated/verify-quorum", "application/json", bytes.NewReader(dupBody))
	if dupResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: duplicate authority quorum accepted (status=%d)", dupResp.StatusCode)
	}
	dupResp.Body.Close()

	// Adversarial: rogue unpinned authority MUST FAIL CLOSED
	rogueCP := cp
	rogueCP.Signatures = []QuorumSignature{cp.Signatures[0]}
	_ = CoSignThresholdCheckpoint(&rogueCP, rogue)
	rogueBody, _ := json.Marshal(map[string]any{"checkpoint": rogueCP, "pinnedAuthorityIds": pinnedIDs, "threshold": 2})
	rogueResp, _ := http.Post(ts.URL+"/v1/federated/verify-quorum", "application/json", bytes.NewReader(rogueBody))
	if rogueResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: unpinned rogue authority accepted (status=%d)", rogueResp.StatusCode)
	}
	rogueResp.Body.Close()

	// --- PART 2: NVIDIA H100/B200 Confidential Computing TEE Attestation ---
	now := time.Now().UTC()
	meas := strings.Repeat("cd", 48) // 48-byte SHA-384 hardware PCR measurement
	quote, err := SignTEEAttestationQuote(TEEAttestationQuote{
		HardwareVendor:        "nvidia-cc",
		ModelID:               "qwen4-35b-a3b",
		EnclaveMeasurementHex: meas,
		ModelWeightsSHA3Hex:   strings.Repeat("ef", 32),
		QVeilEndpointIDHex:    auth2.Public().IDHex,
		IssuedAtUnix:          now.Unix(),
		ExpiresAtUnix:         now.Add(24 * time.Hour).Unix(),
	}, auth1)
	if err != nil {
		t.Fatal(err)
	}

	teeReq, _ := json.Marshal(map[string]any{
		"quote":                  quote,
		"pinnedAttesterIdHex":    auth1.Public().IDHex,
		"expectedMeasurementHex": meas,
	})
	teeResp, err := http.Post(ts.URL+"/v1/tee/verify", "application/json", bytes.NewReader(teeReq))
	if err != nil || teeResp.StatusCode != http.StatusOK {
		t.Fatalf("valid NVIDIA CC TEE quote rejected: err=%v status=%v", err, teeResp)
	}
	teeResp.Body.Close()

	// Adversarial: tampered model weights digest MUST FAIL CLOSED
	badQuote := quote
	badQuote.ModelWeightsSHA3Hex = strings.Repeat("00", 32)
	badTeeReq, _ := json.Marshal(map[string]any{"quote": badQuote, "pinnedAttesterIdHex": auth1.Public().IDHex})
	badTeeResp, _ := http.Post(ts.URL+"/v1/tee/verify", "application/json", bytes.NewReader(badTeeReq))
	if badTeeResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: tampered TEE weights digest accepted (status=%d)", badTeeResp.StatusCode)
	}
	badTeeResp.Body.Close()
}
