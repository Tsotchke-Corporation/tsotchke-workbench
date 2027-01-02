package qveil

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAnalyticsDownloadTargetsMatchReleaseWorkflow(t *testing.T) {
	ver := strings.TrimPrefix(QVeilCurrentVersion, "v")
	tag := "v" + ver
	prefix := "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/" + tag + "/"

	// Expected exact filenames guaranteed to be uploaded by .github/workflows/release-qveil.yml for v1.7.0.
	wantAssets := map[string]string{
		"macos-arm64":           "Q-Veil-" + tag + "-macos-arm64.app.zip",
		"darwin-arm64":          "Q-Veil-" + tag + "-macos-arm64.app.zip",
		"darwin-amd64":          "qveil-ui-darwin-amd64",
		"android-arm64":         "Q-Veil-" + tag + "-android-arm64.apk",
		"android":               "Q-Veil-" + tag + "-android-arm64.apk",
		"windows-amd64":         "Q-Veil-" + tag + "-windows-amd64-setup.exe",
		"linux-amd64":           "qveil-vpn_" + ver + "_amd64.deb",
		"linux-arm64":           "qveil-vpn_" + ver + "_arm64.deb",
		"whisper-macos-arm64":   "Q-Veil-Whisper-" + tag + "-macos-arm64.app.zip",
		"whisper-macos-amd64":   "qveil-whisper-darwin-amd64",
		"whisper-android-arm64": "Q-Veil-Whisper-" + tag + "-android-arm64.apk",
		"whisper-android":       "Q-Veil-Whisper-" + tag + "-android-arm64.apk",
		"whisper-windows-amd64": "Q-Veil-" + tag + "-windows-amd64-setup.exe",
		"whisper-linux-amd64":   "qveil-whisper_" + ver + "_amd64.deb",
		"whisper-linux-arm64":   "qveil-whisper_" + ver + "_arm64.deb",
	}

	if len(downloadReleaseTargets) != len(wantAssets) {
		t.Fatalf("downloadReleaseTargets has %d entries, want %d (update test & workflow check for any added/removed route)", len(downloadReleaseTargets), len(wantAssets))
	}

	for route, wantFile := range wantAssets {
		gotURL, ok := downloadReleaseTargets[route]
		if !ok {
			t.Fatalf("missing downloadReleaseTargets[%q]", route)
		}
		wantURL := prefix + wantFile
		if gotURL != wantURL {
			t.Fatalf("downloadReleaseTargets[%q] = %q, want %q", route, gotURL, wantURL)
		}
	}

	// Cross-check the workflow YAML & build scripts on disk when running inside the repo checkout.
	wfPath := filepath.Join("..", "..", "..", ".github", "workflows", "release-qveil.yml")
	wfBytes, err := os.ReadFile(wfPath)
	if err != nil {
		t.Fatalf("read %s: %v", wfPath, err)
	}
	wf := string(wfBytes)

	// F-15: Verify release-qveil.yml builds & uploads BOTH unified and whisper Android APKs.
	for _, snippet := range []string{
		`dist/Q-Veil-v${VER}-android-arm64.apk`,
		`dist/Q-Veil-Whisper-v${VER}-android-arm64.apk`,
		`apps/android/QVeilVPN/dist/*.apk`,
		`Q-Veil-v${VER}-macos-arm64.app.zip`,
		`Q-Veil-Whisper-v${VER}-macos-arm64.app.zip`,
		`apps/desktop/windows/qveil-setup.iss`,
		`bash apps/desktop/linux/build-deb.sh "$VER" amd64`,
		`bash apps/desktop/linux/build-deb.sh "$VER" arm64`,
		`bash apps/desktop/linux/build-whisper-deb.sh "$VER" amd64`,
		`bash apps/desktop/linux/build-whisper-deb.sh "$VER" arm64`,
	} {
		if !strings.Contains(wf, snippet) {
			t.Fatalf("release-qveil.yml missing expected asset producer snippet %q", snippet)
		}
	}

	// F-14: Verify partial SHA256SUMS.txt is removed BEFORE SLSA attestation & release upload in build-and-release.
	buildIdx := strings.Index(wf, "build-and-release:")
	winIdx := strings.Index(wf, "build-windows-installer:")
	if buildIdx < 0 || winIdx <= buildIdx {
		t.Fatalf("unexpected release-qveil.yml job layout")
	}
	buildJob := wf[buildIdx:winIdx]
	rmIdx := strings.Index(buildJob, "rm -f -- interop/go/dist/SHA256SUMS.txt")
	attestIdx := strings.Index(buildJob, "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8")
	releaseIdx := strings.Index(buildJob, "softprops/action-gh-release@")
	if rmIdx < 0 || attestIdx < 0 || releaseIdx < 0 {
		t.Fatalf("build-and-release missing required step(s): rm=%d attest=%d release=%d", rmIdx, attestIdx, releaseIdx)
	}
	if !(rmIdx < attestIdx && attestIdx < releaseIdx) {
		t.Fatalf("F-14 violation: partial SHA256SUMS.txt must be deleted before attestation & release upload (rm=%d attest=%d release=%d)", rmIdx, attestIdx, releaseIdx)
	}

	// F-14: Verify finalize-checksums has OIDC + attestation permissions and attests the FINAL SHA256SUMS.txt
	// with the exact same pinned SHA after generating & uploading it.
	finIdx := strings.Index(wf, "finalize-checksums:")
	if finIdx < 0 {
		t.Fatalf("missing finalize-checksums job in release-qveil.yml")
	}
	finJob := wf[finIdx:]
	for _, req := range []string{
		"contents: write",
		"id-token: write",
		"attestations: write",
		"gh release upload",
		"actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8",
		"subject-path: SHA256SUMS.txt",
	} {
		if !strings.Contains(finJob, req) {
			t.Fatalf("F-14 violation: finalize-checksums missing %q", req)
		}
	}
	uploadIdx := strings.Index(finJob, "gh release upload")
	finAttestIdx := strings.Index(finJob, "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8")
	if !(uploadIdx > 0 && finAttestIdx > uploadIdx) {
		t.Fatalf("F-14 violation: finalize-checksums must attest final SHA256SUMS.txt after upload (upload=%d attest=%d)", uploadIdx, finAttestIdx)
	}
}

func TestAnalyticsRedirectCountingAndAuthFailClosed(t *testing.T) {
	issuer, err := NewVoucherIssuer("2027-01", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, &PoWTrialVerifier{Epoch: "2027-01", DifficultyBits: 10}, time.Hour)
	if err != nil {
		t.Fatalf("NewIssuerHTTPServer: %v", err)
	}
	h := srv.Handler()

	// Unauthenticated analytics endpoints MUST fail closed with 404.
	for _, p := range []string{"/v1/analytics", "/analytics"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s without AnalyticsToken: got %d, want 404", p, rec.Code)
		}
	}

	// Configure valid secret token and verify redirect + aggregate counter recording.
	srv.AnalyticsToken = []byte("wave136-test-analytics-secret-token")

	recDL := httptest.NewRecorder()
	h.ServeHTTP(recDL, httptest.NewRequest(http.MethodGet, "/download/whisper-android", nil))
	if recDL.Code != http.StatusFound {
		t.Fatalf("GET /download/whisper-android: got %d, want 302", recDL.Code)
	}
	ver := strings.TrimPrefix(QVeilCurrentVersion, "v")
	wantLoc := "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v" + ver + "/Q-Veil-Whisper-v" + ver + "-android-arm64.apk"
	if gotLoc := recDL.Header().Get("Location"); gotLoc != wantLoc {
		t.Fatalf("Location = %q, want %q", gotLoc, wantLoc)
	}

	reqJSON := httptest.NewRequest(http.MethodGet, "/v1/analytics", nil)
	reqJSON.Header.Set("Authorization", "Bearer wave136-test-analytics-secret-token")
	recJSON := httptest.NewRecorder()
	h.ServeHTTP(recJSON, reqJSON)
	if recJSON.Code != http.StatusOK {
		t.Fatalf("GET /v1/analytics with valid bearer: got %d, want 200", recJSON.Code)
	}
	var snap map[string]any
	if err := json.Unmarshal(recJSON.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode analytics snapshot: %v", err)
	}
	dlMap, _ := snap["downloadsByPlatform"].(map[string]any)
	if dlMap["whisper-android"] != float64(1) {
		t.Fatalf("downloadsByPlatform[whisper-android] = %#v, want 1", dlMap["whisper-android"])
	}
}

func TestSecurityPostureEndpoint(t *testing.T) {
	issuer, err := NewVoucherIssuer("2027-01", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, &PoWTrialVerifier{Epoch: "2027-01", DifficultyBits: 10}, time.Hour)
	if err != nil {
		t.Fatalf("NewIssuerHTTPServer: %v", err)
	}
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/security/posture", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/security/posture: got %d, want 200", rec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode posture JSON: %v", err)
	}
	if payload["version"] != QVeilCurrentVersion {
		t.Fatalf("posture version = %#v, want %q", payload["version"], QVeilCurrentVersion)
	}
	profiles, ok := payload["cryptoProfiles"].([]any)
	if !ok || len(profiles) != 3 {
		t.Fatalf("expected 3 cryptoProfiles in posture response, got %#v", payload["cryptoProfiles"])
	}
	digest, _ := payload["attestationDigestSha3"].(string)
	if len(digest) != 64 {
		t.Fatalf("attestationDigestSha3 len=%d, want 64 hex chars", len(digest))
	}
}
