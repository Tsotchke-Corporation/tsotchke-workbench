package qveil

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// QVeilCurrentVersion is the running client release version compared against GitHub Releases.
const QVeilCurrentVersion = "v1.6.8"

// UpdateCheckResult reports whether a newer signed Q-Veil release is available on GitHub.
type UpdateCheckResult struct {
	CurrentVersion  string `json:"currentVersion"`
	LatestVersion   string `json:"latestVersion"`
	UpdateAvailable bool   `json:"updateAvailable"`
	ReleaseURL      string `json:"releaseUrl"`
	ChecksumsURL    string `json:"checksumsUrl"`
	CheckedAtUnix   int64  `json:"checkedAtUnix"`
}

var (
	updateCacheMu   sync.Mutex
	updateCacheRes  *UpdateCheckResult
	updateCacheTime time.Time
)

// CompareSemver returns >0 if a > b, <0 if a < b, and 0 if equal (handles "v1.6.2" format).
func CompareSemver(a, b string) int {
	pa := parseSemverParts(a)
	pb := parseSemverParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] > pb[i] {
				return 1
			}
			return -1
		}
	}
	return 0
}

func parseSemverParts(v string) [3]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	var out [3]int
	for i := 0; i < len(parts) && i < 3; i++ {
		if n, err := strconv.Atoi(parts[i]); err == nil {
			out[i] = n
		}
	}
	return out
}

// CheckForClientUpdate queries the official GitHub Releases API (cached 10 min) to detect newer signed releases.
func CheckForClientUpdate(ctx context.Context, client *http.Client) (*UpdateCheckResult, error) {
	updateCacheMu.Lock()
	if updateCacheRes != nil && time.Since(updateCacheTime) < 10*time.Minute {
		cp := *updateCacheRes
		updateCacheMu.Unlock()
		return &cp, nil
	}
	updateCacheMu.Unlock()

	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/Tsotchke-Corporation/tsotchke-workbench/releases/latest", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Q-Veil-VPN/"+QVeilCurrentVersion)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github releases API HTTP %d", resp.StatusCode)
	}
	var rel struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&rel); err != nil {
		return nil, err
	}
	if rel.TagName == "" {
		return nil, fmt.Errorf("empty release tag")
	}
	res := &UpdateCheckResult{
		CurrentVersion:  QVeilCurrentVersion,
		LatestVersion:   rel.TagName,
		UpdateAvailable: CompareSemver(rel.TagName, QVeilCurrentVersion) > 0,
		ReleaseURL:      rel.HTMLURL,
		ChecksumsURL:    "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/" + rel.TagName + "/SHA256SUMS.txt",
		CheckedAtUnix:   time.Now().UTC().Unix(),
	}
	updateCacheMu.Lock()
	updateCacheRes = res
	updateCacheTime = time.Now().UTC()
	updateCacheMu.Unlock()
	return res, nil
}
