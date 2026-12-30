#!/usr/bin/env bash
set -euo pipefail

# Enforce strict owner-only file creation permissions (0600 files / 0700 dirs) for all PQ verifier keys.
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
GO_MOD_DIR="${REPO_ROOT}/interop/go"

COUNT=3
OUT_DIR="${HOME}/.qveil/puc-verifiers"
VERIFY_LOCAL=0

usage() {
  cat <<'EOF'
Usage: setup-puc-trusted-verifiers.sh [OPTIONS]

Provision Triple-Family PQ (Ed25519 + SLH-DSA-SHA2-128f + ML-DSA-87) PUC verifier
identities into a 0700 local directory, print the exact QVEIL_PUC_TRUSTED_VERIFIERS
allowlist (ONLY public 64-hex IDs, NEVER private keys), and optionally verify strict
local enforcement against server.js (/api/qveil/puc/verify).

Options:
  --count N         Number of Triple-Family PQ verifier identities to provision (default: 3)
  --out-dir DIR     Directory to store 0600 verifier key files (default: ~/.qveil/puc-verifiers)
  --verify-local    Boot server.js locally with QVEIL_PUC_TRUSTED_VERIFIERS set and verify:
                      - Untrusted verifier attestation -> HTTP 403
                      - Trusted quorum attestation     -> HTTP 200
                      - Nonce replay                   -> HTTP 409
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --count)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --count requires an integer argument" >&2
        exit 2
      fi
      COUNT="$2"
      shift 2
      ;;
    --out-dir)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --out-dir requires a directory path" >&2
        exit 2
      fi
      OUT_DIR="$2"
      shift 2
      ;;
    --verify-local)
      VERIFY_LOCAL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! [[ "${COUNT}" =~ ^[1-9][0-9]*$ ]]; then
  echo "ERROR: --count must be a positive integer, got '${COUNT}'" >&2
  exit 2
fi
if [[ -z "${OUT_DIR}" ]]; then
  echo "ERROR: --out-dir must not be empty" >&2
  exit 2
fi

if ! command -v go >/dev/null 2>&1; then
  echo "ERROR: required command 'go' not found in PATH" >&2
  exit 1
fi
if [[ "${VERIFY_LOCAL}" -eq 1 ]]; then
  if ! command -v node >/dev/null 2>&1; then
    echo "ERROR: --verify-local requires 'node' in PATH" >&2
    exit 1
  fi
fi

TMP_WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/qveil-puc-setup.XXXXXX")"
SERVER_PID=""

cleanup() {
  if [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" >/dev/null 2>&1 || true
    wait "${SERVER_PID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${TMP_WORK_DIR}" && -d "${TMP_WORK_DIR}" ]]; then
    rm -rf -- "${TMP_WORK_DIR}"
  fi
}
trap cleanup EXIT INT TERM

mkdir -p -- "${OUT_DIR}"
chmod -- 700 "${OUT_DIR}"

# Write ephemeral Go provisioning & verification helper (runs against real interop/go/qveil crypto).
cat > "${TMP_WORK_DIR}/helper.go" <<'GOEOF'
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

type publicManifest struct {
	GeneratedAtUTC string                 `json:"generatedAtUtc"`
	Count          int                    `json:"count"`
	TrustedIDs     []string               `json:"trustedIds"`
	Verifiers      []qveil.PublicIdentity `json:"verifiers"`
}

func main() {
	mode := flag.String("mode", "provision", "provision|verify-local")
	outDir := flag.String("out-dir", "", "Verifier key directory (0700)")
	count := flag.Int("count", 3, "Number of verifier identities")
	verifyURL := flag.String("verify-url", "", "Local /api/qveil/puc/verify endpoint URL")
	flag.Parse()

	switch *mode {
	case "provision":
		if err := runProvision(*outDir, *count); err != nil {
			fmt.Fprintf(os.Stderr, "provision failed: %v\n", err)
			os.Exit(1)
		}
	case "verify-local":
		if err := runVerifyLocal(*outDir, *count, *verifyURL); err != nil {
			fmt.Fprintf(os.Stderr, "verify-local failed: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown mode: %s\n", *mode)
		os.Exit(2)
	}
}

func runProvision(outDir string, count int) error {
	if strings.TrimSpace(outDir) == "" || count < 1 {
		return errors.New("invalid out-dir or count")
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(outDir, 0o700); err != nil {
		return err
	}

	ids := make([]string, 0, count)
	pubs := make([]qveil.PublicIdentity, 0, count)
	for i := 1; i <= count; i++ {
		keyPath := filepath.Join(outDir, fmt.Sprintf("verifier-%02d.key.json", i))
		id, err := qveil.LoadOrCreateAuthorityKey(keyPath, "puc_verifier")
		if err != nil {
			return fmt.Errorf("verifier-%02d: %w", i, err)
		}
		if err := os.Chmod(keyPath, 0o600); err != nil {
			return fmt.Errorf("chmod verifier-%02d: %w", i, err)
		}
		if len(id.IDHex) != 64 {
			return fmt.Errorf("verifier-%02d produced invalid IDHex length %d", i, len(id.IDHex))
		}
		ids = append(ids, strings.ToLower(id.IDHex))
		pubs = append(pubs, id.Public())
	}

	manifestBytes, err := json.MarshalIndent(publicManifest{
		GeneratedAtUTC: time.Now().UTC().Format(time.RFC3339),
		Count:          len(ids),
		TrustedIDs:     ids,
		Verifiers:      pubs,
	}, "", "  ")
	if err != nil {
		return err
	}
	manifestPath := filepath.Join(outDir, "verifiers.pub.json")
	if err := os.WriteFile(manifestPath, append(manifestBytes, '\n'), 0o600); err != nil {
		return err
	}

	// Print ONLY the comma-separated public 64-hex verifier IDs (NEVER private key material).
	fmt.Println(strings.Join(ids, ","))
	return nil
}

func postJSON(client *http.Client, url string, payload any) (int, map[string]any, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	resp, err := client.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	var parsed map[string]any
	_ = json.Unmarshal(body, &parsed)
	return resp.StatusCode, parsed, nil
}

func runVerifyLocal(outDir string, count int, verifyURL string) error {
	if strings.TrimSpace(verifyURL) == "" {
		return errors.New("verify-url is required")
	}
	quorum := 2
	if count < 2 {
		quorum = 1
	}

	verifiers := make([]*qveil.ScopedIdentity, 0, quorum)
	for i := 1; i <= quorum; i++ {
		keyPath := filepath.Join(outDir, fmt.Sprintf("verifier-%02d.key.json", i))
		v, err := qveil.LoadOrCreateAuthorityKey(keyPath, "puc_verifier")
		if err != nil {
			return fmt.Errorf("load verifier-%02d: %w", i, err)
		}
		verifiers = append(verifiers, v)
	}

	worker, err := qveil.GenerateScopedIdentity("puc_worker")
	if err != nil {
		return err
	}
	rogue, err := qveil.GenerateScopedIdentity("puc_verifier")
	if err != nil {
		return err
	}

	inDAG, err := qveil.BuildSwarmDAG([]byte(`{"model":"tsotchke-q4","messages":[{"role":"user","content":"verify-local-puc"}]}`))
	if err != nil {
		return err
	}
	outDAG, err := qveil.BuildSwarmDAG([]byte(`{"id":"chatcmpl-local-verify","usage":{"total_tokens":64}}`))
	if err != nil {
		return err
	}

	var nonce [16]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return err
	}
	nowUnix := time.Now().UTC().Unix()
	receipt := &qveil.PUCJobReceipt{
		JobID:            "puc-verify-local-" + hex.EncodeToString(nonce[:4]),
		WorkerID:         worker.IDHex,
		JobClass:         qveil.PUCJobClassInferenceVerify,
		InputMerkleRoot:  inDAG.Root,
		OutputMerkleRoot: outDAG.Root,
		ComputeUnits:     64,
		CompletedAtUnix:  nowUnix - 2,
		DeadlineUnix:     nowUnix + 600,
		NonceHex:         hex.EncodeToString(nonce[:]),
	}
	if err := qveil.SignPUCReceipt(worker, receipt); err != nil {
		return err
	}

	trustedAtts := make([]qveil.PUCVerifierAttestation, 0, len(verifiers))
	for _, v := range verifiers {
		att, err := qveil.SignPUCVerifierAttestation(v, receipt)
		if err != nil {
			return err
		}
		trustedAtts = append(trustedAtts, att)
	}
	rogueAtt, err := qveil.SignPUCVerifierAttestation(rogue, receipt)
	if err != nil {
		return err
	}

	untrustedAtts := make([]qveil.PUCVerifierAttestation, 0, quorum)
	if quorum >= 2 {
		untrustedAtts = append(untrustedAtts, trustedAtts[0], rogueAtt)
	} else {
		untrustedAtts = append(untrustedAtts, rogueAtt)
	}

	client := &http.Client{Timeout: 15 * time.Second}

	// 1. Untrusted verifier attestation MUST fail closed with HTTP 403 (and NOT consume nonce).
	untrustedPayload := map[string]any{
		"receipt":      receipt,
		"attestations": untrustedAtts,
		"unitRate":     10,
		"maxReward":    10000,
		"minQuorum":    quorum,
	}
	stUntrusted, bodyUntrusted, err := postJSON(client, verifyURL, untrustedPayload)
	if err != nil {
		return fmt.Errorf("POST untrusted attestation: %w", err)
	}
	if stUntrusted != http.StatusForbidden {
		return fmt.Errorf("expected HTTP 403 for untrusted verifier attestation, got HTTP %d (%v)", stUntrusted, bodyUntrusted)
	}
	fmt.Printf("  [PASS] Untrusted verifier attestation rejected -> HTTP %d\n", stUntrusted)

	// 2. Trusted quorum attestation MUST succeed with HTTP 200 (real Eshkol WASM + Triple-Family PQ verify).
	trustedPayload := map[string]any{
		"receipt":      receipt,
		"attestations": trustedAtts,
		"unitRate":     10,
		"maxReward":    10000,
		"minQuorum":    quorum,
	}
	stTrusted, bodyTrusted, err := postJSON(client, verifyURL, trustedPayload)
	if err != nil {
		return fmt.Errorf("POST trusted attestation: %w", err)
	}
	if stTrusted != http.StatusOK || bodyTrusted["ok"] != true || bodyTrusted["wasmWitnessPassed"] != true {
		return fmt.Errorf("expected HTTP 200 ok=true wasmWitnessPassed=true for trusted quorum, got HTTP %d (%v)", stTrusted, bodyTrusted)
	}
	fmt.Printf("  [PASS] Trusted %d/%d quorum attestation accepted -> HTTP %d (reward=%v wasmWitnessPassed=%v)\n",
		quorum, count, stTrusted, bodyTrusted["reward"], bodyTrusted["wasmWitnessPassed"])

	// 3. Exact replay of accepted nonce MUST be rejected with HTTP 409.
	stReplay, bodyReplay, err := postJSON(client, verifyURL, trustedPayload)
	if err != nil {
		return fmt.Errorf("POST replay attestation: %w", err)
	}
	if stReplay != http.StatusConflict {
		return fmt.Errorf("expected HTTP 409 for nonce replay, got HTTP %d (%v)", stReplay, bodyReplay)
	}
	fmt.Printf("  [PASS] Nonce replay rejected -> HTTP %d\n", stReplay)
	return nil
}
GOEOF

TRUSTED_VERIFIERS="$(
  cd "${GO_MOD_DIR}" && go run "${TMP_WORK_DIR}/helper.go" \
    -mode=provision \
    -out-dir="${OUT_DIR}" \
    -count="${COUNT}"
)"

if [[ -z "${TRUSTED_VERIFIERS}" ]]; then
  echo "ERROR: failed to derive QVEIL_PUC_TRUSTED_VERIFIERS" >&2
  exit 1
fi

# Validate strictly comma-separated 64-hex public IDs (guarantees zero private key leakage in output).
IFS=',' read -r -a ID_ARRAY <<< "${TRUSTED_VERIFIERS}"
if [[ "${#ID_ARRAY[@]}" -ne "${COUNT}" ]]; then
  echo "ERROR: expected ${COUNT} verifier IDs, got ${#ID_ARRAY[@]}" >&2
  exit 1
fi
for vid in "${ID_ARRAY[@]}"; do
  if ! [[ "${vid}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "ERROR: invalid 64-hex verifier ID format detected" >&2
    exit 1
  fi
done

echo "Provisioned ${COUNT} Triple-Family PQ PUC verifier identities (0600 keys) in: ${OUT_DIR}"
echo "Public manifest: ${OUT_DIR}/verifiers.pub.json"
echo ""
echo "QVEIL_PUC_TRUSTED_VERIFIERS=${TRUSTED_VERIFIERS}"
echo ""
echo "Production Railway command (dry-print only; not executed):"
echo "  railway variables --service tsotchke-workbench --set QVEIL_PUC_TRUSTED_VERIFIERS=${TRUSTED_VERIFIERS}"

if [[ "${VERIFY_LOCAL}" -eq 1 ]]; then
  echo ""
  echo "Running --verify-local enforcement checks against local server.js..."
  LOCAL_PORT="$(node -e "const net=require('node:net');const s=net.createServer();s.listen(0,'127.0.0.1',()=>{console.log(s.address().port);s.close();});")"
  LOCAL_WAL="${TMP_WORK_DIR}/puc-verify-local.wal.jsonl"
  SERVER_LOG="${TMP_WORK_DIR}/server.log"

  PORT="${LOCAL_PORT}" \
  QVEIL_PUC_TRUSTED_VERIFIERS="${TRUSTED_VERIFIERS}" \
  QVEIL_PUC_NONCE_WAL="${LOCAL_WAL}" \
    node "${REPO_ROOT}/server.js" >"${SERVER_LOG}" 2>&1 &
  SERVER_PID="$!"

  # Wait until local server.js binds and accepts TCP connections (bounded 15s wait).
  READY=0
  for _ in $(seq 1 75); do
    if ! kill -0 "${SERVER_PID}" >/dev/null 2>&1; then
      echo "ERROR: local server.js exited unexpectedly:" >&2
      cat "${SERVER_LOG}" >&2
      exit 1
    fi
    if node -e "const net=require('node:net');const c=net.connect({host:'127.0.0.1',port:${LOCAL_PORT}},()=>{c.end();process.exit(0);});c.on('error',()=>process.exit(1));" >/dev/null 2>&1; then
      READY=1
      break
    fi
    sleep 0.2
  done
  if [[ "${READY}" -ne 1 ]]; then
    echo "ERROR: timed out waiting for local server.js on 127.0.0.1:${LOCAL_PORT}" >&2
    cat "${SERVER_LOG}" >&2
    exit 1
  fi

  (
    cd "${GO_MOD_DIR}" && go run "${TMP_WORK_DIR}/helper.go" \
      -mode=verify-local \
      -out-dir="${OUT_DIR}" \
      -count="${COUNT}" \
      -verify-url="http://127.0.0.1:${LOCAL_PORT}/api/qveil/puc/verify"
  )
  echo "Local QVEIL_PUC_TRUSTED_VERIFIERS enforcement verification: ALL CHECKS PASSED"
fi
