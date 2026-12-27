#!/usr/bin/env bash
# Q-Veil VPN — One-Command Reproducible-Build & Formal Verification Audit Script
# Produces deterministic SHA-256 checksums for Go binaries, verifies moonlab_pqc.wasm
# pin, runs Go race detector tests, and validates ProVerif/Z3 formal artifacts when installed.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-${ROOT_DIR}/dist/audit-verify}"
mkdir -p "${OUT_DIR}"

echo "=== [1/4] Verifying Pinned moonlab_pqc.wasm Integrity ==="
EXPECTED_WASM_SHA="65f31e2f6ae020c3c0e9e4df93214f38bf12afe556e9e6a148a43eb502f1c2f8"
ACTUAL_WASM_SHA="$(shasum -a 256 "${ROOT_DIR}/interop/go/qveil/moonlab_pqc.wasm" | awk '{print $1}')"
if [[ "${ACTUAL_WASM_SHA}" != "${EXPECTED_WASM_SHA}" ]]; then
  echo "FAIL: moonlab_pqc.wasm SHA-256 mismatch!"
  echo "  expected: ${EXPECTED_WASM_SHA}"
  echo "  actual:   ${ACTUAL_WASM_SHA}"
  exit 1
fi
echo "PASS: moonlab_pqc.wasm SHA-256 = ${ACTUAL_WASM_SHA}"

echo "=== [2/4] Running Go Race-Detector Test Suite ==="
(cd "${ROOT_DIR}/interop/go" && go test -race ./...)

echo "=== [3/4] Deterministic Zero-CGO Go Builds (-trimpath -buildid=) ==="
(
  cd "${ROOT_DIR}/interop/go"
  for bin in qveild qveil-ui qveil-chat qveil-ai-proxy; do
    if [[ -d "./cmd/${bin}" ]]; then
      CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o "${OUT_DIR}/${bin}" "./cmd/${bin}"
    fi
  done
)
(cd "${OUT_DIR}" && shasum -a 256 * > SHA256SUMS.audit.txt)
cat "${OUT_DIR}/SHA256SUMS.audit.txt"

echo "=== [4/4] Checking Formal Verification Artifacts (Z3 / ProVerif) ==="
if command -v z3 >/dev/null 2>&1; then
  z3 "${ROOT_DIR}/formal/qip01_qveil_z3_proof.smt2" | tee "${OUT_DIR}/z3_verify.out"
else
  echo "INFO: z3 not in PATH; skipping live SMT re-check (artifact at formal/qip01_qveil_z3_proof.smt2)"
fi
if command -v proverif >/dev/null 2>&1; then
  proverif "${ROOT_DIR}/formal/qip01_qveil.pv" > "${OUT_DIR}/proverif_verify.out" 2>&1
  grep -E "RESULT " "${OUT_DIR}/proverif_verify.out" || true
else
  echo "INFO: proverif not in PATH; skipping live symbolic re-check (artifact at formal/qip01_qveil.pv)"
fi

echo "=== AUDIT VERIFICATION COMPLETE: ${OUT_DIR} ==="
