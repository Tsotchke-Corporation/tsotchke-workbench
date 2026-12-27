#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/apps/ios/QVeilVPN/Frameworks"
mkdir -p "${OUT_DIR}"
cd "${ROOT_DIR}/interop/go"
if ! command -v gomobile >/dev/null 2>&1; then
  echo "Install gomobile first: go install golang.org/x/mobile/cmd/gomobile@latest && gomobile init" >&2
  exit 1
fi
gomobile bind -target=ios -o "${OUT_DIR}/QVeilMobile.xcframework" ./mobile
echo "Built ${OUT_DIR}/QVeilMobile.xcframework"
