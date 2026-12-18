#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/../../.." && pwd)"
GO_DIR="$ROOT_DIR/interop/go"
OUT="$ROOT_DIR/apps/ios/QVeilVPN/Frameworks/QveilMobile.xcframework"
mkdir -p "$(dirname "$OUT")"

echo "==> Building QveilMobile.xcframework (iOS + iOS Simulator)..."
(cd "$GO_DIR" && gomobile bind -target=ios -o "$OUT" ./mobile)
echo "==> Built $OUT"
