#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/../../.." && pwd)"
GO_DIR="$ROOT_DIR/interop/go"
OUT="$ROOT_DIR/apps/android/QVeilVPN/app/libs/qveil.aar"
mkdir -p "$(dirname "$OUT")"

echo "==> Building Android qveil.aar (arm64-v8a, armeabi-v7a, x86_64)..."
(cd "$GO_DIR" && gomobile bind -target=android -androidapi 24 -o "$OUT" ./mobile)
echo "==> Built $OUT"
