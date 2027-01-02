#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${1:-$ROOT_DIR/dist}"
mkdir -p "$OUT_DIR"

TARGETS=(
  "darwin/arm64"
  "darwin/amd64"
  "linux/amd64"
  "linux/arm64"
  "windows/amd64"
)

cd "$ROOT_DIR"
for target in "${TARGETS[@]}"; do
  GOOS="${target%/*}"
  GOARCH="${target#*/}"
  EXT=""
  if [[ "$GOOS" == "windows" ]]; then
    EXT=".exe"
  fi
  BIN="$OUT_DIR/qveild-${GOOS}-${GOARCH}${EXT}"
  echo "Building $BIN (reproducible)..."
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$BIN" ./cmd/qveild

  GUI_LDFLAGS="-s -w -buildid="
  if [[ "$GOOS" == "windows" ]]; then
    GUI_LDFLAGS="-s -w -buildid= -H=windowsgui"
  fi

  UI_BIN="$OUT_DIR/qveil-ui-${GOOS}-${GOARCH}${EXT}"
  echo "Building $UI_BIN (reproducible)..."
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -buildvcs=false -trimpath -ldflags="$GUI_LDFLAGS" -o "$UI_BIN" ./cmd/qveil-ui

  WHISPER_BIN="$OUT_DIR/qveil-whisper-${GOOS}-${GOARCH}${EXT}"
  echo "Building $WHISPER_BIN (reproducible)..."
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -buildvcs=false -trimpath -ldflags="$GUI_LDFLAGS" -o "$WHISPER_BIN" ./cmd/qveil-whisper

  MESH_BIN="$OUT_DIR/qveil-mesh-${GOOS}-${GOARCH}${EXT}"
  echo "Building $MESH_BIN (reproducible)..."
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$MESH_BIN" ./cmd/qveil-mesh

  DROP_BIN="$OUT_DIR/qveil-drop-${GOOS}-${GOARCH}${EXT}"
  echo "Building $DROP_BIN (reproducible)..."
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$DROP_BIN" ./cmd/qveil-drop

  NODE_BIN="$OUT_DIR/qveil-node-${GOOS}-${GOARCH}${EXT}"
  echo "Building $NODE_BIN (reproducible)..."
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$NODE_BIN" ./cmd/qveil-node

  IRCD_BIN="$OUT_DIR/qveil-ircd-${GOOS}-${GOARCH}${EXT}"
  echo "Building $IRCD_BIN (reproducible)..."
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$IRCD_BIN" ./cmd/qveil-ircd

  HS_FWD_BIN="$OUT_DIR/qveil-hs-forward-${GOOS}-${GOARCH}${EXT}"
  echo "Building $HS_FWD_BIN (reproducible)..."
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$HS_FWD_BIN" ./cmd/qveil-hs-forward
done

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$OUT_DIR/qveil-issuer-linux-amd64" ./cmd/qveil-issuer

(cd "$OUT_DIR" && shasum -a 256 qveild-* qveil-ui-* qveil-whisper-* qveil-mesh-* qveil-drop-* qveil-node-* qveil-ircd-* qveil-hs-forward-* qveil-issuer-* > SHA256SUMS.txt)
cat "$OUT_DIR/SHA256SUMS.txt"
