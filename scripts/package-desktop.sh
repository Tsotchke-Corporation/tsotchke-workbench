#!/usr/bin/env bash
set -euo pipefail

# Q-Veil Commercial Desktop & Cross-Platform Release Packager
# Builds zero-CGO binaries for macOS (arm64/amd64), Linux (amd64/arm64), and Windows (amd64),
# packages a double-clickable macOS `Q-Veil VPN.app` bundle (+ .dmg on macOS), and emits SHA-256 checksums.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
GO_DIR="$ROOT_DIR/interop/go"
OUT_DIR="$ROOT_DIR/dist/qveil-release"
VERSION="${QVEIL_VERSION:-v1.0.0}"

rm -rf "${OUT_DIR:?}"
mkdir -p "$OUT_DIR"

echo "==> Building Q-Veil $VERSION zero-CGO binaries..."
TARGETS=(
  "darwin/arm64"
  "darwin/amd64"
  "linux/amd64"
  "linux/arm64"
  "windows/amd64"
)

for target in "${TARGETS[@]}"; do
  GOOS="${target%/*}"
  GOARCH="${target#*/}"
  EXT=""
  if [[ "$GOOS" == "windows" ]]; then EXT=".exe"; fi
  STAGE="$OUT_DIR/qveil-${VERSION}-${GOOS}-${GOARCH}"
  mkdir -p "$STAGE"
  echo "  -> $GOOS/$GOARCH"
  for bin in qveild qveil-ui qveil-issuer qveil-voucher-mint qveil-zk-proxy; do
    (cd "$GO_DIR" && CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
      go build -trimpath -ldflags="-s -w" -o "$STAGE/${bin}${EXT}" "./cmd/${bin}")
  done
  if [[ "$GOOS" == "windows" ]]; then
    (cd "$OUT_DIR" && zip -rq "qveil-${VERSION}-${GOOS}-${GOARCH}.zip" "qveil-${VERSION}-${GOOS}-${GOARCH}")
  else
    (cd "$OUT_DIR" && tar -czf "qveil-${VERSION}-${GOOS}-${GOARCH}.tar.gz" "qveil-${VERSION}-${GOOS}-${GOARCH}")
  fi
done

# Build native double-clickable macOS Q-Veil VPN.app bundle (Apple Silicon)
APP_DIR="$OUT_DIR/Q-Veil VPN.app"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"
cp "$OUT_DIR/qveil-${VERSION}-darwin-arm64/qveil-ui" "$APP_DIR/Contents/MacOS/qveil-ui"
cp "$OUT_DIR/qveil-${VERSION}-darwin-arm64/qveild" "$APP_DIR/Contents/MacOS/qveild"
cp "$OUT_DIR/qveil-${VERSION}-darwin-arm64/qveil-voucher-mint" "$APP_DIR/Contents/MacOS/qveil-voucher-mint"

cat > "$APP_DIR/Contents/MacOS/launch-qveil" <<'EOF'
#!/usr/bin/env bash
DIR="$(cd "$(dirname "$0")" && pwd)"
"$DIR/qveil-ui" -listen 127.0.0.1:9443 &
PID=$!
sleep 0.5
open "http://127.0.0.1:9443"
wait $PID
EOF
chmod +x "$APP_DIR/Contents/MacOS/launch-qveil"

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Q-Veil VPN</string>
  <key>CFBundleDisplayName</key><string>Q-Veil VPN</string>
  <key>CFBundleIdentifier</key><string>net.tsotchke.qveil</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleExecutable</key><string>launch-qveil</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
</dict>
</plist>
EOF

if command -v hdiutil >/dev/null 2>&1; then
  echo "==> Creating macOS Q-Veil-${VERSION}-arm64.dmg..."
  hdiutil create -volname "Q-Veil VPN" -srcfolder "$APP_DIR" -ov -format UDZO \
    "$OUT_DIR/Q-Veil-${VERSION}-darwin-arm64.dmg" >/dev/null
fi

echo "==> Generating SHA256SUMS.txt..."
(cd "$OUT_DIR" && shasum -a 256 *.tar.gz *.zip *.dmg 2>/dev/null > SHA256SUMS.txt || true)
ls -lh "$OUT_DIR"/*.tar.gz "$OUT_DIR"/*.zip "$OUT_DIR"/*.dmg "$OUT_DIR/SHA256SUMS.txt" 2>/dev/null || true
echo "==> Done! Release artifacts in $OUT_DIR"
