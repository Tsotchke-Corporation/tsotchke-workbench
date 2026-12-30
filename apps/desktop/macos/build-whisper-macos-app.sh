#!/usr/bin/env bash
# Builds a self-contained macOS Q-Veil Whisper.app bundle + .app.zip.
# Optional: set APPLE_SIGN_IDENTITY (or APPLE_DEVELOPER_ID) and NOTARY_PROFILE
# to sign and notarize for zero-warning macOS Gatekeeper distribution.
set -euo pipefail

VERSION="${1:-${VERSION:-1.6.4}}"
VERSION="${VERSION#v}"
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
OUT="${2:-$REPO/interop/go/dist}"
RAW_ARCH="${3:-$(uname -m)}"

case "$RAW_ARCH" in
  arm64|aarch64)
    ARCH="arm64"
    SWIFT_ARCH="arm64"
    ;;
  x86_64|amd64)
    ARCH="amd64"
    SWIFT_ARCH="x86_64"
    ;;
  *)
    echo "Unsupported macOS arch: $RAW_ARCH" >&2
    exit 1
    ;;
esac

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

APP="$OUT/Q-Veil Whisper.app"
rm -rf "${APP:?}"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

ICON_PLIST_ENTRY=""
if [[ -f "$REPO/apps/desktop/macos/QVeil.icns" ]]; then
  cp "$REPO/apps/desktop/macos/QVeil.icns" "$APP/Contents/Resources/QVeil.icns"
  ICON_PLIST_ENTRY="  <key>CFBundleIconFile</key><string>QVeil</string>"
fi

cat >"$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleDisplayName</key><string>Q-Veil Whisper</string>
  <key>CFBundleExecutable</key><string>QVeilWhisper</string>
${ICON_PLIST_ENTRY}
  <key>CFBundleIdentifier</key><string>net.tsotchke.qveil.whisper</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>Q-Veil Whisper</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSMicrophoneUsageDescription</key><string>Q-Veil Whisper uses the microphone to record end-to-end encrypted voice notes.</string>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsLocalNetworking</key><true/>
  </dict>
</dict>
</plist>
PLIST

(cd "$REPO/interop/go" && CGO_ENABLED=0 GOOS=darwin GOARCH="$ARCH" go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$APP/Contents/Resources/qveil-whisper" ./cmd/qveil-whisper)
chmod +x "$APP/Contents/Resources/qveil-whisper"

swiftc -O -target "${SWIFT_ARCH}-apple-macos13.0" \
  "$REPO/apps/desktop/macos/QVeilWhisperMacApp.swift" \
  -o "$APP/Contents/MacOS/QVeilWhisper" \
  -framework AppKit -framework WebKit -framework Foundation

SIGN_ID="${APPLE_SIGN_IDENTITY:-${APPLE_DEVELOPER_ID:--}}"
SIGN_ARGS=(--force --deep --sign "$SIGN_ID")
if [[ "$SIGN_ID" != "-" ]]; then
  SIGN_ARGS+=(--options runtime --timestamp)
fi
codesign "${SIGN_ARGS[@]}" "$APP"

ZIP="$OUT/Q-Veil-Whisper-v${VERSION}-macos-${ARCH}.app.zip"
rm -f "$ZIP"
(cd "$OUT" && ditto -c -k --sequesterRsrc --keepParent "Q-Veil Whisper.app" "$(basename "$ZIP")")

if [[ -n "${NOTARY_PROFILE:-}" && "$SIGN_ID" != "-" ]]; then
  xcrun notarytool submit "$ZIP" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$APP"
  rm -f "$ZIP"
  (cd "$OUT" && ditto -c -k --sequesterRsrc --keepParent "Q-Veil Whisper.app" "$(basename "$ZIP")")
fi

ls -lh "$ZIP"
