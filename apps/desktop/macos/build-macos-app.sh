#!/usr/bin/env bash
# Builds a self-contained macOS Apple Silicon Q-Veil VPN.app bundle + .app.zip.
# Optional: set APPLE_DEVELOPER_ID="Developer ID Application: ..." and NOTARY_PROFILE="..."
# to sign and notarize for zero-warning macOS Gatekeeper distribution.
set -euo pipefail

VERSION="${1:-${VERSION:-1.6.4}}"
VERSION="${VERSION#v}"
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
OUT="${2:-$REPO/interop/go/dist}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

APP="$OUT/Q-Veil VPN.app"
rm -rf "${APP:?}"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

cat >"$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>QVeilVPN</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundleIdentifier</key><string>net.tsotchke.qveil.macos</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>Q-Veil VPN</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

if [[ -f "/Applications/Q-Veil VPN.app/Contents/Resources/AppIcon.icns" ]]; then
  cp "/Applications/Q-Veil VPN.app/Contents/Resources/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
fi

(cd "$REPO/interop/go" && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$APP/Contents/MacOS/qveil-ui" ./cmd/qveil-ui)
cp "$APP/Contents/MacOS/qveil-ui" "$APP/Contents/Resources/qveil-ui"

swiftc -O -target arm64-apple-macos13.0 \
  "$REPO/apps/desktop/macos/QVeilMacApp.swift" \
  -o "$APP/Contents/MacOS/QVeilVPN" \
  -framework Cocoa -framework SwiftUI -framework Security

SIGN_ID="${APPLE_DEVELOPER_ID:--}"
SIGN_ARGS=(--force --deep --sign "$SIGN_ID")
if [[ "$SIGN_ID" != "-" ]]; then
  SIGN_ARGS+=(--options runtime --timestamp)
fi
codesign "${SIGN_ARGS[@]}" "$APP"

ZIP="$OUT/Q-Veil-v${VERSION}-macos-arm64.app.zip"
rm -f "$ZIP"
(cd "$OUT" && ditto -c -k --sequesterRsrc --keepParent "Q-Veil VPN.app" "$(basename "$ZIP")")

if [[ -n "${NOTARY_PROFILE:-}" && "$SIGN_ID" != "-" ]]; then
  xcrun notarytool submit "$ZIP" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$APP"
  rm -f "$ZIP"
  (cd "$OUT" && ditto -c -k --sequesterRsrc --keepParent "Q-Veil VPN.app" "$(basename "$ZIP")")
fi

ls -lh "$ZIP"
