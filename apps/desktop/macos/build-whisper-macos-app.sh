#!/usr/bin/env bash
# Builds a self-contained macOS Q-Veil Whisper.app bundle + .app.zip.
# Optional: set APPLE_SIGN_IDENTITY (or APPLE_DEVELOPER_ID) and NOTARY_PROFILE
# to sign and notarize for zero-warning macOS Gatekeeper distribution.
set -euo pipefail

VERSION="${1:-${VERSION:-1.7.0}}"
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

ICON_SRC="$REPO/apps/assets/WhisperAppIcon.icns"
if [[ ! -f "$ICON_SRC" ]]; then
  echo "ERROR: Missing macOS icon asset: $ICON_SRC" >&2
  exit 1
fi

APP="$OUT/Q-Veil Whisper.app"
if [[ -z "$APP" || "$APP" == "/" || "$APP" != *.app ]]; then
  echo "ERROR: Refusing to clean unsafe APP path: $APP" >&2
  exit 1
fi
rm -rf -- "${APP:?}"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

install -m 0644 "$ICON_SRC" "$APP/Contents/Resources/AppIcon.icns"

PLIST_TMP="$(mktemp)"
trap '[[ -n "${PLIST_TMP:-}" && -f "$PLIST_TMP" ]] && rm -f -- "${PLIST_TMP:?}"' EXIT

cat >"$PLIST_TMP" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleDisplayName</key><string>Q-Veil Whisper</string>
  <key>CFBundleExecutable</key><string>QVeilWhisper</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundleIdentifier</key><string>net.tsotchke.qveil.whisper</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>Q-Veil Whisper</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSMicrophoneUsageDescription</key><string>Q-Veil Whisper uses the microphone for end-to-end encrypted voice notes and 1:1 post-quantum calls.</string>
  <key>NSCameraUsageDescription</key><string>Q-Veil Whisper uses the camera for end-to-end post-quantum encrypted 1:1 video calls.</string>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsLocalNetworking</key><true/>
  </dict>
</dict>
</plist>
PLIST
install -m 0644 "$PLIST_TMP" "$APP/Contents/Info.plist"

(cd "$REPO/interop/go" && CGO_ENABLED=0 GOOS=darwin GOARCH="$ARCH" go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$APP/Contents/Resources/qveil-whisper" ./cmd/qveil-whisper)
chmod +x "$APP/Contents/Resources/qveil-whisper"

swiftc -O -target "${SWIFT_ARCH}-apple-macos13.0" \
  "$REPO/apps/desktop/macos/QVeilWhisperMacApp.swift" \
  -o "$APP/Contents/MacOS/QVeilWhisper" \
  -framework AppKit -framework WebKit -framework Foundation -framework Security -framework UserNotifications

SIGN_ID="${APPLE_SIGN_IDENTITY:-${APPLE_DEVELOPER_ID:--}}"
SIGN_ARGS=(--force --deep --sign "$SIGN_ID")
if [[ "$SIGN_ID" != "-" ]]; then
  SIGN_ARGS+=(--options runtime --timestamp)
fi
codesign "${SIGN_ARGS[@]}" "$APP"

ZIP="$OUT/Q-Veil-Whisper-v${VERSION}-macos-${ARCH}.app.zip"
if [[ -z "$ZIP" || "$ZIP" == "/" || "$ZIP" != *.app.zip ]]; then
  echo "ERROR: Refusing to clean unsafe ZIP path: $ZIP" >&2
  exit 1
fi
rm -f -- "${ZIP:?}"
(cd "$OUT" && ditto -c -k --sequesterRsrc --keepParent "Q-Veil Whisper.app" "$(basename "$ZIP")")

if [[ -n "${NOTARY_PROFILE:-}" && "$SIGN_ID" != "-" ]]; then
  xcrun notarytool submit "$ZIP" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$APP"
  rm -f -- "${ZIP:?}"
  (cd "$OUT" && ditto -c -k --sequesterRsrc --keepParent "Q-Veil Whisper.app" "$(basename "$ZIP")")
fi

ls -lh "$ZIP"
