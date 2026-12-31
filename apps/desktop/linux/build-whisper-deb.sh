#!/usr/bin/env bash
# Builds a Debian/Ubuntu .deb package for Q-Veil Whisper Post-Quantum Messenger:
#   qveil-whisper_<version>_<arch>.deb
#
# Packages:
#   - /usr/local/bin/qveil-whisper
#   - /usr/bin/qveil-whisper-desktop
#   - /usr/bin/qveil-whisper-gtk (when GTK3 + WebKit2GTK dev headers are available on build host)
#   - /usr/share/applications/qveil-whisper.desktop
#   - /usr/share/icons/hicolor/256x256/apps/qveil-whisper.png (+ /usr/share/pixmaps/qveil-whisper.png)
#   - /usr/lib/systemd/user/qveil-whisper.service
#
# Uses dpkg-deb when available, with a portable `ar` + `tar` fallback for macOS/CI.
#
# Usage:
#   ./apps/desktop/linux/build-whisper-deb.sh [version] [arch] [bin_dir] [out_dir]
set -euo pipefail

VERSION="${1:-1.6.9}"
ARCH="${2:-amd64}"
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
BIN_DIR="${3:-$REPO/dist/qveil-release/qveil-v${VERSION}-linux-${ARCH}}"
OUT_DIR="${4:-$REPO/dist/qveil-release}"
DESKTOP_SRC="$REPO/apps/desktop/linux/qveil-whisper.desktop"
LAUNCHER_SRC="$REPO/apps/desktop/linux/qveil-whisper-desktop.sh"
GTK_SRC="$REPO/apps/desktop/linux/qveil-whisper-gtk.c"
ICON_SRC="$REPO/apps/assets/qveil-whisper-icon-256.png"

if [[ ! -f "$DESKTOP_SRC" ]]; then
  echo "ERROR: Missing desktop entry: $DESKTOP_SRC" >&2
  exit 1
fi
if [[ ! -f "$LAUNCHER_SRC" ]]; then
  echo "ERROR: Missing desktop launcher: $LAUNCHER_SRC" >&2
  exit 1
fi
if [[ ! -f "$ICON_SRC" ]]; then
  echo "ERROR: Missing Linux icon asset: $ICON_SRC" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"

STAGE="$(mktemp -d)"
cleanup_stage() {
  if [[ -n "${STAGE:-}" && "$STAGE" != "/" && -d "$STAGE" ]]; then
    rm -rf -- "${STAGE:?}"
  fi
}
trap cleanup_stage EXIT

PKG_ROOT="$STAGE/pkg"
mkdir -p \
  "$PKG_ROOT/DEBIAN" \
  "$PKG_ROOT/usr/bin" \
  "$PKG_ROOT/usr/local/bin" \
  "$PKG_ROOT/usr/share/applications" \
  "$PKG_ROOT/usr/share/icons/hicolor/256x256/apps" \
  "$PKG_ROOT/usr/share/pixmaps" \
  "$PKG_ROOT/usr/lib/systemd/user"

resolve_binary() {
  local name="$1"
  local pkg_path="$2"
  local candidate_arch="$BIN_DIR/${name}-linux-${ARCH}"
  local candidate_plain="$BIN_DIR/${name}"

  if [[ -f "$candidate_arch" ]]; then
    install -m 0755 "$candidate_arch" "$PKG_ROOT/usr/local/bin/${name}"
    return 0
  fi
  if [[ -f "$candidate_plain" ]]; then
    install -m 0755 "$candidate_plain" "$PKG_ROOT/usr/local/bin/${name}"
    return 0
  fi
  if command -v go >/dev/null 2>&1 && [[ -d "$REPO/interop/go/${pkg_path#./}" ]]; then
    echo "==> Building ${name} (linux/${ARCH}) from source..."
    (
      cd "$REPO/interop/go"
      CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" \
        go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" \
        -o "$PKG_ROOT/usr/local/bin/${name}" "$pkg_path"
    )
    chmod 0755 "$PKG_ROOT/usr/local/bin/${name}"
    return 0
  fi

  echo "ERROR: Could not find ${candidate_arch} or ${candidate_plain}, and source package ${pkg_path} / Go toolchain is unavailable." >&2
  exit 1
}

resolve_binary "qveil-whisper" "./cmd/qveil-whisper"
install -m 0755 "$LAUNCHER_SRC" "$PKG_ROOT/usr/bin/qveil-whisper-desktop"
install -m 0644 "$DESKTOP_SRC" "$PKG_ROOT/usr/share/applications/qveil-whisper.desktop"
install -m 0644 "$ICON_SRC" "$PKG_ROOT/usr/share/icons/hicolor/256x256/apps/qveil-whisper.png"
install -m 0644 "$ICON_SRC" "$PKG_ROOT/usr/share/pixmaps/qveil-whisper.png"

build_gtk_shell_if_available() {
  if [[ ! -f "$GTK_SRC" ]]; then
    return 0
  fi

  local host_os host_arch_raw host_arch webkit_pkg=""
  host_os="$(uname -s 2>/dev/null || true)"
  host_arch_raw="$(uname -m 2>/dev/null || true)"
  case "$host_arch_raw" in
    x86_64|amd64) host_arch="amd64" ;;
    aarch64|arm64) host_arch="arm64" ;;
    armv7l|armhf) host_arch="armhf" ;;
    *) host_arch="$host_arch_raw" ;;
  esac

  if [[ "$host_os" != "Linux" || "$host_arch" != "$ARCH" ]]; then
    echo "==> Skipping optional qveil-whisper-gtk native build (host ${host_os}/${host_arch} != linux/${ARCH}); launcher will use browser app-window fallback."
    return 0
  fi

  if ! command -v cc >/dev/null 2>&1 || ! command -v pkg-config >/dev/null 2>&1; then
    echo "==> Skipping optional qveil-whisper-gtk native build (cc or pkg-config not available)."
    return 0
  fi

  if pkg-config --exists gtk+-3.0 webkit2gtk-4.1 2>/dev/null; then
    webkit_pkg="webkit2gtk-4.1"
  elif pkg-config --exists gtk+-3.0 webkit2gtk-4.0 2>/dev/null; then
    webkit_pkg="webkit2gtk-4.0"
  else
    echo "==> Skipping optional qveil-whisper-gtk native build (webkit2gtk-4.1 / webkit2gtk-4.0 not installed)."
    return 0
  fi

  echo "==> Building native GTK3 + ${webkit_pkg} desktop shell (qveil-whisper-gtk)..."
  # shellcheck disable=SC2046
  if cc -O2 -Wall -Wextra -o "$PKG_ROOT/usr/bin/qveil-whisper-gtk" "$GTK_SRC" \
      $(pkg-config --cflags --libs gtk+-3.0 "$webkit_pkg"); then
    chmod 0755 "$PKG_ROOT/usr/bin/qveil-whisper-gtk"
  else
    echo "==> WARNING: Optional qveil-whisper-gtk build failed; continuing with browser app-window launcher." >&2
    rm -f -- "${PKG_ROOT:?}/usr/bin/qveil-whisper-gtk"
  fi
}

build_gtk_shell_if_available

SERVICE_TMP="$STAGE/qveil-whisper.service.tmp"
cat >"$SERVICE_TMP" <<'EOF'
[Unit]
Description=Q-Veil Whisper Post-Quantum Messenger
Documentation=https://vpn.tsotchke.net
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/qveil-whisper -listen 127.0.0.1:9098 -no-open
Restart=on-failure
RestartSec=3s
Environment=QVEIL_DATA_DIR=%h/.local/share/qveil-whisper
NoNewPrivileges=true
PrivateTmp=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true

[Install]
WantedBy=default.target
EOF
install -m 0644 "$SERVICE_TMP" "$PKG_ROOT/usr/lib/systemd/user/qveil-whisper.service"

INSTALLED_SIZE="$(du -sk "$PKG_ROOT/usr" | awk '{print $1}')"

CONTROL_TMP="$STAGE/control.tmp"
cat >"$CONTROL_TMP" <<EOF
Package: qveil-whisper
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: Tsotchke Corporation <ops@tsotchke.net>
Homepage: https://vpn.tsotchke.net
Installed-Size: ${INSTALLED_SIZE}
Description: Q-Veil Whisper Post-Quantum Messenger (ML-KEM-1024 + HQC-256 + X25519)
 Self-sovereign post-quantum end-to-end encrypted messenger with a built-in
 Q-Veil VPN shield and loopback web UI, including a systemd --user service unit.
EOF
install -m 0644 "$CONTROL_TMP" "$PKG_ROOT/DEBIAN/control"

POSTINST_TMP="$STAGE/postinst.tmp"
cat >"$POSTINST_TMP" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
echo "Q-Veil Whisper installed. Enable background service for your user with:"
echo "  systemctl --user daemon-reload && systemctl --user enable --now qveil-whisper.service"
EOF
install -m 0755 "$POSTINST_TMP" "$PKG_ROOT/DEBIAN/postinst"

DEB_PATH="$OUT_DIR/qveil-whisper_${VERSION}_${ARCH}.deb"
if [[ -z "$DEB_PATH" || "$DEB_PATH" == "/" || "$DEB_PATH" != *.deb ]]; then
  echo "ERROR: Refusing to clean unsafe DEB_PATH: $DEB_PATH" >&2
  exit 1
fi
rm -f -- "${DEB_PATH:?}"

if command -v dpkg-deb >/dev/null 2>&1; then
  if dpkg-deb --help 2>&1 | grep -q -- '--root-owner-group'; then
    dpkg-deb --build --root-owner-group "$PKG_ROOT" "$DEB_PATH"
  else
    dpkg-deb --build "$PKG_ROOT" "$DEB_PATH"
  fi
elif command -v ar >/dev/null 2>&1; then
  echo "==> dpkg-deb not found; assembling .deb via portable ar + tar fallback..."
  AR_STAGE="$STAGE/ar"
  mkdir -p "$AR_STAGE"
  DEBIAN_BIN_TMP="$AR_STAGE/debian-binary.tmp"
  printf '2.0\n' >"$DEBIAN_BIN_TMP"
  install -m 0644 "$DEBIAN_BIN_TMP" "$AR_STAGE/debian-binary"
  TAR_OWNER_FLAGS=()
  if tar --version 2>/dev/null | grep -qi 'GNU tar'; then
    TAR_OWNER_FLAGS=(--owner=0 --group=0)
  elif tar --help 2>&1 | grep -q -- '--uid'; then
    TAR_OWNER_FLAGS=(--uid 0 --gid 0)
  fi
  (cd "$PKG_ROOT/DEBIAN" && COPYFILE_DISABLE=1 tar ${TAR_OWNER_FLAGS[@]+"${TAR_OWNER_FLAGS[@]}"} -czf "$AR_STAGE/control.tar.gz" .)
  (cd "$PKG_ROOT" && COPYFILE_DISABLE=1 tar ${TAR_OWNER_FLAGS[@]+"${TAR_OWNER_FLAGS[@]}"} -czf "$AR_STAGE/data.tar.gz" ./usr)
  (cd "$AR_STAGE" && ar rc "$DEB_PATH" debian-binary control.tar.gz data.tar.gz)
else
  echo "ERROR: Neither dpkg-deb nor ar is available to build .deb package." >&2
  exit 1
fi

ls -lh "$DEB_PATH"
