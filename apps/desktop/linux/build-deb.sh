#!/usr/bin/env bash
# Builds a Debian/Ubuntu .deb package for Q-Veil Post-Quantum VPN:
#   qveil-vpn_<version>_<arch>.deb
#
# Packages qveil-ui, qveild, qveil-vpn.desktop, and the 256x256 Q-Veil icon.
# Uses dpkg-deb when available, with a portable `ar` + `tar` fallback for macOS/CI.
#
# Usage:
#   ./apps/desktop/linux/build-deb.sh [version] [arch] [bin_dir] [out_dir]
set -euo pipefail

VERSION="${1:-1.6.7}"
ARCH="${2:-amd64}"
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
BIN_DIR="${3:-$REPO/dist/qveil-release/qveil-v${VERSION}-linux-${ARCH}}"
OUT_DIR="${4:-$REPO/dist/qveil-release}"
DESKTOP_SRC="$REPO/apps/desktop/linux/qveil-vpn.desktop"
ICON_SRC="$REPO/apps/assets/qveil-icon-256.png"

if [[ ! -f "$DESKTOP_SRC" ]]; then
  echo "ERROR: Missing desktop entry: $DESKTOP_SRC" >&2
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
  "$PKG_ROOT/usr/local/bin" \
  "$PKG_ROOT/usr/share/applications" \
  "$PKG_ROOT/usr/share/icons/hicolor/256x256/apps" \
  "$PKG_ROOT/usr/share/pixmaps"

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
  if command -v go >/dev/null 2>&1 && [[ -d "$REPO/interop/go" ]]; then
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

  echo "ERROR: Could not find ${candidate_arch} or ${candidate_plain}, and Go toolchain is unavailable." >&2
  exit 1
}

resolve_binary "qveil-ui" "./cmd/qveil-ui"
resolve_binary "qveild" "./cmd/qveild"
install -m 0644 "$DESKTOP_SRC" "$PKG_ROOT/usr/share/applications/qveil-vpn.desktop"
install -m 0644 "$ICON_SRC" "$PKG_ROOT/usr/share/icons/hicolor/256x256/apps/qveil-vpn.png"
install -m 0644 "$ICON_SRC" "$PKG_ROOT/usr/share/pixmaps/qveil-vpn.png"

INSTALLED_SIZE="$(du -sk "$PKG_ROOT/usr" | awk '{print $1}')"

CONTROL_TMP="$STAGE/control.tmp"
cat >"$CONTROL_TMP" <<EOF
Package: qveil-vpn
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: Tsotchke Corporation <ops@tsotchke.net>
Homepage: https://vpn.tsotchke.net
Installed-Size: ${INSTALLED_SIZE}
Description: Q-Veil Post-Quantum VPN (ML-KEM-1024 + HQC-256 + SLH-DSA)
 Zero-Lattice-SPOF Post-Quantum VPN client UI and daemon for Linux.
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
EOF
install -m 0755 "$POSTINST_TMP" "$PKG_ROOT/DEBIAN/postinst"

DEB_PATH="$OUT_DIR/qveil-vpn_${VERSION}_${ARCH}.deb"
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
  (cd "$PKG_ROOT/DEBIAN" && tar -czf "$AR_STAGE/control.tar.gz" .)
  (cd "$PKG_ROOT" && tar -czf "$AR_STAGE/data.tar.gz" ./usr)
  (cd "$AR_STAGE" && ar rc "$DEB_PATH" debian-binary control.tar.gz data.tar.gz)
else
  echo "ERROR: Neither dpkg-deb nor ar is available to build .deb package." >&2
  exit 1
fi

ls -lh "$DEB_PATH"
