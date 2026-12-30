#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../../.." && pwd)"
RUST_DIR="$ROOT_DIR/interop/rust/qveil-tun"
OUT_DIR="$ROOT_DIR/apps/android/QVeilVPN/app/src/main/jniLibs/arm64-v8a"
OUT_SO="$OUT_DIR/libqveil_tun.so"
TARGET="aarch64-linux-android"
API_LEVEL="${ANDROID_API_LEVEL:-26}"

# 1. Verify Rust target is installed
if ! rustup target list --installed | grep -qx "$TARGET"; then
    echo "ERROR: Rust target '$TARGET' is not installed." >&2
    echo "Install it with: rustup target add $TARGET" >&2
    exit 1
fi

# 2. Locate Android NDK
find_latest_ndk() {
    local base="$1"
    if [[ -d "$base" ]]; then
        local latest
        latest="$(ls -1 "$base" 2>/dev/null | sort -V | tail -n 1 || true)"
        if [[ -n "$latest" && -d "$base/$latest/toolchains/llvm/prebuilt" ]]; then
            echo "$base/$latest"
            return 0
        fi
    fi
    return 1
}

NDK_DIR=""
for candidate in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}"; do
    if [[ -n "$candidate" && -d "$candidate/toolchains/llvm/prebuilt" ]]; then
        NDK_DIR="$candidate"
        break
    fi
done

if [[ -z "$NDK_DIR" ]]; then
    for base in \
        "/opt/homebrew/share/android-commandlinetools/ndk" \
        "$HOME/Library/Android/sdk/ndk" \
        "${ANDROID_HOME:-}/ndk"; do
        if [[ -n "$base" ]] && NDK_DIR="$(find_latest_ndk "$base")"; then
            break
        fi
    done
fi

if [[ -z "$NDK_DIR" ]]; then
    echo "ERROR: Android NDK not found." >&2
    echo "Checked: \$ANDROID_NDK_HOME, \$ANDROID_NDK_ROOT," >&2
    echo "  /opt/homebrew/share/android-commandlinetools/ndk," >&2
    echo "  \$HOME/Library/Android/sdk/ndk, \$ANDROID_HOME/ndk" >&2
    echo "Install via: sdkmanager \"ndk;27.2.12479018\"" >&2
    exit 1
fi

# 3. Locate LLVM prebuilt toolchain
PREBUILT_ROOT="$NDK_DIR/toolchains/llvm/prebuilt"
TOOLCHAIN=""
for host_tag in darwin-aarch64 darwin-x86_64 linux-x86_64; do
    if [[ -d "$PREBUILT_ROOT/$host_tag/bin" ]]; then
        TOOLCHAIN="$PREBUILT_ROOT/$host_tag"
        break
    fi
done

if [[ -z "$TOOLCHAIN" ]]; then
    echo "ERROR: Could not find LLVM prebuilt toolchain under $PREBUILT_ROOT" >&2
    exit 1
fi

LINKER="$TOOLCHAIN/bin/aarch64-linux-android${API_LEVEL}-clang"
AR_BIN="$TOOLCHAIN/bin/llvm-ar"
STRIP_BIN="$TOOLCHAIN/bin/llvm-strip"

if [[ ! -x "$LINKER" ]]; then
    echo "ERROR: NDK clang linker not found at $LINKER" >&2
    exit 1
fi

echo "==> Building libqveil_tun.so for $TARGET (API $API_LEVEL) using NDK: $NDK_DIR"
mkdir -p "$OUT_DIR"

(
    cd "$RUST_DIR"
    CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$LINKER" \
    CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$AR_BIN" \
    CC_aarch64_linux_android="$LINKER" \
    AR_aarch64_linux_android="$AR_BIN" \
    cargo build --release --target "$TARGET"
)

cp "$RUST_DIR/target/$TARGET/release/libqveil_tun.so" "$OUT_SO"
if [[ -x "$STRIP_BIN" ]]; then
    "$STRIP_BIN" --strip-unneeded "$OUT_SO" || true
fi

echo "==> Installed $OUT_SO ($(wc -c < "$OUT_SO" | tr -d ' ') bytes)"
