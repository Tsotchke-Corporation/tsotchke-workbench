#!/usr/bin/env bash
# Q-Veil Whisper — Universal Linux Native Desktop Launcher
# Installed to /usr/bin/qveil-whisper-desktop
#
# Launch order:
#   1. Native GTK3 + WebKit2GTK shell (`qveil-whisper-gtk`) if installed
#   2. Chromeless browser app window (Chromium / Chrome / Brave / Edge)
#   3. Default system browser via `xdg-open`
set -euo pipefail

# 1. Prefer compiled native GTK3 + WebKit2GTK shell when available.
for gtk_bin in /usr/bin/qveil-whisper-gtk /usr/local/bin/qveil-whisper-gtk; do
  if [[ -x "$gtk_bin" ]]; then
    exec "$gtk_bin" "$@"
  fi
done
if command -v qveil-whisper-gtk >/dev/null 2>&1; then
  exec qveil-whisper-gtk "$@"
fi

# Locate the qveil-whisper daemon binary.
resolve_whisper_bin() {
  if [[ -n "${QVEIL_WHISPER_BIN:-}" && -x "${QVEIL_WHISPER_BIN}" ]]; then
    printf '%s\n' "$QVEIL_WHISPER_BIN"
    return 0
  fi
  for candidate in /usr/local/bin/qveil-whisper /usr/bin/qveil-whisper; do
    if [[ -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  if command -v qveil-whisper >/dev/null 2>&1; then
    command -v qveil-whisper
    return 0
  fi
  return 1
}

find_free_port() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
    return 0
  fi
  # Portable fallback: probe random ephemeral ports
  local p
  for _ in $(seq 1 40); do
    p=$(( 32768 + (RANDOM % 28000) ))
    if ! (exec 3<>"/dev/tcp/127.0.0.1/${p}") 2>/dev/null; then
      printf '%s\n' "$p"
      return 0
    fi
    exec 3>&- 2>/dev/null || true
    exec 3<&- 2>/dev/null || true
  done
  printf '%s\n' "9098"
}

generate_whisper_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
    return 0
  fi
  if command -v od >/dev/null 2>&1 && [[ -r /dev/urandom ]]; then
    od -An -tx1 -N32 /dev/urandom | tr -d ' \n'
    printf '\n'
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets; print(secrets.token_hex(32))'
    return 0
  fi
  echo "ERROR: Unable to generate random QVEIL_WHISPER_TOKEN (missing openssl, od+/dev/urandom, and python3)." >&2
  return 1
}

LISTEN_HOST="127.0.0.1"
LISTEN_PORT="$(find_free_port)"
LISTEN_ADDR="${LISTEN_HOST}:${LISTEN_PORT}"
WHISPER_TOKEN="$(generate_whisper_token)"
PROBE_URL="http://${LISTEN_ADDR}/"
APP_URL="http://${LISTEN_ADDR}/?token=${WHISPER_TOKEN}"

is_ready() {
  if (exec 3<>"/dev/tcp/${LISTEN_HOST}/${LISTEN_PORT}") 2>/dev/null; then
    exec 3>&-
    exec 3<&-
    return 0
  fi
  if command -v curl >/dev/null 2>&1; then
    local code
    code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 1 "$PROBE_URL" 2>/dev/null || true)"
    if [[ "$code" =~ ^[234][0-9][0-9]$ ]]; then
      return 0
    fi
  fi
  return 1
}

DAEMON_PID=""
KEEP_DAEMON_ON_EXIT=0

cleanup() {
  if [[ "$KEEP_DAEMON_ON_EXIT" -eq 0 && -n "$DAEMON_PID" ]]; then
    if kill -0 "$DAEMON_PID" 2>/dev/null; then
      kill -TERM "$DAEMON_PID" 2>/dev/null || true
      for _ in $(seq 1 25); do
        kill -0 "$DAEMON_PID" 2>/dev/null || break
        sleep 0.05
      done
      if kill -0 "$DAEMON_PID" 2>/dev/null; then
        kill -KILL "$DAEMON_PID" 2>/dev/null || true
      fi
    fi
  fi
}
trap cleanup EXIT INT TERM

WHISPER_BIN="$(resolve_whisper_bin || true)"
if [[ -z "$WHISPER_BIN" ]]; then
  echo "ERROR: qveil-whisper binary not found in /usr/local/bin, /usr/bin, or PATH." >&2
  exit 1
fi

QVEIL_WHISPER_TOKEN="$WHISPER_TOKEN" "$WHISPER_BIN" -no-open -listen "$LISTEN_ADDR" >/dev/null 2>&1 &
DAEMON_PID=$!

READY=0
for _ in $(seq 1 150); do
  if is_ready; then
    READY=1
    break
  fi
  if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
    echo "ERROR: qveil-whisper exited before listening on ${LISTEN_ADDR}." >&2
    exit 1
  fi
  sleep 0.08
done

if [[ "$READY" -ne 1 ]]; then
  echo "ERROR: Timed out waiting for qveil-whisper on ${PROBE_URL}." >&2
  exit 1
fi

# 2. Launch a dedicated chromeless app window if a Chromium-based browser is available.
PROFILE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/qveil-whisper-webapp"
mkdir -p "$PROFILE_DIR"

for browser in chromium chromium-browser google-chrome google-chrome-stable brave-browser microsoft-edge microsoft-edge-stable; do
  if command -v "$browser" >/dev/null 2>&1; then
    "$browser" \
      "--app=${APP_URL}" \
      "--window-size=1120,760" \
      "--class=Q-Veil-Whisper" \
      "--user-data-dir=${PROFILE_DIR}" \
      --no-first-run \
      --no-default-browser-check
    exit $?
  fi
done

# 3. Graceful fallback: open in the user's default browser and keep daemon alive.
if command -v xdg-open >/dev/null 2>&1; then
  KEEP_DAEMON_ON_EXIT=1
  xdg-open "$APP_URL" >/dev/null 2>&1 &
  exit 0
fi

echo "Q-Veil Whisper is running at ${PROBE_URL} (no supported browser or xdg-open found)." >&2
if [[ -n "$DAEMON_PID" ]]; then
  wait "$DAEMON_PID"
fi
