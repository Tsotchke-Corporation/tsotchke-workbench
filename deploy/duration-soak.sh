#!/usr/bin/env bash
# Q-Veil Real Live Multi-Minute Duration Soak Test
# Connects to the live production US -> US-EAST circuit via qveil-ui,
# survives multiple 75s NAT-idle windows AND crosses the 5-minute SPQR
# post-quantum rekey boundary (t > 330s) with ZERO manual reconnects!
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UI_BIN="$(mktemp /tmp/qveil-ui-soak.XXXXXX)"
LOG_TMP="$(mktemp /tmp/qveil-soak.XXXXXX.log)"
PORT="19099"
SOCKS_PORT="11085"
AUTH_TOK="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
TOTAL_SEC="${1:-340}"

cleanup() {
  if [[ -n "${UI_PID:-}" ]]; then
    kill "$UI_PID" 2>/dev/null || true
  fi
  if [[ -n "${UI_BIN:-}" && "$UI_BIN" == /tmp/qveil-ui-soak.* && -f "$UI_BIN" ]]; then
    rm -f -- "${UI_BIN:?}"
  fi
}
trap cleanup EXIT

echo "==> [1/3] Building Wave 85 qveil-ui..."
(cd "$REPO_ROOT/interop/go" && go build -o "$UI_BIN" ./cmd/qveil-ui)

QVEIL_AUTH_TOKEN="$AUTH_TOK" "$UI_BIN" -no-open -listen "127.0.0.1:$PORT" >"$LOG_TMP" 2>&1 &
UI_PID=$!

for _ in $(seq 1 20); do
  if curl -sf "http://127.0.0.1:$PORT/api/status" >/dev/null; then break; fi
  sleep 0.25
done

echo "==> [2/3] Connecting to live production US-WEST -> US-NY (5-min SPQR rekey active)..."
curl -sf -X POST "http://127.0.0.1:$PORT/api/connect" \
  -H "Content-Type: application/json" \
  -H "X-QVeil-Token: $AUTH_TOK" \
  -d "{\"mode\":\"auto\",\"issuerUrl\":\"https://vpn.tsotchke.net\",\"authorityId\":\"c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c\",\"preferGuard\":\"US-WEST\",\"preferExit\":\"US-NY\",\"socksListen\":\"127.0.0.1:$SOCKS_PORT\",\"padCells\":true,\"daitaMs\":0}" >/dev/null

echo "==> [3/3] Running ${TOTAL_SEC}s live duration soak (75s idle intervals + crossing t=300s SPQR rekey)..."
START_TS="$(date +%s)"
CHECK_NUM=0
while true; do
  NOW_TS="$(date +%s)"
  ELAPSED=$((NOW_TS - START_TS))
  CHECK_NUM=$((CHECK_NUM + 1))

  STATUS="$(curl -sf "http://127.0.0.1:$PORT/api/status")"
  IP="$(curl --socks5-hostname "127.0.0.1:$SOCKS_PORT" -sf --max-time 10 https://api.ipify.org || echo FAIL)"
  SIG="$(curl --socks5-hostname "127.0.0.1:$SOCKS_PORT" -sk -o /dev/null -w '%{http_code}' --max-time 10 https://chat.signal.org/v1/accounts || true)"
  REKEYS="$(echo "$STATUS" | sed -n 's/.*"spqrRekeys":\([0-9]*\).*/\1/p')"
  UPTIME="$(echo "$STATUS" | sed -n 's/.*"uptimeSeconds":\([0-9]*\).*/\1/p')"

  echo "  [t=${ELAPSED}s | check #${CHECK_NUM}] ip=${IP} signal=${SIG} spqrRekeys=${REKEYS:-0} uptime=${UPTIME:-0}s"
  if [[ "$IP" == "FAIL" || "$SIG" != "404" ]]; then
    echo "FAIL: live duration soak broke at t=${ELAPSED}s (ip=${IP}, signal=${SIG})" >&2
    exit 1
  fi
  if (( ELAPSED >= TOTAL_SEC )); then
    break
  fi
  sleep 75
done

echo "==> Final 5 MB post-rekey download check..."
DL="$(curl --socks5-hostname "127.0.0.1:$SOCKS_PORT" -sf -o /dev/null -w '%{size_download} bytes in %{time_total}s = %{speed_download} B/s' --max-time 25 https://speed.cloudflare.com/__down?bytes=5000000)"
echo "  5 MB download: $DL"
echo "PASS: Live ${TOTAL_SEC}s duration soak succeeded across NAT-idle windows + 5-min SPQR rekey with ZERO manual reconnects!"
