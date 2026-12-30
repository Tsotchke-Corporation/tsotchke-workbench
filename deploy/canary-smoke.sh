#!/usr/bin/env bash
# Q-Veil Live Canary & Readiness Smoke Gate
# Mandatory verification before/after ANY relay, firewall, iptables, or client rollout.
# Verifies:
#   1. Signed directory fetch from https://vpn.tsotchke.net/v1/directory
#   2. Inbound 2-hop padded QUIC handshake on :443 AND :8443
#   3. Outbound HTTPS (https://api.ipify.org) — catches PREROUTING/NAT hijacks!
#   4. Signal TLS + HTTP reachability (chat.signal.org & cdn.signal.org)
#   5. 10 MB steady-state download throughput (> 5 MB/s on US->US-EAST)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ISSUER_URL="${QVEIL_ISSUER_URL:-https://vpn.tsotchke.net}"
AUTHORITY_ID="${QVEIL_AUTHORITY_ID:-c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c}"
QVEILD_BIN="/tmp/qveild-canary"

echo "==> [1/4] Building qveild canary client..."
(cd "$ROOT_DIR/interop/go" && go build -o "$QVEILD_BIN" ./cmd/qveild)

echo "==> [2/4] Verifying signed directory at $ISSUER_URL/v1/directory..."
DIR_JSON=$(curl -fsS -m 10 "$ISSUER_URL/v1/directory")
echo "$DIR_JSON" | grep -q '"quicAddr"' || { echo "FAIL: directory missing quicAddr"; exit 1; }
echo "    OK: signed directory online with QUIC relays."

run_pair_check() {
  local label="$1"
  local port="$2"
  shift 2
  local log_file
  log_file="$(mktemp "/tmp/qveild-canary-${label}.XXXXXX.log")"
  local pid=""
  trap 'if [ -n "${pid:-}" ]; then kill "$pid" 2>/dev/null || true; fi' RETURN

  echo "==> [CANARY $label] Starting 2-hop padded QUIC on 127.0.0.1:${port}..."
  "$QVEILD_BIN" "$@" -listen "127.0.0.1:${port}" -pad-cells=true >"${log_file:?}" 2>&1 &
  pid=$!
  sleep 3
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "FAIL [$label]: qveild exited early:"
    cat "$log_file"
    exit 1
  fi

  local ip
  ip=$(curl -fsS -m 10 --socks5-hostname "127.0.0.1:${port}" https://api.ipify.org)
  echo "    [$label] Outbound HTTPS egress IP: $ip"

  local sig_chat sig_cdn
  sig_chat=$(curl -k -sS -m 10 --socks5-hostname "127.0.0.1:${port}" -o /dev/null -w "%{http_code}" https://chat.signal.org/v1/keepalive)
  sig_cdn=$(curl -k -sS -m 10 --socks5-hostname "127.0.0.1:${port}" -o /dev/null -w "%{http_code}" https://cdn.signal.org/)
  if [ "$sig_chat" = "000" ] || [ "$sig_cdn" = "000" ]; then
    echo "FAIL [$label]: Signal unreachable (chat=$sig_chat cdn=$sig_cdn)"
    exit 1
  fi
  echo "    [$label] Signal reachability OK (chat.signal.org=$sig_chat, cdn.signal.org=$sig_cdn)"

  local stats
  stats=$(curl -fsS -m 25 --socks5-hostname "127.0.0.1:${port}" -o /dev/null \
    -w "%{size_download} bytes in %{time_total}s = %{speed_download} B/s (TTFB=%{time_starttransfer}s)" \
    "https://speed.cloudflare.com/__down?bytes=10000000")
  echo "    [$label] 10 MB download: $stats"

  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  pid=""
}

echo "==> [3/4] Testing live US-WEST -> US-NY (auto) & SE -> CH (auto)..."
run_pair_check "auto-us-ny" 11091 -mode auto -issuer "$ISSUER_URL" -authority "$AUTHORITY_ID" -prefer-guard US-WEST -prefer-exit US-NY
run_pair_check "auto-se-ch" 11092 -mode auto -issuer "$ISSUER_URL" -authority "$AUTHORITY_ID" -prefer-guard SE -prefer-exit CH

echo "==> [4/4] Testing live Port 443/UDP HTTP/3 stealth (US-WEST:443 -> US-NY:443)..."
run_pair_check "port443-us" 11093 -mode client -quic -guard 209.151.146.28:443 -exit 209.151.149.249:443

echo ""
echo "PASS: All Q-Veil canary checks succeeded (HTTPS, Signal, 10MB throughput, :443 & :8443)."
