#!/usr/bin/env bash
# Wrapper for launchd that runs Q-Veil's 7-node fleet health, 80% bandwidth cap,
# SSH key-only, and RAM-only logging watchdog, and posts a macOS notification if any node fails.
set -euo pipefail
REPO="/Users/tyr/Desktop/tsotchke-platform/tsotchke-workbench"
LOG="/tmp/qveil-fleet-watchdog.log"
TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

if [[ -z "$LOG" || "$LOG" == "/" || -L "$LOG" ]]; then
  echo "ERROR: Refusing to write to unsafe log path: $LOG" >&2
  exit 1
fi

if OUT="$("$REPO/deploy/fleet-health-watchdog.sh" 2>&1)"; then
  printf "[%s] OK\n%s\n\n" "$TS" "$OUT" >> "${LOG:?}"
else
  printf "[%s] ALERT\n%s\n\n" "$TS" "$OUT" >> "${LOG:?}"
  /usr/bin/osascript -e 'display notification "One or more Q-Veil relays need attention (check /tmp/qveil-fleet-watchdog.log)" with title "Q-Veil Fleet Watchdog Alert"' 2>/dev/null || true
  exit 1
fi
