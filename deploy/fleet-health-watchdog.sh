#!/usr/bin/env bash
# Q-Veil 7-Node Fleet Health & Monthly Bandwidth-Cap Watchdog
# Monitors all UpCloud (0.5 TB fair-transfer) and EDIS (1.0 TB in+out) relays
# for service liveness, listening sockets (:8443/:8444), and monthly RX+TX usage.
# Exits non-zero if any relay is down or exceeds 85% of its monthly transfer cap.
set -euo pipefail

SSH_CFG="${QVEIL_SSH_CONF:-/Volumes/Sukkah/qveil-20261229-upcloud-01a2be4c/qveil-ssh.conf}"
WARN_PCT="${QVEIL_BW_WARN_PCT:-85}"

if [[ ! -f "$SSH_CFG" ]]; then
  echo "ERROR: SSH config not found at $SSH_CFG" >&2
  exit 2
fi

# Format: alias|role|provider|cap_gb|wan_iface
NODES=(
  "qveil-se-01|guard|UpCloud|500|eth0"
  "qveil-us-sj-01|guard|UpCloud|500|eth0"
  "qveil-nl-01|exit|UpCloud|500|eth0"
  "qveil-us-ny-01|exit|UpCloud|500|eth0"
  "qveil-ch-01|exit|EDIS|1000|ens3"
  "qveil-jp-01|exit|EDIS|1000|ens3"
  "qveil-ca-01|exit|EDIS|1000|ens3"
)

FAILED=0
printf "%-16s %-6s %-8s %-8s %-10s %-18s %s\n" "NODE" "ROLE" "SVC" "PORTS" "RX+TX(GB)" "CAP_USAGE" "STATUS"
printf "%-16s %-6s %-8s %-8s %-10s %-18s %s\n" "----" "----" "---" "-----" "---------" "---------" "------"

for entry in "${NODES[@]}"; do
  IFS='|' read -r alias role prov cap_gb wan <<< "$entry"
  svc="qveil-${role}.service"
  out="$(ssh -F "$SSH_CFG" "$alias" "
    s=\$(systemctl is-active $svc 2>/dev/null || echo inactive)
    p8443=\$(ss -lunpt 2>/dev/null | grep -c ':8443\b' || true)
    p8444=\$(ss -lunpt 2>/dev/null | grep -c ':8444\b' || true)
    rx=\$(cat /sys/class/net/$wan/statistics/rx_bytes 2>/dev/null || echo 0)
    tx=\$(cat /sys/class/net/$wan/statistics/tx_bytes 2>/dev/null || echo 0)
    echo \"\$s|\$p8443|\$p8444|\$rx|\$tx\"
  " 2>/dev/null || echo "ssh_err|0|0|0|0")"

  IFS='|' read -r st p8443 p8444 rx tx <<< "$out"
  total_gb="$(awk -v r="$rx" -v t="$tx" 'BEGIN{printf "%.2f", (r+t)/1073741824.0}')"
  pct="$(awk -v g="$total_gb" -v c="$cap_gb" 'BEGIN{printf "%.1f", (g/c)*100.0}')"
  over="$(awk -v p="$pct" -v w="$WARN_PCT" 'BEGIN{print (p >= w) ? 1 : 0}')"

  status="OK"
  if [[ "$st" != "active" ]] || [[ "$p8443" -lt 1 ]] || [[ "$role" == "exit" && "$p8444" -lt 1 ]]; then
    status="DOWN"
    FAILED=1
  elif [[ "$over" -eq 1 ]]; then
    status="DRAIN_SOON"
    FAILED=1
  fi
  printf "%-16s %-6s %-8s %s/%s      %-10s %5.1f%% of %4dGB   %s\n" \
    "$alias" "$role" "$st" "$p8443" "$p8444" "$total_gb" "$pct" "$cap_gb" "$status"
done

exit "$FAILED"
