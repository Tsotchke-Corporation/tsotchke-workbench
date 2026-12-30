#!/usr/bin/env bash
# Q-Veil 7-Node Fleet Health & Monthly Bandwidth-Cap Watchdog
# Monitors all UpCloud (0.5 TB fair-transfer) and EDIS (1.0 TB in+out) relays
# for service liveness, listening sockets (:8443/:8444), and monthly RX+TX usage.
# Exits non-zero if any relay is down or exceeds 85% of its monthly transfer cap.
set -euo pipefail

SSH_CFG="${QVEIL_SSH_CONF:-/Volumes/Sukkah/qveil-20261229-upcloud-01a2be4c/qveil-ssh.conf}"
WARN_PCT="${QVEIL_BW_WARN_PCT:-80}"

if [[ ! -f "$SSH_CFG" ]]; then
  echo "ERROR: SSH config not found at $SSH_CFG" >&2
  exit 2
fi

# Format: alias|role|provider|cap_gb|wan_iface
NODES=(
  "qveil-se-01|dual|UpCloud|500|eth0"
  "qveil-us-sj-01|dual|UpCloud|500|eth0"
  "qveil-nl-01|exit|UpCloud|500|eth0"
  "qveil-us-ny-01|exit|UpCloud|500|eth0"
  "qveil-ch-01|exit|EDIS|1000|ens3"
  "qveil-jp-01|exit|EDIS|1000|ens3"
  "qveil-ca-01|exit|EDIS|1000|ens3"
)

FAILED=0
printf "%-16s %-6s %-10s %-8s %-10s %-18s %-10s %s\n" "NODE" "ROLE" "SVC" "PORTS" "RX+TX(GB)" "CAP_USAGE" "HYGIENE" "STATUS"
printf "%-16s %-6s %-10s %-8s %-10s %-18s %-10s %s\n" "----" "----" "---" "-----" "---------" "---------" "-------" "------"

for entry in "${NODES[@]}"; do
  IFS='|' read -r alias role prov cap_gb wan <<< "$entry"
  out="$(ssh -F "$SSH_CFG" -o ConnectTimeout=8 "$alias" "
    sg=\$(systemctl is-active qveil-guard.service 2>/dev/null | head -n1 || true)
    se=\$(systemctl is-active qveil-exit.service 2>/dev/null | head -n1 || true)
    p8443=\$(ss -lunpt 2>/dev/null | grep -c ':8443\b' || true)
    pfast=\$(ss -lunpt 2>/dev/null | grep -cE ':(8444|8445|8446)\b' || true)
    rx=\$(cat /sys/class/net/$wan/statistics/rx_bytes 2>/dev/null || echo 0)
    tx=\$(cat /sys/class/net/$wan/statistics/tx_bytes 2>/dev/null || echo 0)
    pw=\$(sshd -T 2>/dev/null | awk '/^passwordauthentication /{print \$2}' || echo unk)
    jrn=\$([ -d /var/log/journal ] && echo DISK || echo RAM)
    tun=\$(ip -o -4 addr show qveil0 2>/dev/null | grep -q '10\.77\.0\.1/16' && echo UP || echo DOWN)
    fw=\$(iptables -S QVEIL_WAN_IN 2>/dev/null | grep -q -- '-j DROP' && echo DROP || echo OPEN)
    echo \"\$sg|\$se|\$p8443|\$pfast|\$rx|\$tx|\$pw|\$jrn|\$tun|\$fw\"
  " 2>/dev/null || echo "err|err|0|0|0|0|unk|err|DOWN|OPEN")"

  IFS='|' read -r sg se p8443 pfast rx tx pw jrn tun fw <<< "$out"
  total_gb="$(awk -v r="$rx" -v t="$tx" 'BEGIN{printf "%.2f", (r+t)/1073741824.0}')"
  pct="$(awk -v g="$total_gb" -v c="$cap_gb" 'BEGIN{printf "%.1f", (g/c)*100.0}')"
  over="$(awk -v p="$pct" -v w="$WARN_PCT" 'BEGIN{print (p >= w) ? 1 : 0}')"

  svc_lbl="$se"
  svc_ok=1
  if [[ "$role" == "dual" ]]; then
    svc_lbl="${sg}/${se}"
    [[ "$sg" == "active" && "$se" == "active" ]] || svc_ok=0
  else
    [[ "$se" == "active" ]] || svc_ok=0
  fi

  hygiene="SSH:${pw}/J:${jrn}/T:${tun}/FW:${fw}"
  status="OK"
  if [[ "$svc_ok" -ne 1 ]] || [[ "$p8443" -lt 1 ]] || [[ "$pfast" -lt 1 ]] || [[ "$tun" != "UP" ]]; then
    status="DOWN"
    FAILED=1
  elif [[ "$pw" != "no" ]] || [[ "$jrn" != "RAM" ]] || [[ "$fw" != "DROP" ]]; then
    status="HYGIENE_WARN"
    FAILED=1
  elif [[ "$over" -eq 1 ]]; then
    status="DRAIN_SOON"
    FAILED=1
  fi
  printf "%-16s %-6s %-10s %s/%-6s %-10s %5.1f%% of %4dGB   %-10s %s\n" \
    "$alias" "$role" "$svc_lbl" "$p8443" "$pfast" "$total_gb" "$pct" "$cap_gb" "$hygiene" "$status"
done

exit "$FAILED"
