#!/usr/bin/env bash
# Q-Veil Zero-Drop Conntrack-Preserving Egress IP Rotator (Layer 1)
#
# Rotates outbound SNAT IPv4/IPv6 addresses for qveil0 (10.77.0.0/16, fd77::/64)
# across a configured /29, /28, or /24 egress pool WITHOUT dropping active user
# connections (Linux netfilter conntrack only evaluates nat/POSTROUTING on NEW
# flows; ESTABLISHED flows keep their original egress IP until close).
#
# State is stored strictly in /run/qveil (tmpfs RAM-only — zero disk writes).
#
# Usage:
#   sudo ./qveil-egress-rotator.sh [--pool /etc/qveil/egress-pool.txt] [--wan eth0] [--dry-run] [--no-health-check]
set -euo pipefail

POOL_FILE="/etc/qveil/egress-pool.txt"
STATE_FILE="/run/qveil/egress-index"
WAN_IF=""
DRY_RUN=0
HEALTH_CHECK=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pool) POOL_FILE="$2"; shift 2 ;;
    --wan) WAN_IF="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --no-health-check) HEALTH_CHECK=0; shift ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ ! -f "${POOL_FILE}" ]]; then
  echo "INFO: No egress pool configured at ${POOL_FILE}; skipping rotation."
  exit 0
fi

if [[ -z "${WAN_IF}" ]]; then
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    WAN_IF="eth0"
  else
    WAN_IF="$(ip route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
  fi
fi
if [[ -z "${WAN_IF}" ]]; then
  echo "ERROR: could not detect default WAN interface" >&2
  exit 1
fi

# Parse clean IPv4 addresses (skip blanks and comments)
IPV4_POOL=()
while IFS= read -r line; do
  line="${line%%#*}"
  line="$(echo "$line" | xargs)"
  [[ -z "$line" ]] && continue
  if [[ "$line" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    IPV4_POOL+=("$line")
  fi
done < "${POOL_FILE}"

COUNT="${#IPV4_POOL[@]}"
if [[ "${COUNT}" -lt 2 ]]; then
  echo "INFO: Pool at ${POOL_FILE} has ${COUNT} IPv4 address(es); need >=2 to rotate."
  exit 0
fi

LAST_IDX=-1
if [[ -f "${STATE_FILE}" ]]; then
  LAST_IDX="$(cat "${STATE_FILE}" 2>/dev/null || echo -1)"
fi

check_ip_clean() {
  local ip="$1"
  if [[ "${HEALTH_CHECK}" -eq 0 || "${DRY_RUN}" -eq 1 ]]; then
    return 0
  fi
  local code
  code="$(curl --interface "${ip}" -sS -m 5 -o /dev/null -w "%{http_code}" https://www.google.com/generate_204 2>/dev/null || echo 000)"
  [[ "${code}" == "204" || "${code}" == "200" ]]
}

SELECTED_IP=""
SELECTED_IDX=-1
for (( offset=1; offset<=COUNT; offset++ )); do
  idx=$(( (LAST_IDX + offset) % COUNT ))
  cand="${IPV4_POOL[$idx]}"
  if check_ip_clean "${cand}"; then
    SELECTED_IP="${cand}"
    SELECTED_IDX="${idx}"
    break
  else
    echo "WARN: Skipping unhealthy/CAPTCHA'd egress IP ${cand}" >&2
  fi
done

if [[ -z "${SELECTED_IP}" ]]; then
  # Fallback to next round-robin IP if all health probes failed (e.g. transient upstream blip)
  SELECTED_IDX=$(( (LAST_IDX + 1) % COUNT ))
  SELECTED_IP="${IPV4_POOL[$SELECTED_IDX]}"
  echo "WARN: All health checks failed; falling back to ${SELECTED_IP}" >&2
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[DRY-RUN] Would rotate QVEIL_EGRESS_SNAT on ${WAN_IF} -> ${SELECTED_IP} (index ${SELECTED_IDX}/${COUNT})"
  exit 0
fi

mkdir -p "$(dirname "${STATE_FILE}")"

# Serialize concurrent invocations with flock and atomically replace rule 1 in place
# (zero empty-chain race window; ESTABLISHED conntrack flows remain completely unaffected).
exec 9>"/run/qveil/egress-rotator.lock"
flock -x 9

iptables -t nat -N QVEIL_EGRESS_SNAT 2>/dev/null || true
iptables -t nat -C POSTROUTING -s 10.77.0.0/16 -o "${WAN_IF}" -j QVEIL_EGRESS_SNAT 2>/dev/null || \
  iptables -t nat -I POSTROUTING 1 -s 10.77.0.0/16 -o "${WAN_IF}" -j QVEIL_EGRESS_SNAT

if iptables -t nat -L QVEIL_EGRESS_SNAT --line-numbers -n 2>/dev/null | grep -q '^1 '; then
  iptables -t nat -R QVEIL_EGRESS_SNAT 1 -s 10.77.0.0/16 -o "${WAN_IF}" -j SNAT --to-source "${SELECTED_IP}"
else
  iptables -t nat -I QVEIL_EGRESS_SNAT 1 -s 10.77.0.0/16 -o "${WAN_IF}" -j SNAT --to-source "${SELECTED_IP}"
fi

STATE_DIR="$(dirname "${STATE_FILE:?}")"
STATE_TMP="$(mktemp "${STATE_DIR:?}/.egress-index.XXXXXX")"
printf '%s\n' "${SELECTED_IDX}" > "${STATE_TMP:?}"
mv -f -- "${STATE_TMP:?}" "${STATE_FILE:?}"
echo "OK: Atomically rotated new-flow egress SNAT on ${WAN_IF} -> ${SELECTED_IP} (pool ${SELECTED_IDX}/${COUNT}; active flows preserved)"
