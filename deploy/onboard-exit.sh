#!/usr/bin/env bash
# Q-Veil One-Command Exit Relay Onboarder (Zero Manual Linux/JSON Steps)
#
# Usage:
#   ./deploy/onboard-exit.sh <MAIN_IP> <COUNTRY_ISO> <ASN> [EXTRA_IP1,EXTRA_IP2,...] [SSH_USER]
#
# Examples:
#   ./deploy/onboard-exit.sh 198.51.100.10 US-NY 53667 198.51.100.11,198.51.100.12
#   ./deploy/onboard-exit.sh 203.0.113.20 IS 200651
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "Usage: $0 <MAIN_IP> <COUNTRY_ISO> <ASN> [EXTRA_IP1,EXTRA_IP2,...] [SSH_USER]" >&2
  exit 1
fi

MAIN_IP="$1"
COUNTRY="$2"
ASN="$3"
EXTRA_IPS="${4:-}"
SSH_USER="${5:-root}"
SSH_TARGET="${SSH_USER}@${MAIN_IP}"

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN_PATH="/tmp/qveild-linux-amd64"
SNI_HOST="$(echo "${COUNTRY}" | tr '[:upper:]' '[:lower:]').vpn.tsotchke.net"

echo "==> [1/5] Building latest Linux/amd64 qveild binary..."
(
  cd "${REPO_ROOT}/interop/go"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${BIN_PATH}" ./cmd/qveild
)

echo "==> [2/5] Uploading qveild + provisioner + zero-drop IP rotator to ${SSH_TARGET}..."
scp -o StrictHostKeyChecking=accept-new \
  "${BIN_PATH}" \
  "${REPO_ROOT}/deploy/provision-baremetal-exit.sh" \
  "${REPO_ROOT}/deploy/qveil-egress-rotator.sh" \
  "${SSH_TARGET}:/tmp/"

echo "==> [3/5] Configuring extra IPs (if any), provisioning exit & hourly IP rotator..."
ssh -o StrictHostKeyChecking=accept-new "${SSH_TARGET}" bash -s -- "${MAIN_IP}" "${SNI_HOST}" "${COUNTRY}" "${ASN}" "${EXTRA_IPS}" <<'REMOTE'
set -euo pipefail
MAIN_IP="$1"
SNI_HOST="$2"
COUNTRY="$3"
ASN="$4"
EXTRA_IPS="$5"

WAN="$(ip route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
chmod +x /tmp/provision-baremetal-exit.sh /tmp/qveil-egress-rotator.sh

# Bind extra IPv4s persistently if provided
if [[ -n "${EXTRA_IPS}" ]]; then
  IFS=',' read -ra IPS <<< "${EXTRA_IPS}"
  for ip in "${IPS[@]}"; do
    ip="$(echo "$ip" | xargs)"
    [[ -z "$ip" ]] && continue
    ip addr add "${ip}/32" dev "${WAN}" 2>/dev/null || true
  done
  if command -v netplan >/dev/null 2>&1 && [[ -d /etc/netplan ]]; then
    {
      echo "network:"
      echo "  version: 2"
      echo "  ethernets:"
      echo "    ${WAN}:"
      echo "      addresses:"
      for ip in "${IPS[@]}"; do
        ip="$(echo "$ip" | xargs)"
        [[ -n "$ip" ]] && echo "        - ${ip}/32"
      done
    } > /etc/netplan/99-qveil-extra-ips.yaml
    chmod 600 /etc/netplan/99-qveil-extra-ips.yaml
    netplan apply 2>/dev/null || true
  elif [[ -f /etc/network/interfaces ]]; then
    for ip in "${IPS[@]}"; do
      ip="$(echo "$ip" | xargs)"
      [[ -z "$ip" ]] && continue
      grep -q "ip addr add ${ip}/32" /etc/network/interfaces || \
        printf "\n# Q-Veil egress IP\npost-up ip addr add %s/32 dev %s || true\n" "${ip}" "${WAN}" >> /etc/network/interfaces
    done
  fi
fi

# Run bare-metal exit provisioner
sudo /tmp/provision-baremetal-exit.sh /tmp/qveild-linux-amd64 "${SNI_HOST}" "${COUNTRY}" "${ASN}" "${MAIN_IP}"

# Configure zero-drop rotating egress pool
mkdir -p /etc/qveil
{
  echo "# Q-Veil rotating egress pool (managed by onboard-exit.sh)"
  echo "${MAIN_IP}"
  if [[ -n "${EXTRA_IPS}" ]]; then
    IFS=',' read -ra IPS <<< "${EXTRA_IPS}"
    for ip in "${IPS[@]}"; do
      ip="$(echo "$ip" | xargs)"
      [[ -n "$ip" ]] && echo "${ip}"
    done
  fi
} > /etc/qveil/egress-pool.txt

sudo /usr/local/bin/qveil-egress-rotator.sh || true
rm -f /tmp/qveild-linux-amd64 /tmp/provision-baremetal-exit.sh /tmp/qveil-egress-rotator.sh

# Wait up to 10s for public descriptor JSON
for _ in $(seq 1 20); do
  [[ -s /run/qveil/descriptor.json ]] && break
  sleep 0.5
done
[[ -s /run/qveil/descriptor.json ]] || { echo "ERROR: /run/qveil/descriptor.json not created" >&2; exit 1; }
REMOTE

echo "==> [4/5] Fetching public RelayDescriptor (zero private keys)..."
DESC_JSON="$(ssh "${SSH_TARGET}" "cat /run/qveil/descriptor.json")"

echo "==> [5/5] Merging new exit into deploy/relays.mainnet.json..."
python3 - "${REPO_ROOT}/deploy/relays.mainnet.json" "${MAIN_IP}:8443" "${DESC_JSON}" <<'PY'
import json, sys
path, addr, raw = sys.argv[1], sys.argv[2], sys.argv[3]
desc = json.loads(raw)
desc["addr"] = addr
desc["quicAddr"] = addr
with open(path, "r") as f:
    relays = json.load(f)
relays = [r for r in relays if r.get("addr") != addr]
relays.append(desc)
with open(path, "w") as f:
    json.dump(relays, f, indent=2)
    f.write("\n")
print(f"OK: Registered {desc['role']} {addr} ({desc['jurisdiction']}, AS{desc['asn']}) id={desc['identity']['idHex'][:16]}...")
PY

echo ""
echo "DONE! Next steps:"
echo "  1. Review:  git -C ${REPO_ROOT} diff deploy/relays.mainnet.json"
echo "  2. Publish: git -C ${REPO_ROOT} add deploy/relays.mainnet.json && git -C ${REPO_ROOT} commit -m 'feat(fleet): onboard ${COUNTRY} exit ${MAIN_IP}' && git -C ${REPO_ROOT} push origin main"
echo "  3. Verify:  ${REPO_ROOT}/deploy/canary-smoke.sh"
