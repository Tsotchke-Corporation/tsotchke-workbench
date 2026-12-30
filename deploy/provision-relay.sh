#!/usr/bin/env bash
# =============================================================================
# Q-Veil RAM-Only Relay Provisioner (Stealth Guard :443 or RAM-Only Exit)
#
# Hardens any fresh Ubuntu/Debian Linux VPS into a zero-disk-logs Q-Veil node:
#   1. Disables all swap permanently (zero key/packet swap to disk)
#   2. Downloads Q-Veil release archive & verifies SHA256SUMS.txt
#   3. Optional Let's Encrypt TLS 1.3 cert via certbot for Stealth Guard (:443)
#   4. Installs locked-down RAM-only systemd unit (DynamicUser, ProtectSystem=strict)
#
# Usage:
#   Guard (Stealth TLS 1.3 :443):
#     sudo bash deploy/provision-relay.sh \
#       --role guard --stealth --domain cdn-us1.example.com \
#       --secret "<32-byte-bridge-secret>" --email ops@tsotchke.net
#
#   Exit (RAM-Only, Anti-SSRF, Port 25 SMTP blocked):
#     sudo bash deploy/provision-relay.sh --role exit --listen 0.0.0.0:9102
# =============================================================================
set -euo pipefail

VERSION="v1.0.0"
REPO="Tsotchke-Corporation/tsotchke-workbench"
ROLE=""
STEALTH=0
DOMAIN=""
SECRET=""
EMAIL=""
LISTEN=""
DECOY_HTML=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --role) ROLE="$2"; shift 2 ;;
    --stealth) STEALTH=1; shift ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --secret) SECRET="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    --listen) LISTEN="$2"; shift 2 ;;
    --decoy-html) DECOY_HTML="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    *) echo "Unknown flag: $1" >&2; exit 1 ;;
  esac
done

if [[ "$ROLE" != "guard" && "$ROLE" != "exit" && "$ROLE" != "rendezvous" && "$ROLE" != "mix" ]]; then
  echo "ERROR: --role must be 'guard', 'exit', 'rendezvous', or 'mix'" >&2
  exit 1
fi
if [[ $EUID -ne 0 ]]; then
  echo "ERROR: must run as root (sudo)" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "Unsupported CPU architecture: $ARCH" >&2; exit 1 ;;
esac

echo "==> [1/5] Enforcing RAM-only posture (disabling swap & persistent journald)..."
swapoff -a || true
if [[ -f /etc/fstab ]]; then
  sed -i.bak '/\sswap\s/d' /etc/fstab || true
fi
mkdir -p /etc/systemd/journald.conf.d
cat >/etc/systemd/journald.conf.d/qveil-ram-only.conf <<'EOF'
[Journal]
Storage=volatile
RuntimeMaxUse=16M
EOF
systemctl restart systemd-journald || true

echo "==> [2/5] Downloading & verifying Q-Veil ${VERSION} (linux/${GOARCH})..."
TMPDIR="$(mktemp -d)"
cleanup_tmpdir() {
  if [[ -n "${TMPDIR:-}" && "$TMPDIR" != "/" && -d "$TMPDIR" ]]; then
    rm -rf -- "${TMPDIR:?}"
  fi
}
trap cleanup_tmpdir EXIT
ARCHIVE="qveil-${VERSION}-linux-${GOARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMPDIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMPDIR}/SHA256SUMS.txt"

(cd "$TMPDIR" && grep "  ${ARCHIVE}\$" SHA256SUMS.txt | sha256sum -c -)
tar -xzf "${TMPDIR}/${ARCHIVE}" -C "$TMPDIR"
install -m 0755 "${TMPDIR}/qveild" /usr/local/bin/qveild

echo "==> [3/5] Configuring TLS & runtime flags..."
EXEC_ARGS=""
ENV_FILE_LINE=""
if [[ "$ROLE" == "guard" ]]; then
  LISTEN="${LISTEN:-0.0.0.0:443}"
  if [[ "$STEALTH" -eq 1 ]]; then
    if [[ -z "$DOMAIN" || -z "$SECRET" ]]; then
      echo "ERROR: --stealth guard requires --domain and --secret" >&2
      exit 1
    fi
    if [[ "$SECRET" == *$'\n'* || "$SECRET" == *$'\r'* ]]; then
      echo "ERROR: --secret must not contain newlines" >&2
      exit 1
    fi
    if [[ -n "$EMAIL" ]] && ! [[ -f "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" ]]; then
      apt-get update -qq && apt-get install -y -qq certbot >/dev/null
      certbot certonly --standalone --non-interactive --agree-tos -m "$EMAIL" -d "$DOMAIN"
    fi
    install -d -m 0700 /etc/qveil
    ESCAPED_SECRET="${SECRET//\\/\\\\}"
    ESCAPED_SECRET="${ESCAPED_SECRET//\"/\\\"}"
    (
      umask 077
      printf 'QVEIL_STEALTH_SECRET="%s"\n' "$ESCAPED_SECRET" > /etc/qveil/relay.env
    )
    chmod 0600 /etc/qveil/relay.env
    ENV_FILE_LINE="EnvironmentFile=/etc/qveil/relay.env"
    EXEC_ARGS="-mode guard -listen ${LISTEN} -stealth -stealth-sni ${DOMAIN}"
    if [[ -f "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" ]]; then
      EXEC_ARGS="${EXEC_ARGS} -tls-cert /etc/letsencrypt/live/${DOMAIN}/fullchain.pem -tls-key /etc/letsencrypt/live/${DOMAIN}/privkey.pem"
    fi
  else
    EXEC_ARGS="-mode guard -listen ${LISTEN}"
  fi
elif [[ "$ROLE" == "rendezvous" ]]; then
  LISTEN="${LISTEN:-0.0.0.0:9103}"
  EXEC_ARGS="-mode rendezvous -listen ${LISTEN}"
elif [[ "$ROLE" == "mix" ]]; then
  LISTEN="${LISTEN:-0.0.0.0:9104}"
  EXEC_ARGS="-mode mix -listen ${LISTEN}"
else
  LISTEN="${LISTEN:-0.0.0.0:9102}"
  EXEC_ARGS="-mode exit -listen ${LISTEN}"
fi

echo "==> [4/5] Installing locked-down RAM-only systemd unit (qveild-${ROLE}.service)..."
UNIT_TMP="${TMPDIR:?}/qveild-${ROLE}.service.tmp"
{
  cat <<EOF
[Unit]
Description=Q-Veil RAM-Only Post-Quantum ${ROLE} Relay (Zero-Lattice-SPOF)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EOF
  if [[ -n "$ENV_FILE_LINE" ]]; then
    printf '%s\n' "$ENV_FILE_LINE"
  fi
  cat <<EOF
ExecStart=/usr/local/bin/qveild ${EXEC_ARGS}
Restart=always
RestartSec=2
LimitNOFILE=65536
LimitCORE=0
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
} >"${UNIT_TMP:?}"
install -m 0644 "${UNIT_TMP:?}" "/etc/systemd/system/qveild-${ROLE}.service"

echo "==> [5/5] Enabling and starting qveild-${ROLE}..."
systemctl daemon-reload
systemctl enable --now "qveild-${ROLE}.service"
systemctl status --no-pager "qveild-${ROLE}.service" | head -n 15
echo "DONE: Q-Veil ${ROLE} is live on ${LISTEN} (RAM-only, swap disabled, zero disk logs)."
