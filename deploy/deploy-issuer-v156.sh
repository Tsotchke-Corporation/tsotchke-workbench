#!/usr/bin/env bash
# Deploy Q-Veil v1.5.6+ issuer, blind-credit ZK-proxy, and heterogeneous compute marketplace
# onto a Linux systemd host (e.g. vpn.tsotchke.net).
# Usage: ./deploy/deploy-issuer-v156.sh <ssh-target> [linux-arch: amd64|arm64]
set -euo pipefail

SSH_TARGET="${1:?Usage: $0 <user@host> [amd64|arm64]}"
ARCH="${2:-amd64}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STAGE="$(mktemp -d)"
cleanup_stage() {
  if [[ -n "${STAGE:-}" && "$STAGE" != "/" && -d "$STAGE" ]]; then
    rm -rf -- "${STAGE:?}"
  fi
}
trap cleanup_stage EXIT

echo "==> Building static Linux/${ARCH} binaries (qveil-issuer, qveil-zk-proxy, qveil-compute)..."
(
  cd "$REPO_ROOT/interop/go"
  CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags="-s -w" -o "$STAGE/qveil-issuer" ./cmd/qveil-issuer
  CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags="-s -w" -o "$STAGE/qveil-zk-proxy" ./cmd/qveil-zk-proxy
  CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags="-s -w" -o "$STAGE/qveil-compute" ./cmd/qveil-compute
)

echo "==> Uploading binaries to ${SSH_TARGET}:/tmp/qveil-v156/..."
ssh "$SSH_TARGET" "mkdir -p /tmp/qveil-v156"
scp "$STAGE/qveil-issuer" "$STAGE/qveil-zk-proxy" "$STAGE/qveil-compute" "${SSH_TARGET}:/tmp/qveil-v156/"

echo "==> Installing into /usr/local/bin and restarting systemd units..."
ssh "$SSH_TARGET" 'set -e
sudo install -m 0755 /tmp/qveil-v156/qveil-issuer /usr/local/bin/qveil-issuer
sudo install -m 0755 /tmp/qveil-v156/qveil-zk-proxy /usr/local/bin/qveil-zk-proxy
sudo install -m 0755 /tmp/qveil-v156/qveil-compute /usr/local/bin/qveil-compute
rm -rf /tmp/qveil-v156
sudo systemctl restart qveil-issuer 2>/dev/null || true
sudo systemctl restart qveil-zk-proxy 2>/dev/null || true
sudo systemctl restart qveil-compute 2>/dev/null || true
'

echo "==> Verifying Wave 49-57 endpoints..."
curl -sS -o /dev/null -w "credits/directory=%{http_code} " https://vpn.tsotchke.net/v1/credits/directory
curl -sS -o /dev/null -w "credits/mint(GET->405)=%{http_code} " https://vpn.tsotchke.net/v1/credits/mint
curl -sS -o /dev/null -w "shielded/spend-m31(GET->405)=%{http_code}\n" https://vpn.tsotchke.net/v1/puc/shielded/spend-m31
