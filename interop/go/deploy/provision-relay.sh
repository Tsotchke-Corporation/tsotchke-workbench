#!/usr/bin/env bash
# Production Bare-Metal RAM-Only Q-Veil Relay Provisioner (Ubuntu 24.04 LTS)
# Usage: sudo ./provision-relay.sh <guard|exit> <listen_port> [wan_interface]
set -euo pipefail

ROLE="${1:-}"
PORT="${2:-9101}"
WAN_IF="${3:-eth0}"

if [[ "$ROLE" != "guard" && "$ROLE" != "exit" ]]; then
  echo "Usage: sudo $0 <guard|exit> <port> [wan_if]" >&2
  exit 2
fi

echo "[1/5] Hardening host for RAM-only zero-log relay operation..."
swapoff -a || true
sed -i.bak '/ swap / s/^/#/' /etc/fstab || true
mkdir -p /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/99-qveil-ram-only.conf <<'EOF'
[Journal]
Storage=volatile
RuntimeMaxUse=16M
EOF
systemctl restart systemd-journald || true

echo "[2/5] Installing static qveild binary..."
if [[ ! -x /usr/local/bin/qveild ]]; then
  echo "ERROR: Copy qveild-linux-amd64 (or arm64) to /usr/local/bin/qveild first." >&2
  exit 1
fi
chmod 0755 /usr/local/bin/qveild

if [[ "$ROLE" == "exit" ]]; then
  echo "[3/5] Applying Linux kernel IP forwarding + anti-SSRF / port-25 drop nftables Exit NAT..."
  sysctl -w net.ipv4.ip_forward=1
  cat > /etc/nftables-qveil-exit.conf <<EOF
table ip qveil_exit_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.77.0.0/24 oifname "$WAN_IF" masquerade
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    iifname "qveil0" oifname "$WAN_IF" tcp dport 25 drop
    iifname "qveil0" oifname "$WAN_IF" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 } drop
    iifname "qveil0" oifname "$WAN_IF" accept
    iifname "$WAN_IF" oifname "qveil0" ct state established,related accept
  }
}
EOF
  nft -f /etc/nftables-qveil-exit.conf || true
else
  echo "[3/5] Guard relay mode — no outbound NAT needed."
fi

echo "[4/5] Writing hardened RAM-only systemd unit /etc/systemd/system/qveild-${ROLE}.service..."
cat > "/etc/systemd/system/qveild-${ROLE}.service" <<EOF
[Unit]
Description=Q-Veil RAM-Only Post-Quantum VPN Relay (${ROLE})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
ExecStart=/usr/local/bin/qveild -mode ${ROLE} -listen 0.0.0.0:${PORT} -quic=true -pad-cells=true
Restart=always
RestartSec=2s
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
NoNewPrivileges=true
MemoryDenyWriteExecute=true
ReadOnlyPaths=/
StandardOutput=null
StandardError=null
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

echo "[5/5] Enabling and starting qveild-${ROLE}..."
systemctl daemon-reload
systemctl enable --now "qveild-${ROLE}.service"
systemctl status "qveild-${ROLE}.service" --no-pager || true
echo "DONE: RAM-only Q-Veil ${ROLE} relay active on udp/0.0.0.0:${PORT}"
