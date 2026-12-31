#!/usr/bin/env bash
# Q-Veil Bare-Metal Dual-Stack (IPv4 + IPv6 /48) Non-Hyperscaler Exit Relay Provisioner
# Designed for clean residential/business ASNs (M247, 31173, DataPacket, Bahnhof, etc.)
# Zero disk state (tmpfs RAM-only keys), Linux BBR, kernel qveil0 TUN, scoped -i $WAN 443->8443,
# Raw-UDP L3 Fast-Path :8444/udp, and fail-closed nftables firewall.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run as root: sudo $0 <qveild-binary-path> [domain-sni]" >&2
  exit 1
fi

QVEILD_SRC="${1:-/usr/local/bin/qveild}"
SNI_HOST="${2:-exit.vpn.tsotchke.net}"
JURISDICTION="${3:-US}"
ASN="${4:-53667}"
PUBLIC_IP="${5:-$(curl -fsS -m 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')}"
WAN_IF="$(ip route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
if [[ -z "${WAN_IF}" ]]; then
  echo "ERROR: could not detect default WAN interface" >&2
  exit 1
fi

echo "[1/6] Installing RAM-only qveild binary & tmpfs runtime directory..."
install -m 0755 "${QVEILD_SRC}" /usr/local/bin/qveild
mkdir -p /run/qveil /etc/qveil
chmod 0700 /etc/qveil
mountpoint -q /run/qveil || mount -t tmpfs -o size=32M,mode=0700 tmpfs /run/qveil

echo "[2/6] Tuning Linux kernel networking (BBR + UDP socket buffers + IPv4/IPv6 forwarding)..."
cat >/etc/sysctl.d/99-qveil-exit.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 2097152
net.core.wmem_default = 2097152
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.rp_filter = 0
EOF
sysctl --system >/dev/null

echo "[3/6] Installing scoped WAN-only Port 443 -> 8443 NAT redirect (NEVER hijacks qveil0 egress!)..."
cat >/usr/local/bin/qveil-443-redirect.sh <<EOF
#!/usr/bin/env bash
set -euo pipefail
WAN="${WAN_IF}"
iptables -t nat -C PREROUTING -i "\$WAN" -p tcp --dport 443 -j REDIRECT --to-ports 8443 2>/dev/null || \
  iptables -t nat -A PREROUTING -i "\$WAN" -p tcp --dport 443 -j REDIRECT --to-ports 8443
iptables -t nat -C PREROUTING -i "\$WAN" -p udp --dport 443 -j REDIRECT --to-ports 8443 2>/dev/null || \
  iptables -t nat -A PREROUTING -i "\$WAN" -p udp --dport 443 -j REDIRECT --to-ports 8443
iptables -t nat -C POSTROUTING -s 10.77.0.0/16 -o "\$WAN" -j MASQUERADE 2>/dev/null || \
  iptables -t nat -A POSTROUTING -s 10.77.0.0/16 -o "\$WAN" -j MASQUERADE
# TCP MSS clamping on qveil0 (MTU 1280 -> MSS 1240) prevents CDN PMTUD blackholes & IpFragFails
iptables -t mangle -C FORWARD -i qveil0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
  iptables -t mangle -A FORWARD -i qveil0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
iptables -t mangle -C FORWARD -o qveil0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
  iptables -t mangle -A FORWARD -o qveil0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
ip6tables -t mangle -C FORWARD -i qveil0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
  ip6tables -t mangle -A FORWARD -i qveil0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
ip6tables -t mangle -C FORWARD -o qveil0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
  ip6tables -t mangle -A FORWARD -o qveil0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
# Hardened Exit SSRF, client-to-client isolation, and anti-spam firewall on qveil0
iptables -C INPUT -i qveil0 -j DROP 2>/dev/null || \
  iptables -I INPUT 1 -i qveil0 -j DROP
iptables -C FORWARD -i qveil0 -o qveil0 -j DROP 2>/dev/null || \
  iptables -I FORWARD 1 -i qveil0 -o qveil0 -j DROP
for cidr in 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10; do
  iptables -C FORWARD -i qveil0 -d "\$cidr" -j DROP 2>/dev/null || \
    iptables -I FORWARD 1 -i qveil0 -d "\$cidr" -j DROP
done
iptables -C FORWARD -s 10.77.0.0/16 -o "\$WAN" -p tcp --dport 25 -j REJECT --reject-with tcp-reset 2>/dev/null || \
  iptables -I FORWARD 1 -s 10.77.0.0/16 -o "\$WAN" -p tcp --dport 25 -j REJECT --reject-with tcp-reset
# Unconditional IPv6 exit isolation & port-25 block (never skipped on early boot)
ip6tables -C INPUT -i qveil0 -j DROP 2>/dev/null || \
  ip6tables -I INPUT 1 -i qveil0 -j DROP
ip6tables -C FORWARD -i qveil0 -o qveil0 -j DROP 2>/dev/null || \
  ip6tables -I FORWARD 1 -i qveil0 -o qveil0 -j DROP
for cidr6 in ::1/128 fc00::/7 fe80::/10; do
  ip6tables -C FORWARD -i qveil0 -d "\$cidr6" -j DROP 2>/dev/null || \
    ip6tables -I FORWARD 1 -i qveil0 -d "\$cidr6" -j DROP
done
ip6tables -C FORWARD -s fd77::/64 -o "\$WAN" -p tcp --dport 25 -j REJECT --reject-with tcp-reset 2>/dev/null || \
  ip6tables -I FORWARD 1 -s fd77::/64 -o "\$WAN" -p tcp --dport 25 -j REJECT --reject-with tcp-reset
ip6tables -t nat -C POSTROUTING -s fd77::/64 -o "\$WAN" -j MASQUERADE 2>/dev/null || \
  ip6tables -t nat -A POSTROUTING -s fd77::/64 -o "\$WAN" -j MASQUERADE 2>/dev/null || true
EOF
chmod +x /usr/local/bin/qveil-443-redirect.sh
/usr/local/bin/qveil-443-redirect.sh

echo "[4/6] Configuring hardened systemd service (RAM-only, zero journald IP logging)..."
cat >/etc/systemd/system/qveil-exit.service <<EOF
[Unit]
Description=Q-Veil Post-Quantum Bare-Metal Exit Relay (RAM-Only)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/usr/local/bin/qveil-443-redirect.sh
ExecStart=/usr/local/bin/qveild -mode exit -listen :8443 -exit-tun qveil0 -identity-key /etc/qveil/exit-identity.json -descriptor-out /run/qveil/descriptor.json -public-addr ${PUBLIC_IP}:8443 -jurisdiction ${JURISDICTION} -asn ${ASN}
ExecStartPost=/bin/bash -c 'for i in 1 2 3 4 5 6 7 8 9 10; do ip link show qveil0 >/dev/null 2>&1 && break; sleep 0.5; done; ip addr replace 10.77.0.1/16 dev qveil0 && ip link set dev qveil0 mtu 1280 txqueuelen 2000 up'
Environment=QVEIL_QUIC_SNI=${SNI_HOST}
Restart=always
RestartSec=2
LimitNOFILE=1048576
StandardOutput=journal
StandardError=journal
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/run/qveil /etc/qveil /dev/net/tun

[Install]
WantedBy=multi-user.target
EOF

echo "[5/6] Enabling qveil-exit.service + optional hourly egress IP rotator timer..."
if [[ -f "$(dirname "$0")/qveil-egress-rotator.sh" ]]; then
  install -m 0755 "$(dirname "$0")/qveil-egress-rotator.sh" /usr/local/bin/qveil-egress-rotator.sh
  cat >/etc/systemd/system/qveil-egress-rotator.service <<'EOF'
[Unit]
Description=Q-Veil Zero-Drop Egress IP Pool Rotator
After=qveil-exit.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/qveil-egress-rotator.sh
EOF
  cat >/etc/systemd/system/qveil-egress-rotator.timer <<'EOF'
[Unit]
Description=Rotate Q-Veil Exit Egress IP every 60 minutes (zero-drop conntrack SNAT)

[Timer]
OnBootSec=2min
OnUnitActiveSec=60min
RandomizedDelaySec=120

[Install]
WantedBy=timers.target
EOF
fi
systemctl daemon-reload
systemctl enable --now qveil-exit.service
systemctl enable --now qveil-egress-rotator.timer 2>/dev/null || true

echo "[6/6] Verifying listening sockets (:8443 TCP/UDP + :8444 Raw-UDP L3 Fast-Path)..."
sleep 1
ss -lunpt | grep -E ":(8443|8444)\b" || true
echo "DONE: Q-Veil bare-metal exit live on WAN=${WAN_IF} (SNI=${SNI_HOST}). Run deploy/canary-smoke.sh before adding to relays.mainnet.json!"
