#!/usr/bin/env python3
"""
Q-Veil 10-Country Dynamic-IP Blue-Green Relay Fleet Orchestrator (v1.3.2).

Zero static IPs: every rotation spawns a fresh RAM-only VM with a brand-new
ephemeral IP across independent providers/ASNs (Hetzner AS24940, DigitalOcean
AS14061, Vultr AS20473, Exoscale AS212027), verifies SHA-256 of qveild,
derives a unique per-node stealth secret (loaded via tmpfs EnvironmentFile,
never argv), waits for real IP + TCP :443 readiness, drains old sessions,
and permanently destroys the old VM.

Zero external Python dependencies (stdlib only).
Env vars (only set the providers you use):
  HETZNER_API_TOKEN    - Hetzner Cloud API token
  VULTR_API_KEY        - Vultr v2 API key
  DO_API_TOKEN         - DigitalOcean v2 API token
  EXOSCALE_API_KEY     - Exoscale v2 API key (optional CH exit)
  QVEIL_STEALTH_SECRET - Master bridge secret (per-node secrets derived via HMAC-SHA256)
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
TEMPLATE_PATH = HERE / "cloud-init-qveild.yaml"


def http_json(url, method="GET", headers=None, body=None, timeout=20):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"User-Agent": "edge-fleet-sync/1.3.2"}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return resp.status, (json.loads(raw) if raw.strip() else {})


def derive_node_secret(master_secret: str, node_id: str, gen_name: str) -> str:
    return hmac.new(
        master_secret.encode("utf-8"),
        f"qveil-node-stealth-v1:{node_id}:{gen_name}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def render_cloud_init(cfg, node, node_secret):
    tpl = TEMPLATE_PATH.read_text(encoding="utf-8")
    # Guards and Middles run v1.4.0 REALITY upstream TLS proxy on :443/tcp; Exits run QUIC/UDP on :443/udp.
    transport_flags = "-stealth -reality-upstream cloudflare.com:443" if node["role"] in ("guard", "middle") else "-quic"
    return (
        tpl.replace("__RELEASE_TAG__", cfg.get("releaseTag", "v1.4.0"))
        .replace("__ROLE__", node["role"])
        .replace("__TRANSPORT_FLAGS__", transport_flags)
        .replace("__STEALTH_SECRET__", node_secret)
        .replace("__JURISDICTION__", node["country"])
        .replace("__ASN__", str(node["asn"]))
    )


def wait_for_tcp_443(ip: str, timeout_s: int = 180) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with socket.create_connection((ip, 443), timeout=4):
                return True
        except OSError:
            threading.Event().wait(5)
    return False


def spawn_hetzner(node, name, user_data):
    token = os.environ.get("HETZNER_API_TOKEN", "").strip()
    if not token:
        raise RuntimeError("HETZNER_API_TOKEN is not set")
    _, res = http_json(
        "https://api.hetzner.cloud/v1/servers",
        method="POST",
        headers={"Authorization": f"Bearer {token}"},
        body={
            "name": name,
            "server_type": node["size"],
            "image": "ubuntu-24.04",
            "location": node["region"],
            "user_data": user_data,
            "labels": {"env": "prod", "tier": "edge"},
        },
    )
    srv = res["server"]
    return str(srv["id"]), srv["public_net"]["ipv4"]["ip"]


def destroy_hetzner(server_id):
    token = os.environ["HETZNER_API_TOKEN"].strip()
    http_json(
        f"https://api.hetzner.cloud/v1/servers/{server_id}",
        method="DELETE",
        headers={"Authorization": f"Bearer {token}"},
    )


def spawn_vultr(node, name, user_data):
    key = os.environ.get("VULTR_API_KEY", "").strip()
    if not key:
        raise RuntimeError("VULTR_API_KEY is not set")
    _, res = http_json(
        "https://api.vultr.com/v2/instances",
        method="POST",
        headers={"Authorization": f"Bearer {key}"},
        body={
            "region": node["region"],
            "plan": node["size"],
            "os_id": 2284,  # Ubuntu 24.04 LTS x64
            "label": name,
            "hostname": name,
            "user_data": base64.b64encode(user_data.encode("utf-8")).decode("ascii"),
            "tags": ["prod", "edge"],
        },
    )
    inst_id = str(res["instance"]["id"])
    ip = res["instance"].get("main_ip", "")
    # Poll until Vultr assigns a real public IPv4
    for _ in range(30):
        if ip and ip != "0.0.0.0":
            break
        threading.Event().wait(4)
        _, check = http_json(
            f"https://api.vultr.com/v2/instances/{inst_id}",
            headers={"Authorization": f"Bearer {key}"},
        )
        ip = check["instance"].get("main_ip", "")
    return inst_id, ip


def destroy_vultr(instance_id):
    key = os.environ["VULTR_API_KEY"].strip()
    http_json(
        f"https://api.vultr.com/v2/instances/{instance_id}",
        method="DELETE",
        headers={"Authorization": f"Bearer {key}"},
    )


def spawn_digitalocean(node, name, user_data):
    token = os.environ.get("DO_API_TOKEN", "").strip()
    if not token:
        raise RuntimeError("DO_API_TOKEN is not set")
    _, res = http_json(
        "https://api.digitalocean.com/v2/droplets",
        method="POST",
        headers={"Authorization": f"Bearer {token}"},
        body={
            "name": name,
            "region": node["region"],
            "size": node["size"],
            "image": "ubuntu-24-04-x64",
            "user_data": user_data,
            "tags": ["prod", "edge"],
        },
    )
    dr_id = str(res["droplet"]["id"])
    ip = ""
    # Poll until DigitalOcean assigns a public IPv4
    for _ in range(30):
        threading.Event().wait(4)
        _, check = http_json(
            f"https://api.digitalocean.com/v2/droplets/{dr_id}",
            headers={"Authorization": f"Bearer {token}"},
        )
        for net in check.get("droplet", {}).get("networks", {}).get("v4", []):
            if net.get("type") == "public" and net.get("ip_address"):
                ip = net["ip_address"]
                break
        if ip:
            break
    return dr_id, ip


def destroy_digitalocean(droplet_id):
    token = os.environ["DO_API_TOKEN"].strip()
    http_json(
        f"https://api.digitalocean.com/v2/droplets/{droplet_id}",
        method="DELETE",
        headers={"Authorization": f"Bearer {token}"},
    )


SPAWNERS = {
    "hetzner": (spawn_hetzner, destroy_hetzner),
    "vultr": (spawn_vultr, destroy_vultr),
    "digitalocean": (spawn_digitalocean, destroy_digitalocean),
}


def main():
    ap = argparse.ArgumentParser(description="Q-Veil 10-country dynamic-IP blue-green fleet orchestrator")
    ap.add_argument("--config", default=str(HERE / "fleet.example.json"))
    ap.add_argument("--state", default=str(Path.home() / ".tsotchke" / "qveil_fleet_state.json"))
    ap.add_argument("--action", choices=["plan", "bootstrap", "rotate"], default="plan")
    ap.add_argument("--node", default="all", help="Node ID to rotate or 'all'")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    nodes = cfg["nodes"]
    countries = sorted({n["country"] for n in nodes})
    providers = sorted({n["provider"] for n in nodes})
    asns = sorted({n["asn"] for n in nodes})
    roles = {r: sum(1 for n in nodes if n["role"] == r) for r in ("guard", "middle", "exit")}
    print(f"Fleet config: {len(nodes)} relays ({roles['guard']} guard, {roles['middle']} middle, {roles['exit']} exit) | {len(countries)} countries ({', '.join(countries)}) | {len(providers)} providers ({', '.join(providers)}) | {len(asns)} distinct ASNs")
    print(f"Issuer: {cfg['issuerUrl']} | Release: {cfg['releaseTag']} | Rotation: every {cfg['rotationHours']}h | Drain: {cfg['drainSeconds']}s")

    if args.action == "plan" or args.dry_run:
        master = os.environ.get("QVEIL_STEALTH_SECRET", "dry-run-master-secret")
        for n in nodes:
            if args.node != "all" and n["id"] != args.node:
                continue
            gen_name = f"web-{secrets.token_hex(4)}"
            node_secret = derive_node_secret(master, n["id"], gen_name)
            ud = render_cloud_init(cfg, n, node_secret)
            print(f"  [DRY-RUN] {n['id']:15s} | {n['country']} | {n['provider']:12s} ({n['region']:7s}) | role={n['role']:6s} | AS{n['asn']} | host={gen_name} | cloud-init={len(ud)}B")
        return 0

    master = os.environ.get("QVEIL_STEALTH_SECRET") or secrets.token_hex(32)
    state_path = Path(args.state)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state = json.loads(state_path.read_text()) if state_path.exists() else {"active": {}}

    for n in nodes:
        if args.node != "all" and n["id"] != args.node:
            continue
        prov = n["provider"]
        if prov not in SPAWNERS:
            print(f"  [SKIP] {n['id']}: provider '{prov}' requires manual/exoscale CLI hook")
            continue
        spawn_fn, destroy_fn = SPAWNERS[prov]
        gen_name = f"web-{secrets.token_hex(4)}"
        node_secret = derive_node_secret(master, n["id"], gen_name)
        ud = render_cloud_init(cfg, n, node_secret)
        old = state["active"].get(n["id"])
        print(f"  [SPAWN] {n['id']} ({prov}/{n['region']}) -> {gen_name}")
        new_id, new_ip = spawn_fn(n, gen_name, ud)
        if not new_ip or new_ip == "0.0.0.0":
            raise RuntimeError(f"Failed to acquire public IPv4 for {n['id']} (serverId={new_id})")
        if n["role"] in ("guard", "middle"):
            print(f"  [VERIFY] Waiting for {new_ip}:443/tcp readiness before retiring old node...")
            if not wait_for_tcp_443(new_ip, timeout_s=180):
                raise RuntimeError(f"New node {gen_name} ({new_ip}) failed TCP :443 readiness check — aborting rotation to preserve uptime")
        state["active"][n["id"]] = {
            "provider": prov,
            "serverId": new_id,
            "hostname": gen_name,
            "ip": new_ip,
            "createdAt": int(time.time()),
        }
        state_path.write_text(json.dumps(state, indent=2))
        os.chmod(state_path, 0o600)
        print(f"  [READY] {n['id']} live serverId={new_id} ephemeralIP={new_ip}")
        if old and args.action == "rotate":
            drain = int(cfg.get("drainSeconds", 600))
            print(f"  [DRAIN] Waiting {drain}s before destroying old {old['serverId']} ({old['ip']})...")
            threading.Event().wait(drain)
            destroy_fn(old["serverId"])
            print(f"  [DESTROYED] Old VM {old['serverId']} ({old['ip']}) released permanently.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
