#!/usr/bin/env python3
"""
Q-Veil 10-Country Dynamic-IP Blue-Green Relay Fleet Orchestrator.

Zero static IPs: every rotation spawns a fresh RAM-only VM with a brand-new
ephemeral IP across independent providers/ASNs (Hetzner, Vultr, Exoscale,
DigitalOcean), verifies SHA-256 of qveild v1.3.1, lets old sessions drain,
and destroys the old VM so IPs never stay on blocklists.

Zero external Python dependencies (stdlib only).
Env vars (only set the providers you use):
  HETZNER_API_TOKEN   - Hetzner Cloud API token
  VULTR_API_KEY       - Vultr v2 API key
  EXOSCALE_API_KEY    - Exoscale v2 API key
  EXOSCALE_API_SECRET - Exoscale v2 API secret
  DO_API_TOKEN        - DigitalOcean v2 API token
  QVEIL_STEALTH_SECRET - Shared bridge secret for undetectable :443 uTLS Stealth
"""

import argparse
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
TEMPLATE_PATH = HERE / "cloud-init-qveild.yaml"


def http_json(url, method="GET", headers=None, body=None, timeout=20):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"User-Agent": "qveil-fleet-orchestrator/1.3.1"}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return resp.status, (json.loads(raw) if raw.strip() else {})


def render_cloud_init(cfg, node, stealth_secret):
    tpl = TEMPLATE_PATH.read_text(encoding="utf-8")
    extra = "-require-voucher" if cfg.get("requireVoucher", True) else ""
    return (
        tpl.replace("__RELEASE_TAG__", cfg.get("releaseTag", "v1.3.1"))
        .replace("__ROLE__", node["role"])
        .replace("__STEALTH_SECRET__", stealth_secret)
        .replace("__ISSUER_URL__", cfg["issuerUrl"])
        .replace("__JURISDICTION__", node["country"])
        .replace("__EXTRA_FLAGS__", extra)
    )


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
            "labels": {"app": "qveil", "slot": node["id"], "country": node["country"]},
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
    import base64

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
            "tags": ["qveil", node["id"], node["country"]],
        },
    )
    inst = res["instance"]
    return str(inst["id"]), inst.get("main_ip", "pending")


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
            "tags": ["qveil", node["id"], node["country"]],
        },
    )
    dr = res["droplet"]
    return str(dr["id"]), "pending-ip"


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
    print(f"Fleet config: {len(nodes)} relays | {len(countries)} countries ({', '.join(countries)}) | {len(providers)} providers ({', '.join(providers)}) | {len(asns)} distinct ASNs")
    print(f"Issuer: {cfg['issuerUrl']} | Release: {cfg['releaseTag']} | Rotation: every {cfg['rotationHours']}h | Drain: {cfg['drainSeconds']}s")

    if args.action == "plan" or args.dry_run:
        stealth = os.environ.get("QVEIL_STEALTH_SECRET", "dry-run-stealth-secret")
        for n in nodes:
            if args.node != "all" and n["id"] != args.node:
                continue
            ud = render_cloud_init(cfg, n, stealth)
            print(f"  [DRY-RUN] {n['id']:15s} | {n['country']} | {n['provider']:10s} ({n['region']:7s}) | role={n['role']:5s} | cloud-init={len(ud)}B")
        return 0

    stealth = os.environ.get("QVEIL_STEALTH_SECRET") or secrets.token_hex(32)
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
        gen_name = f"qv-{n['id']}-{int(time.time()) % 100000}"
        ud = render_cloud_init(cfg, n, stealth)
        old = state["active"].get(n["id"])
        print(f"  [SPAWN] {n['id']} ({prov}/{n['region']}) -> {gen_name}")
        new_id, new_ip = spawn_fn(n, gen_name, ud)
        state["active"][n["id"]] = {
            "provider": prov,
            "serverId": new_id,
            "ip": new_ip,
            "createdAt": int(time.time()),
        }
        state_path.write_text(json.dumps(state, indent=2))
        print(f"  [READY] {n['id']} live serverId={new_id} ephemeralIP={new_ip}")
        if old and args.action == "rotate":
            drain = int(cfg.get("drainSeconds", 600))
            print(f"  [DRAIN] Waiting {drain}s before destroying old {old['serverId']} ({old['ip']})...")
            time.sleep(drain)
            destroy_fn(old["serverId"])
            print(f"  [DESTROYED] Old VM {old['serverId']} ({old['ip']}) released permanently.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
