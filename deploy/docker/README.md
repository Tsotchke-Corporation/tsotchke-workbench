# Q-Veil Multi-App Docker & Self-Hosted Packaging

Single reproducible multi-arch image (`linux/amd64`, `linux/arm64`) shipping all four static Q-Veil binaries:

- `/usr/local/bin/qveild` — guard, middle, exit, overlay, client, auto, rendezvous, hidden, and mixnet node daemon
- `/usr/local/bin/qveil-ui` — headless/desktop Q-Veil VPN Web UI controller
- `/usr/local/bin/qveil-whisper` — standalone post-quantum messenger with built-in Q-Veil VPN shield
- `/usr/local/bin/qveil-mesh` — zero-exposed-port `<idHex>.qveil` mesh sidecar (`expose` / `connect`)

The runtime image is `alpine:3.21` with `ca-certificates`, `iptables`, and `iproute2`, defaulting to unprivileged UID/GID `65532:65532` (`qveil`).

## Build

From the repository root:

```bash
# Single-arch local build
docker build -f deploy/docker/Dockerfile -t qveil:1.6.8 .

# Multi-arch build for linux/amd64 + linux/arm64 hosts
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  -f deploy/docker/Dockerfile \
  -t ghcr.io/tsotchke-corporation/qveil:1.6.8 \
  --push .
```

> **Note:** Build contexts must point at the repository root so `interop/go/` is available. `qveil-whisper` requires `./cmd/qveil-whisper` to be present in `interop/go/cmd/`.

## Compose Profiles

Set `QVEIL_IMAGE=qveil:1.6.8` if running a locally built image instead of the registry tag.

### 1. Whisper Messenger (`--profile whisper`)

Runs `qveil-whisper` bound to host loopback `http://127.0.0.1:9098` with an encrypted persistent volume at `/data` and a healthcheck against `/api/whisper/health`:

```bash
docker compose -f deploy/docker/docker-compose.yml --profile whisper up -d
```

### 2. Zero-Port Mesh Sidecar (`--profile mesh-sidecar`)

Exposes any local service or sibling container as an uncensorable `<64-hex>.qveil` endpoint with zero host ports published:

```bash
QVEIL_RENDEZVOUS=relay.example.net:9103 \
QVEIL_MESH_BACKEND=127.0.0.1:11434 \
QVEIL_MESH_NAME=ollama-mesh \
  docker compose -f deploy/docker/docker-compose.yml --profile mesh-sidecar up -d
```

Check the assigned `.qveil` address in logs:

```bash
docker compose -f deploy/docker/docker-compose.yml logs -f qveil-mesh-sidecar
```

Drop-in `network_mode: "service:<app>"` examples (add directly to your app's Compose file):

| Service | `network_mode` | `QVEIL_MESH_BACKEND` |
| --- | --- | --- |
| Ollama | `service:ollama` | `127.0.0.1:11434` |
| Selene | `service:selene` | `127.0.0.1:8000` |
| IRC | `service:irc` | `127.0.0.1:6667` |
| Gitea | `service:gitea` | `127.0.0.1:3000` |
| Postgres | `service:postgres` | `127.0.0.1:5432` |

To restrict access to specific peers, pass `-allow <idHex1,idHex2>`. To reach the rendezvous relay through Q-Veil itself (onion rendezvous mode), pass `-socks 127.0.0.1:1080`.

On a client node, dial the exposed service onto a strictly loopback-only port:

```bash
docker run --rm --network host qveil:1.6.8 \
  /usr/local/bin/qveil-mesh connect \
  -rendezvous relay.example.net:9103 \
  -target <idHex>.qveil \
  -listen 127.0.0.1:11434
```

### 3. Headless Q-Veil VPN (`--profile vpn`)

Starts `qveil-ui` on `http://127.0.0.1:9099` with loopback port mappings for SOCKS5 (`127.0.0.1:1080`) and encrypted DNS-over-Q-Veil (`127.0.0.1:5353/udp`), persisting the encrypted voucher wallet under `vpn-data:/data/wallet`:

```bash
docker compose -f deploy/docker/docker-compose.yml --profile vpn up -d
```

When connecting via the UI inside Docker, set the SOCKS5 bind address to `0.0.0.0:1080` so Docker can forward host loopback `127.0.0.1:1080` into the container. For L3 TUN / `iptables` kill-switch enforcement inside the container, override with `user: "0:0"`, `cap_add: ["NET_ADMIN"]`, and `devices: ["/dev/net/tun:/dev/net/tun"]`.

### 4. RAM-Only Relay (`--profile relay`)

Starts `qveild` on a read-only root filesystem with `/run/qveil` mounted on a 32 MiB `tmpfs`, `cap_drop: [ALL]`, and `logging: { driver: "none" }`:

```bash
QVEIL_RELAY_MODE=guard QVEIL_RELAY_PORT=9101 \
  docker compose -f deploy/docker/docker-compose.yml --profile relay up -d
```

Supported `QVEIL_RELAY_MODE` values: `guard`, `middle`, `exit`, `rendezvous`, `mix`. Both TCP and UDP (QUIC) are exposed on `QVEIL_RELAY_PORT`.

## Debian/Ubuntu Native Whisper Package

Build `dist/qveil-release/qveil-whisper_<version>_<arch>.deb` (works on Ubuntu CI via `dpkg-deb` and on macOS via the portable `ar` + `tar` fallback):

```bash
./apps/desktop/linux/build-whisper-deb.sh 1.6.8 amd64
```

Install and enable the bundled `systemd --user` service:

```bash
sudo dpkg -i dist/qveil-release/qveil-whisper_1.6.8_amd64.deb
systemctl --user daemon-reload
systemctl --user enable --now qveil-whisper.service
```

The package installs:

- `/usr/local/bin/qveil-whisper`
- `/usr/bin/qveil-whisper-desktop` (and optional native `/usr/bin/qveil-whisper-gtk`)
- `/usr/share/applications/qveil-whisper.desktop`
- `/usr/share/icons/hicolor/256x256/apps/qveil-whisper.png` (plus `/usr/share/pixmaps/qveil-whisper.png`)
- `/usr/lib/systemd/user/qveil-whisper.service`
