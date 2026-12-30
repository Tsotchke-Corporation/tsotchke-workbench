# Q-Veil Multi-App Docker & Self-Hosted Packaging

Single reproducible multi-arch container image (linux/amd64 and linux/arm64, built by `deploy/docker/Dockerfile`) shipping all four static Q-Veil binaries:

- **qveild** (`interop/go/cmd/qveild/main.go`) — guard, middle, exit, overlay, client, auto, rendezvous, hidden, and mixnet node daemon
- **qveil-ui** (`interop/go/cmd/qveil-ui/main.go`) — headless/desktop Q-Veil VPN Web UI controller
- **qveil-whisper** (`interop/go/cmd/qveil-whisper/main.go`) — standalone post-quantum messenger with built-in Q-Veil VPN shield
- **qveil-mesh** (`interop/go/cmd/qveil-mesh/main.go`) — zero-exposed-port mesh sidecar (expose / connect)

The runtime base stage in `deploy/docker/Dockerfile` uses Alpine 3.21 with CA certificates, netfilter/iptables, and iproute2, defaulting to unprivileged UID/GID 65532:65532.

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

> **Note:** Build contexts must point at the repository root so `interop/go/go.mod` and `interop/go/cmd/qveil-whisper/main.go` are available to `deploy/docker/Dockerfile`.

## Compose Profiles

Profiles are configured in `deploy/docker/docker-compose.yml`; set `QVEIL_IMAGE=qveil:1.6.8` if running a locally built image instead of the registry tag.

### 1. Whisper Messenger (`--profile whisper`)

Defined in `deploy/docker/docker-compose.yml`, this profile runs the Whisper daemon (`interop/go/cmd/qveil-whisper/main.go`) bound to host loopback [http://127.0.0.1:9098](http://127.0.0.1:9098) with an encrypted persistent volume at the container data directory and a healthcheck against the Whisper health endpoint:

```bash
docker compose -f deploy/docker/docker-compose.yml --profile whisper up -d
```

### 2. Zero-Port Mesh Sidecar (`--profile mesh-sidecar`)

Defined in `deploy/docker/docker-compose.yml` using `interop/go/cmd/qveil-mesh/main.go`, this profile exposes any local service or sibling container as an uncensorable 64-hex .qveil hidden-service endpoint with zero host ports published:

```bash
QVEIL_RENDEZVOUS=relay.example.net:9103 \
QVEIL_MESH_BACKEND=127.0.0.1:11434 \
QVEIL_MESH_NAME=ollama-mesh \
  docker compose -f deploy/docker/docker-compose.yml --profile mesh-sidecar up -d
```

Inspect the assigned hidden-service address in container logs:

```bash
docker compose -f deploy/docker/docker-compose.yml logs -f qveil-mesh-sidecar
```

Drop-in shared network namespace examples (see `deploy/docker/docker-compose.yml`):

| Service | `network_mode` | `QVEIL_MESH_BACKEND` |
| --- | --- | --- |
| Ollama | `service:ollama` | `127.0.0.1:11434` |
| Selene | `service:selene` | `127.0.0.1:8000` |
| IRC | `service:irc` | `127.0.0.1:6667` |
| Gitea | `service:gitea` | `127.0.0.1:3000` |
| Postgres | `service:postgres` | `127.0.0.1:5432` |

In `interop/go/cmd/qveil-mesh/main.go` and `deploy/docker/docker-compose.yml`, pass `-allow <idHex1,idHex2>` to restrict access to specific peers, and pass `-socks 127.0.0.1:1080` to reach the rendezvous relay through Q-Veil itself (onion rendezvous mode).

On a client node, dial the exposed service onto a strictly loopback-only port:

```bash
docker run --rm --network host qveil:1.6.8 \
  /usr/local/bin/qveil-mesh connect \
  -rendezvous relay.example.net:9103 \
  -target <idHex>.qveil \
  -listen 127.0.0.1:11434
```

### 3. Headless Q-Veil VPN (`--profile vpn`)

Defined in `deploy/docker/docker-compose.yml`, this profile starts the VPN controller (`interop/go/cmd/qveil-ui/main.go`) on [http://127.0.0.1:9099](http://127.0.0.1:9099) with loopback port mappings for SOCKS5 (port 1080) and encrypted DNS-over-Q-Veil (port 5353/udp), persisting the encrypted voucher wallet under the data volume:

```bash
docker compose -f deploy/docker/docker-compose.yml --profile vpn up -d
```

When connecting via the UI inside Docker (`deploy/docker/docker-compose.yml`), set the SOCKS5 bind address to 0.0.0.0:1080 so Docker can forward host loopback 127.0.0.1:1080 into the container. For container-level L3 TUN / iptables kill-switch enforcement (documented in `deploy/docker/Dockerfile` and `deploy/docker/docker-compose.yml`), override with `user: "0:0"`, `cap_add: ["NET_ADMIN"]`, and `devices: ["/dev/net/tun:/dev/net/tun"]`.

### 4. RAM-Only Relay (`--profile relay`)

Defined in `deploy/docker/docker-compose.yml`, this profile starts `interop/go/cmd/qveild/main.go` on a read-only root filesystem with a 32 MiB volatile tmpfs mount for descriptor output, all Linux capabilities dropped (`cap_drop: [ALL]`), and container logging disabled (`logging: { driver: "none" }`):

```bash
QVEIL_RELAY_MODE=guard QVEIL_RELAY_PORT=9101 \
  docker compose -f deploy/docker/docker-compose.yml --profile relay up -d
```

Supported relay mode values in `deploy/docker/docker-compose.yml` and `interop/go/cmd/qveild/main.go` are guard, middle, exit, rendezvous, and mix; both TCP and UDP (QUIC) are exposed on the configured relay port.

## Debian/Ubuntu Native Whisper Package

Build the Debian package using `apps/desktop/linux/build-whisper-deb.sh` (works on Ubuntu CI via dpkg-deb and on macOS via the portable ar + `tar` fallback):

```bash
./apps/desktop/linux/build-whisper-deb.sh 1.6.8 amd64
```

Install the generated package and enable the bundled systemd user service created by `apps/desktop/linux/build-whisper-deb.sh`:

```bash
sudo dpkg -i dist/qveil-release/qveil-whisper_1.6.8_amd64.deb
systemctl --user daemon-reload
systemctl --user enable --now qveil-whisper.service
```

The package built by `apps/desktop/linux/build-whisper-deb.sh` installs the Whisper daemon (`interop/go/cmd/qveil-whisper/main.go`), desktop launcher (`apps/desktop/linux/qveil-whisper-desktop.sh` and optional native GTK3/WebKit2GTK wrapper `apps/desktop/linux/qveil-whisper-gtk.c`), desktop entry (`apps/desktop/linux/qveil-whisper.desktop`), application PNG icons, and the systemd user unit.
