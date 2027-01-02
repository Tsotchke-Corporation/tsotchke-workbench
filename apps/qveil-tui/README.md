# qveil-tui

Terminal client for **Q-Veil Post-Quantum IRC (`qveil-ircd`)** and the local **Q-Veil VPN control API (`qveil-ui`)**, built for [`Tsotchke-Corporation/exotui`](https://github.com/Tsotchke-Corporation/exotui) (`Exotui 0.12.0` / `Exomux`) with a built-in ANSI terminal fallback.

## Features

- Connects strictly to loopback `qveil-ircd` (`127.0.0.1:6667` by default, fail-closed on non-loopback hosts).
- RFC 1459 / IRCv3 message parser with `[PQ]` lock badges, `[!PQ!]` tamper/replay security warnings, and `#whisper/` channel tags.
- Local `/qveil` command translation (`encrypt`, `rotate`, `decrypt-off`, `status`, `drop`) routed to `PRIVMSG QVEIL` so secrets never leave the host.
- Loopback `qveil-ui` control plane client (`X-QVeil-Token` CSRF authenticated) for live status, 2-hop / 3-hop onion toggle, custom BYO relay profiles, SPQR rekey, and `.qveil` virtual DNS inspection (`10.88.64.0/18`).

## Prerequisites

1. Start `qveil-ircd` (loopback-only bouncer):
   ```bash
   cd interop/go
   go run ./cmd/qveil-ircd \
     -listen 127.0.0.1:6667 \
     -upstream irc.libera.chat:6697 \
     -socks 127.0.0.1:1080
   ```
   For a native `.qveil` hidden IRCd:
   ```bash
   go run ./cmd/qveil-ircd \
     -listen 127.0.0.1:6667 \
     -upstream <64-hex>.qveil \
     -rendezvous <rendezvous-host:port>
   ```

2. (Optional) Start `qveil-ui` on `127.0.0.1:8787` and export `QVEIL_AUTH_TOKEN`.

## Running

### Deno / ExoTui 0.12.0 / Exomux

```bash
cd apps/qveil-tui
deno task start
# Or inside ExoTui / Exomux:
deno task exomux
# Non-interactive single-frame snapshot:
deno task snapshot
```

### Node 24+ (native TypeScript execution)

```bash
node apps/qveil-tui/main.ts --irc 127.0.0.1:6667 --api http://127.0.0.1:8787 --nick alice
node apps/qveil-tui/main.ts --snapshot
```

## Slash Commands

| Command | Action |
| --- | --- |
| `/join #channel` | Join clearnet, `.qveil`, or `#whisper/<room>` channel |
| `/qveil encrypt #ch <pin>` | Enable AES-256-GCM + HKDF-SHA3-256 `+QV1` E2EE on `#ch` |
| `/qveil rotate #ch` | Forward-ratchet channel epoch key and broadcast notice |
| `/qveil decrypt-off #ch` | Disable E2EE on `#ch` and wipe key from RAM |
| `/qveil status` | List encrypted channels and epochs |
| `/qveil drop <target>` | Generate a Q-Veil 50 GB PQ File Drop notice link |
| `/3hop` | Toggle 2-hop / 3-hop onion routing mode |
| `/rekey` | Trigger live SPQR PQ session rekey via `qveil-ui` |
| `/vdns` | Toggle `.qveil` Virtual DNS (`10.88.64.0/18`) table view |
| `/byo` | Toggle custom BYO server profile view |
| `/quit` | Disconnect and exit |

## Testing

```bash
# Node 24+
node --test apps/qveil-tui/test_tui.ts

# Deno 2+
cd apps/qveil-tui && deno task test
```
