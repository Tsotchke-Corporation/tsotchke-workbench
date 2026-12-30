# syntax=docker/dockerfile:1
# Multi-stage reproducible multi-arch build for the full Q-Veil suite:
#   - /usr/local/bin/qveild        (guard/middle/exit/overlay/client/auto/rendezvous/hidden/mix)
#   - /usr/local/bin/qveil-ui      (Q-Veil VPN desktop/headless Web UI controller)
#   - /usr/local/bin/qveil-whisper (Q-Veil Whisper PQ messenger + built-in VPN shield)
#   - /usr/local/bin/qveil-mesh    (uncensorable <idHex>.qveil mesh expose/connect sidecar)
#
# Build from the repository root:
#   docker build -f deploy/docker/Dockerfile -t qveil:1.6.8 .
#   docker buildx build --platform linux/amd64,linux/arm64 \
#     -f deploy/docker/Dockerfile -t ghcr.io/tsotchke-corporation/qveil:1.6.8 --push .

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=1.6.8

WORKDIR /src

COPY interop/go/go.mod interop/go/go.sum ./
RUN go mod download

COPY interop/go/ ./

RUN set -eu; \
    GOOS_VAL="${TARGETOS:-linux}"; \
    GOARCH_VAL="${TARGETARCH:-$(go env GOARCH)}"; \
    mkdir -p /out; \
    for bin in qveild qveil-ui qveil-whisper qveil-mesh; do \
      echo "==> Building ${bin} (${GOOS_VAL}/${GOARCH_VAL}, v${VERSION})..."; \
      CGO_ENABLED=0 GOOS="${GOOS_VAL}" GOARCH="${GOARCH_VAL}" \
        go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" \
        -o "/out/${bin}" "./cmd/${bin}"; \
    done

FROM alpine:3.21

ARG VERSION=1.6.8

LABEL org.opencontainers.image.title="Q-Veil Post-Quantum Suite" \
      org.opencontainers.image.description="Static multi-arch qveild, qveil-ui, qveil-whisper, and qveil-mesh binaries" \
      org.opencontainers.image.vendor="Tsotchke Corporation" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/Tsotchke-Corporation/tsotchke-workbench"

RUN apk add --no-cache ca-certificates iptables iproute2 \
    && addgroup -S -g 65532 qveil \
    && adduser -S -D -H -u 65532 -G qveil -s /sbin/nologin qveil \
    && mkdir -p /data /run/qveil \
    && chown -R 65532:65532 /data /run/qveil

COPY --from=builder /out/qveild /usr/local/bin/qveild
COPY --from=builder /out/qveil-ui /usr/local/bin/qveil-ui
COPY --from=builder /out/qveil-whisper /usr/local/bin/qveil-whisper
COPY --from=builder /out/qveil-mesh /usr/local/bin/qveil-mesh

VOLUME ["/data"]

# Defaults to unprivileged non-root execution (UID/GID 65532).
# L3 TUN / iptables / kill-switch modes can override with --user 0:0 --cap-add NET_ADMIN --device /dev/net/tun.
USER 65532:65532

ENTRYPOINT ["/usr/local/bin/qveild"]
CMD ["-mode", "client", "-listen", "0.0.0.0:1080"]
