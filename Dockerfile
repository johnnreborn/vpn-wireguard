# syntax=docker/dockerfile:1

# ---- build stage ------------------------------------------------------------
# wireguard-go (installed below) requires Go >= 1.23.1.
FROM golang:1.24-bookworm AS build
WORKDIR /src

# Download dependencies first for better layer caching.
COPY go.mod go.sum ./
RUN go mod download

# Build the proxy.
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/vpnproxy ./cmd/proxy

# Pure-Go userspace WireGuard implementation (no kernel module required).
# Pinned: with @latest, a future release that requires a newer Go than this build
# image (GOTOOLCHAIN=local) would break the build, and ./run.sh with it. Bump on purpose.
ARG WIREGUARD_GO_VERSION=v0.0.0-20261024220952-b3bc704ef0ee
RUN GOBIN=/out go install golang.zx2c4.com/wireguard@${WIREGUARD_GO_VERSION} \
 && mv /out/wireguard /out/wireguard-go

# ---- runtime stage ----------------------------------------------------------
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      wireguard-tools iptables iproute2 procps ca-certificates iputils-ping qrencode \
 && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/vpnproxy      /usr/local/bin/vpnproxy
COPY --from=build /out/wireguard-go  /usr/local/bin/wireguard-go
COPY docker/entrypoint.sh            /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
