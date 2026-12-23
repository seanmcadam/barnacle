# syntax=docker/dockerfile:1

# Barnacle image.
#
# The build stage follows the machine running BuildKit (BUILDPLATFORM) and
# cross-compiles a static binary for the image architecture (TARGETARCH).
# The runtime stage stays on the target platform. Pinning the runtime FROM
# to $BUILDPLATFORM would publish the builder's architecture for every image.

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS build

RUN apk add --no-cache binutils

WORKDIR /src

ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=local

ARG TARGETARCH
ARG TARGETOS
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

COPY go.mod go.sum ./
COPY cmd/ cmd/
COPY internal/ internal/

RUN test -n "$TARGETOS" && test -n "$TARGETARCH" \
 && CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build \
      -buildvcs=false -trimpath \
      -ldflags "-s -w -X github.com/seanmcadam/barnacle/internal/version.Version=${VERSION} -X github.com/seanmcadam/barnacle/internal/version.Commit=${COMMIT} -X github.com/seanmcadam/barnacle/internal/version.Date=${DATE}" \
      -o /out/barnacle ./cmd/barnacle \
 && readelf -l /out/barnacle > /tmp/elf.txt \
 && if grep -q INTERP /tmp/elf.txt; then \
      echo "barnacle is dynamically linked" >&2; \
      cat /tmp/elf.txt >&2; \
      exit 1; \
    fi

FROM alpine:3.25

# fping is the ping collector. The binary stays static; fping is the
# package the runtime image adds so the collector can send ICMP.
# File capabilities let the non-root process bind 162/514 and let fping
# send ICMP when Compose adds NET_BIND_SERVICE and NET_RAW.
RUN apk add --no-cache fping libcap-utils \
 && command -v fping \
 && addgroup -g 10001 -S barnacle \
 && adduser -u 10001 -S -G barnacle -H -D barnacle \
 && mkdir -p /config /configs /data \
 && chown barnacle:barnacle /config /configs /data \
 && chmod 0700 /config /configs /data

LABEL org.opencontainers.image.title="barnacle" \
      org.opencontainers.image.description="Lightweight monitoring system" \
      org.opencontainers.image.source="https://github.com/seanmcadam/barnacle" \
      org.opencontainers.image.url="https://github.com/seanmcadam/barnacle" \
      org.opencontainers.image.licenses="GPL-2.0-only"

COPY --from=build /out/barnacle /usr/local/bin/barnacle
COPY LICENSE /usr/share/licenses/barnacle/LICENSE

RUN setcap cap_net_bind_service=+ep /usr/local/bin/barnacle \
 && setcap cap_net_raw=+ep "$(command -v fping)" \
 && apk del libcap-utils

USER barnacle
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/barnacle"]
