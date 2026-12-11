# syntax=docker/dockerfile:1

# Barnacle placeholder image.
#
# Builds and runs today on linux/amd64 and linux/arm64. The runtime stage
# below is a tiny multi-arch Alpine image plus a heartbeat script. Replace
# that script with a real binary once the implementation language is chosen
# (docs/adr/0001-choose-implementation-language.md).
#
# Cross-compile in a builder stage that follows the machine running BuildKit,
# then copy the artifact into the runtime stage. BuildKit sets BUILDPLATFORM
# to the builder and TARGETARCH / TARGETOS to the image being produced
# (amd64 or arm64, linux). Sketch, left commented so this file still builds:
#
#   FROM --platform=$BUILDPLATFORM alpine:3.25 AS build
#   ARG TARGETARCH
#   ARG TARGETOS
#   WORKDIR /src
#   COPY . .
#   # Go:
#   #   CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -o /out/barnacle .
#   # Rust: map TARGETARCH to a musl triple, then cargo build --release --target.
#   #   amd64 -> x86_64-unknown-linux-musl
#   #   arm64 -> aarch64-unknown-linux-musl
#   # C and C++: map TARGETARCH to a cross-compiler triple.
#   #   amd64 -> x86_64-linux-gnu
#   #   arm64 -> aarch64-linux-gnu
#   RUN mkdir -p /out
#
#   # Runtime stage (the active FROM below). Copy the binary in with:
#   #   COPY --from=build /out/barnacle /usr/local/bin/barnacle
#   #   ENTRYPOINT ["/usr/local/bin/barnacle"]
#
# Keep the runtime FROM on the target platform. Pinning it to
# $BUILDPLATFORM would publish the builder's architecture for every image.

FROM alpine:3.25

# Automatic BuildKit args, re-declared so this stage can read them.
# TARGETARCH is the architecture of this image (amd64 or arm64).
ARG TARGETARCH
ARG TARGETOS

LABEL org.opencontainers.image.title="barnacle" \
      org.opencontainers.image.description="Lightweight monitoring system (placeholder image)" \
      org.opencontainers.image.source="https://github.com/seanmcadam/barnacle" \
      org.opencontainers.image.url="https://github.com/seanmcadam/barnacle" \
      org.opencontainers.image.licenses="GPL-2.0-only"

ENV BARNACLE_TARGETARCH=${TARGETARCH} \
    BARNACLE_TARGETOS=${TARGETOS}

# COPY --chmod is applied by BuildKit, so the image does not need a
# target-arch RUN (and does not need QEMU) just to mark the script executable.
COPY --chmod=755 docker/entrypoint.sh /usr/local/bin/barnacle-entrypoint
COPY LICENSE /usr/share/licenses/barnacle/LICENSE

ENTRYPOINT ["/usr/local/bin/barnacle-entrypoint"]
