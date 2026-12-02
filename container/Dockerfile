# conflux in a container: ghcr.io/veil-net/conflux.
#
# The image holds a released conflux and nothing built here. The build context is a directory
# of release assets -- conflux-linux-amd64 and conflux-linux-arm64, as release.yml publishes
# them and image.yml downloads and verifies them, or as `make dist` leaves them in dist/ for
# CI's container test -- and each platform takes its own. The anchor pair is the one embedded
# in that binary, byte for byte; no source of anchor's or conflux's is in the image.
#
# What it is for is an ephemeral anchor (docs/ephemeral.md): one run in the foreground, the
# credential in memory alone, nothing written and nothing registered, gone when the container
# stops. docs/container.md has the run lines and what each mode needs from the host.
#
# Debian, as conflux's own container tests are, for what conflux reaches for at run time:
# `useradd` and `getent`, to run anchord as an account of its own (conflux-ephemeral) rather
# than as root; ca-certificates, for the API's TLS; and nftables, for a node that forwards for
# a subnet or an exit. Pinned by digest, and moved by the maintenance pass.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates nftables \
    && rm -rf /var/lib/apt/lists/*

# Set by BuildKit for each platform it builds: amd64 or arm64.
ARG TARGETARCH
COPY --chmod=0755 conflux-linux-${TARGETARCH} /usr/local/bin/conflux

LABEL org.opencontainers.image.title="conflux" \
      org.opencontainers.image.description="Put a container on a VeilNet overlay: an ephemeral anchor, its credential in memory alone." \
      org.opencontainers.image.source="https://github.com/veil-net/conflux" \
      org.opencontainers.image.url="https://github.com/veil-net/conflux/blob/HEAD/docs/container.md" \
      org.opencontainers.image.vendor="VeilNet" \
      org.opencontainers.image.licenses="CC-BY-NC-SA-4.0"

# SIGTERM, Docker's default, is what an ephemeral run ends on cleanly: anchord closes its
# anchor and takes its interface down, and nothing of the run remains.
ENTRYPOINT ["conflux"]
CMD ["help"]
