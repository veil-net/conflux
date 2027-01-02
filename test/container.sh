#!/usr/bin/env bash
# The published image (container/Dockerfile), run as docs/container.md says to run it.
#
# Five checks — the first comparing `version` offline against `$DIST`, and the other four against
# the live API in random taints of their own, as integration.sh enrols: that the image reports the
# version `make dist` built; that `proxy --ephemeral`,
# `seed --ephemeral` and `datanode --ephemeral` come up as an ordinary user with every
# capability dropped and a read-only root; and that `up --ephemeral` comes up with a TUN given
# CAP_NET_ADMIN and /dev/net/tun alone — and that each, stopped as Docker stops a container,
# ends cleanly and says nothing of it remains.
#
# The API is $VEILNET_API, and production's when that is unset: the one whose tree the
# embedded anchord is pinned to (docs/testing.md, "The genesis node"). CONTAINER_ARGS is put on
# every `docker run`, for a host that needs something of its own there: a TLS-inspecting
# proxy's CA, say (-v CA:/ca.crt:ro -e SSL_CERT_FILE=/ca.crt).
set -euo pipefail

IMAGE=${IMAGE:-conflux-container-test}
DIST=${DIST:-dist}
API=${VEILNET_API:-https://api.veilnet.com.au}
read -r -a EXTRA <<< "${CONTAINER_ARGS:-}"

say() { printf '\n== %s\n' "$*"; }
taint() { echo "cfx-ci-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n')"; }
logs() { docker logs "$1" 2>&1 | grep -v '^  anchord: time=' || true; }

NAMES=(conflux-container-proxy conflux-container-tun conflux-container-seed conflux-container-datanode)
cleanup() { docker rm -f "${NAMES[@]}" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

# up waits for a run to say it is up and running in the foreground, and fails, with its log,
# if it ends or never says so.
up() {
  local name=$1
  for _ in $(seq 60); do
    if grep -q '^Running in the foreground' <<<"$(logs "$name")"; then
      return 0
    fi
    if [ "$(docker inspect -f '{{.State.Running}}' "$name")" != true ]; then
      break
    fi
    sleep 1
  done
  echo "$name: the ephemeral run did not come up" >&2
  logs "$name" >&2
  return 1
}

# stopped stops a run as Docker stops a container, with SIGTERM, and holds it to a clean end:
# exit 0, anchord saying it shut down, its last word that nothing of it remains, and no
# warning anywhere in the run: conflux reports a root it could not remove as a warning, a
# `conflux: ` line, and still says it stopped.
stopped() {
  local name=$1 code all
  docker stop --time 30 "$name" >/dev/null
  code=$(docker inspect -f '{{.State.ExitCode}}' "$name")
  all=$(docker logs "$name" 2>&1)
  local why=''
  if [ "$code" != 0 ]; then
    why="it exited $code"
  elif ! grep -q 'msg="shutting down"' <<< "$all"; then
    why='anchord never said it was shutting down'
  elif ! grep -q '^Stopped. Nothing of the run remains' <<< "$all"; then
    why='it never said nothing of it remains'
  elif grep -q '^conflux: ' <<< "$all"; then
    why='conflux warned'
  fi
  if [ -n "$why" ]; then
    echo "$name: did not stop cleanly: $why" >&2
    echo "$all" >&2
    return 1
  fi
}

say "the image carries the build"
arch=$(docker version --format '{{.Server.Arch}}')
want=$("$DIST/conflux-linux-$arch" version | sed -n 1p)
got=$(docker run --rm ${EXTRA[@]+"${EXTRA[@]}"} "$IMAGE" version | sed -n 1p)
echo "  $got"
[ "$got" = "$want" ] || { echo "the image runs $got, and $DIST holds $want" >&2; exit 1; }

say "proxy --ephemeral: an ordinary user, no capabilities, a read-only root"
T=$(taint)
docker run -d --name conflux-container-proxy ${EXTRA[@]+"${EXTRA[@]}"} \
  --user 65534:65534 --cap-drop ALL --read-only --tmpfs /tmp \
  "$IMAGE" proxy --ephemeral --api "$API" --taint "$T" \
  "8080=127.0.0.1:3000;allow-taint=$T;proxy-v2" "5353/udp=127.0.0.1:5353" >/dev/null
up conflux-container-proxy
status=$(docker exec conflux-container-proxy conflux status)
echo "$status"
grep -q 'proxy 8080/tcp' <<< "$status" || { echo "the proxy run serves no 8080/tcp" >&2; exit 1; }
grep -q 'proxy 5353/udp' <<< "$status" || { echo "the proxy run serves no 5353/udp" >&2; exit 1; }
stopped conflux-container-proxy

say "seed --ephemeral: an ordinary user, no capabilities, a read-only root"
docker run -d --name conflux-container-seed ${EXTRA[@]+"${EXTRA[@]}"} \
  --user 65534:65534 --cap-drop ALL --read-only --tmpfs /tmp \
  "$IMAGE" seed --ephemeral --port 4712 --api "$API" --taint "$(taint)" >/dev/null
up conflux-container-seed
seed_status=$(docker exec conflux-container-seed conflux status)
echo "$seed_status"
grep -qE '^  running +from ' <<< "$seed_status" || { echo "the seed run is not reported running" >&2; exit 1; }
grep -qE -- '--peers anchor.*@HOST:4712' <<< "$(logs conflux-container-seed)" \
  || { echo "the seed run did not print its --peers entry" >&2; logs conflux-container-seed >&2; exit 1; }
stopped conflux-container-seed

say "datanode --ephemeral: an ordinary user, no capabilities, a read-only root"
docker run -d --name conflux-container-datanode ${EXTRA[@]+"${EXTRA[@]}"} \
  --user 65534:65534 --cap-drop ALL --read-only --tmpfs /tmp \
  "$IMAGE" datanode --ephemeral --data-zone ci --api "$API" --taint "$(taint)" >/dev/null
up conflux-container-datanode
dn_status=$(docker exec conflux-container-datanode conflux status)
echo "$dn_status"
grep -qE '^  datanode +running' <<< "$dn_status" || { echo "the datanode run is not reported running" >&2; exit 1; }
stopped conflux-container-datanode

say "up --ephemeral: a TUN, with CAP_NET_ADMIN and /dev/net/tun alone"
docker run -d --name conflux-container-tun ${EXTRA[@]+"${EXTRA[@]}"} \
  --cap-drop ALL --cap-add NET_ADMIN --device /dev/net/tun \
  "$IMAGE" up --ephemeral --api "$API" --taint "$(taint)" --ipv4 10.128.0.9/24 >/dev/null
up conflux-container-tun
iface=$(logs conflux-container-tun | awk '$1 == "interface" { print $2 }')
[ -n "$iface" ] || { echo "the TUN run named no interface" >&2; logs conflux-container-tun >&2; exit 1; }
docker exec conflux-container-tun test -d "/sys/class/net/$iface"
echo "  $iface exists in the container"
stopped conflux-container-tun

say "the image runs as published"
