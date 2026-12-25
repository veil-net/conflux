#!/usr/bin/env bash
# Two conflux nodes with --network none communicating solely over a shared PTY
# uplink bridged by socat over a Unix domain socket, then surviving a link drop
# and automatic watcher reopen.
#
# Enrols twice against $VEILNET_API (from the host, since both containers have
# no network) in a random taint of its own.
set -euo pipefail

IMAGE=${IMAGE:-conflux-systemd-test}
TAINT="cfx-up-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
API=${VEILNET_API:-https://api.veilnet.com.au}

say() { printf '\n== %s\n' "$*"; }

UDIR=""
reap() {
  docker rm -f cfx-u1 cfx-u2 >/dev/null 2>&1 || true
  if [ -n "$UDIR" ] && [ -d "$UDIR" ]; then
    rm -rf "$UDIR" >/dev/null 2>&1 || true
  fi
}
reap
trap reap EXIT

UDIR=$(mktemp -d)
chmod 755 "$UDIR"

boot_isolated() {
  local name=$1
  docker run -d --name "$name" --network none --privileged --cgroupns=host \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw --device /dev/net/tun \
    -v "$UDIR:/cfx-uplink" "$IMAGE" >/dev/null
  for _ in $(seq 40); do
    [ "$(docker exec "$name" systemctl is-system-running 2>/dev/null)" = running ] && return 0
    sleep 1
  done
  echo "$name: systemd did not come up" >&2
  return 1
}

fetch_alpha() {
  local m
  m=$(curl -fsS -X POST -H 'Accept: application/json' -H 'Content-Type: application/json' \
    -d "{\"taints\":[\"$TAINT\"]}" --max-time 30 "$API/ghosts/alpha" |
    sed -n 's/^{"credentials":"\([A-Za-z0-9+/=]*\)"}$/\1/p')
  [ -n "$m" ] || { echo "POST /ghosts/alpha did not answer with {\"credentials\": ...}" >&2; exit 1; }
  printf '%s' "$m"
}

start_socat_listen() {
  docker exec cfx-u1 sh -c 'rm -f /dev/ttyUPLINK /cfx-uplink/wire.sock; setsid socat PTY,raw,echo=0,mode=0666,link=/dev/ttyUPLINK UNIX-LISTEN:/cfx-uplink/wire.sock,mode=0666 >/tmp/socat.log 2>&1 </dev/null & echo $! > /tmp/socat.pid'
  for _ in $(seq 20); do
    if docker exec cfx-u1 sh -c 'test -S /cfx-uplink/wire.sock && test -e /dev/ttyUPLINK'; then
      return 0
    fi
    sleep 0.25
  done
  echo "cfx-u1: socat PTY listener did not come up" >&2
  docker exec cfx-u1 cat /tmp/socat.log >&2 || true
  return 1
}

start_socat_connect() {
  docker exec cfx-u2 sh -c 'rm -f /dev/ttyUPLINK; setsid socat PTY,raw,echo=0,mode=0666,link=/dev/ttyUPLINK UNIX-CONNECT:/cfx-uplink/wire.sock >/tmp/socat.log 2>&1 </dev/null & echo $! > /tmp/socat.pid'
  for _ in $(seq 20); do
    if docker exec cfx-u2 sh -c 'test -e /dev/ttyUPLINK && kill -0 "$(cat /tmp/socat.pid)"'; then
      return 0
    fi
    sleep 0.25
  done
  echo "cfx-u2: socat PTY connector did not come up" >&2
  docker exec cfx-u2 cat /tmp/socat.log >&2 || true
  return 1
}

kill_socat() {
  local node=$1
  docker exec "$node" sh -c 'if [ -f /tmp/socat.pid ]; then pid=$(cat /tmp/socat.pid); kill "$pid" 2>/dev/null || true; for _ in $(seq 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done; rm -f /tmp/socat.pid; fi; rm -f /dev/ttyUPLINK' >/dev/null 2>&1 || true
}

wait_ping_both() {
  local label=$1
  SECONDS=0
  while [ "$SECONDS" -lt 60 ]; do
    if docker exec cfx-u1 ping -c2 -W2 10.128.10.2 >/dev/null 2>&1 &&
      docker exec cfx-u2 ping -c2 -W2 10.128.10.1 >/dev/null 2>&1; then
      echo "  $label: reachable both ways after ${SECONDS}s"
      return 0
    fi
    sleep 1
  done
  echo "$label: nodes did not reach each other over PTY uplink within 60s" >&2
  docker exec cfx-u1 conflux status >&2 || true
  docker exec cfx-u2 conflux status >&2 || true
  docker exec cfx-u1 journalctl -u conflux --no-pager -n 40 >&2 || true
  docker exec cfx-u2 journalctl -u conflux --no-pager -n 40 >&2 || true
  return 1
}

say "taint for this run: $TAINT, enrolling at $API"
m1=$(fetch_alpha)
m2=$(fetch_alpha)

say "boot two --network none nodes sharing a Unix socket for the PTY uplink"
boot_isolated cfx-u1
boot_isolated cfx-u2
start_socat_listen
start_socat_connect

say "enrol and start both nodes on /dev/ttyUPLINK:115200"
printf '%s' "$m1" | docker exec -i cfx-u1 conflux enrol --api "$API" --manifest -
printf '%s' "$m2" | docker exec -i cfx-u2 conflux enrol --api "$API" --manifest -
unset m1 m2

docker exec cfx-u1 conflux up --uplink /dev/ttyUPLINK:115200 --taint "$TAINT" --ipv4 10.128.10.1/24
docker exec cfx-u2 conflux up --uplink /dev/ttyUPLINK:115200 --taint "$TAINT" --ipv4 10.128.10.2/24

for node in cfx-u1 cfx-u2; do
  st=$(docker exec "$node" conflux status)
  grep -qF '/dev/ttyUPLINK:115200' <<<"$st" \
    || { printf '%s\n' "$st" >&2; echo "$node status does not mention /dev/ttyUPLINK:115200" >&2; exit 1; }
done

say "verify initial bidirectional overlay traffic over the PTY uplink"
wait_ping_both "initial"

for node in cfx-u1 cfx-u2; do
  docker exec "$node" sh -c 'pidof anchord >/dev/null' \
    || { echo "$node: anchord is not running when checking UDP sockets" >&2; exit 1; }
  udp=$(docker exec "$node" ss -lunpH)
  if grep -q 'anchord' <<<"$udp"; then
    printf '%s\n' "$udp" >&2
    echo "$node anchord unexpectedly bound a UDP socket in uplink mode" >&2
    exit 1
  fi
done
echo "  both nodes report /dev/ttyUPLINK:115200 with anchord alive and no UDP socket bound"

say "simulate link drop, verify failure, wait for watcher tick, and restore PTY"
kill_socat cfx-u1
kill_socat cfx-u2
rm -f "$UDIR/wire.sock"
if docker exec cfx-u1 ping -c1 -W2 10.128.10.2 >/dev/null 2>&1; then
  echo "cfx-u1 still reached cfx-u2 after dropping the PTY uplink" >&2
  exit 1
fi
echo "  negative control: ping failed with uplink removed"

# Wait past the 10s uplink watch tick so the watcher observes the link gone.
sleep 12

start_socat_listen
start_socat_connect
wait_ping_both "recovered"

reopens=$(docker exec cfx-u1 python3 -c 'import json; d = json.load(open("/var/lib/.conflux/state.json")); print(int(d.get("linkReopens", 0)))')
st_u1=$(docker exec cfx-u1 conflux status)
echo "  cfx-u1 linkReopens=$reopens"
[ "$reopens" -ge 1 ] \
  || { printf '%s\n' "$st_u1" >&2; echo "cfx-u1 state.json linkReopens=$reopens; want >= 1" >&2; exit 1; }

say "uplink assertions passed"
