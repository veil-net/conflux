#!/usr/bin/env bash
# Conflux nodes on one taint, reaching each other over the overlay, plus temporary
# fallback (`cfx-fb`/`cfx-fb-gw`) and LAN-subnet (`cfx-lan`) helpers.
#
# This enrols seven times against the live API, and renews once. That is deliberate
# and cheap: the routes are anonymous, store nothing, and the taint below is random --
# every credential is issued in it, so the nodes sit in a compartment of their own and
# can exchange data with nobody else in the realm.
#
# The API is $VEILNET_API, and https://api.veilnet.com.au when that is unset. It has to be
# the issuer whose tree the embedded anchord is pinned to, or the anchor refuses the
# credential (docs/testing.md, "The genesis node").
#
# The third node is the LAN-discovery control, then the node that bootstraps from the seed
# and the one reset, and joins late; everything before it is the two-node test this file
# has always been.
set -euo pipefail

IMAGE=${IMAGE:-conflux-systemd-test}
TAINT="cfx-ci-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
API=${VEILNET_API:-https://api.veilnet.com.au}
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

say() { printf '\n== %s\n' "$*"; }

# boot_on NAME NET [notun]: a node on Docker network NET, given /dev/net/tun unless
# notun says it is to have none. --privileged gives a container every device the host
# has, so notun removes /dev/net/tun once systemd is up and checks its absence.
boot_on() {
  local name=$1 net=$2 tun=(--device /dev/net/tun)
  [ "${3:-}" = notun ] && tun=()
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --name "$name" --network "$net" --privileged --cgroupns=host \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw ${tun[@]+"${tun[@]}"} "$IMAGE" >/dev/null
  for _ in $(seq 40); do
    if [ "$(docker exec "$name" systemctl is-system-running 2>/dev/null)" = running ]; then
      docker cp "$SCRIPT_DIR/e2e-probe.py" "$name:/usr/local/bin/e2e-probe.py" >/dev/null
      [ "${3:-}" = notun ] || return 0
      docker exec "$name" sh -c 'rm -f /dev/net/tun && test ! -e /dev/net/tun' && return 0
      echo "$name: /dev/net/tun could not be taken away" >&2
      return 1
    fi
    sleep 1
  done
  echo "$name: systemd did not come up" >&2
  return 1
}

# boot NAME [notun]: a node on this run's main network, NET.
boot() {
  boot_on "$1" "$NET" "${2:-}"
}

# overlay_ip returns the node's overlay IPv6 address from `conflux status`, without /48.
overlay_ip() {
  docker exec "$1" conflux status 2>/dev/null |
    awk '$1 == "overlay" && !n { sub(/\/.*/, "", $2); print $2; n = 1 }'
}

# data_attached returns 0 when `conflux data` reports both running: true and anchor_attached: true.
data_attached() {
  local out
  out=$(docker exec "$1" conflux data 2>/dev/null || true)
  grep -qE '^running:[[:space:]]+true' <<<"$out" &&
    grep -qE '^anchor_attached:[[:space:]]+true' <<<"$out"
}

# start_bg NODE PIDFILE CMD...: starts CMD detached inside NODE and records its PID.
start_bg() {
  local node=$1 pidfile=$2 log
  log="${pidfile%.pid}.log"
  shift 2
  docker exec "$node" sh -c 'pidfile=$1; log=$2; shift 2; setsid "$@" >"$log" 2>&1 </dev/null & echo $! > "$pidfile"' _ "$pidfile" "$log" "$@"
}

# kill_bg NODE PIDFILE: stops the background helper recorded in PIDFILE, if still alive.
kill_bg() {
  local node=$1 pidfile=$2
  docker exec "$node" sh -c 'if [ -f "$1" ]; then pid=$(cat "$1"); kill "$pid" 2>/dev/null || true; rm -f "$1"; fi' _ "$pidfile" >/dev/null 2>&1 || true
}

# wait_active waits for the service to say the anchor is up -- Type=notify, so active is
# that and not merely a started process -- and fails the run if it never does.
wait_active() {
  for _ in $(seq 40); do
    [ "$(docker exec "$1" systemctl is-active conflux.service 2>/dev/null)" = active ] && return 0
    sleep 1
  done
  echo "$1: the service did not come back after the reboot" >&2
  docker exec "$1" journalctl -u conflux --no-pager -n 30 >&2 || true
  return 1
}

anchor_id() { docker exec "$1" sh -c "sed -n 's/.*\"anchorId\": \"\([^\"]*\)\".*/\1/p' /var/lib/.conflux/state.json"; }

# interface is the TUN a running node's anchor says it holds: the `interface` row of its
# status, which `conflux status` prints as anchorctl gives it.
# Read to the end, so the pipe stays open for everything status writes after the row.
interface() { docker exec "$1" conflux status | awk '$1 == "interface" && !n { print $2; n = 1 }'; }

# grants is 1 when a node's credential grants exactly [$2], and 0 otherwise: the
# manifest is compact JSON on one line, from the API and as conflux rewrites it.
grants() {
  docker exec "$1" sh -c 'base64 -d /var/lib/.conflux/manifest.b64' | grep -c "\"taints\":\[\"$2\"\]" || true
}

# lan_found sums anchor_lan_peers_found_total across whatever labels it carries -- the
# counter is per-interface, and a container with two bridges would otherwise be read
# as only the first of them. connections is the anchor_connections gauge. `conflux
# metrics` is the anchorctl pass-through, "name<padding>value" per line.
#
# Every reader of a pipe in this file reads to the end. One that stops early -- awk's
# exit, grep -q -- leaves the writer to die of SIGPIPE whenever it has more to say, and
# under pipefail that is a 141 which fails an assignment and falsifies an if. And a
# `conflux metrics` that fails -- the anchor between restarts -- reads as 0, so the wait
# that asked goes round again and the diagnostics after it still print, rather than
# pipefail ending the run on the spot.
lan_found() {
  { docker exec "$1" conflux metrics 2>/dev/null || true; } |
    awk '$1 ~ /^anchor_lan_peers_found_total/ { s += $2 } END { print s + 0 }'
}

connections() {
  { docker exec "$1" conflux metrics 2>/dev/null || true; } | awk '$1 == "anchor_connections" { v = $2 } END { print v + 0 }'
}

# A and B are given a bootstrap entry that cannot answer -- 192.0.2.1 is RFC 5737's
# documentation range -- in place of the realm's own. anchor probes the local link only
# until its first connection, so with the live realm answering, both would be introduced
# through it within a second and the link would prove nothing. Without it, the only way
# the two can meet is LAN discovery on the Docker bridge, which is the one thing no Go
# test in this tree can arrange: a real kernel, real multicast, a real answer.
NOWHERE=192.0.2.1:4700

# The run's own bridge, which no other run's containers share: on Docker's default one, a node
# of another suite running beside this one could be found on the link, and carry A and B to the
# live realm, where nothing here could tell its introduction from the one a leg is proving.
NET=cfx-it
NET_LAN=cfx-it-lan
NET_FB=cfx-it-fb

# Reaped before as well as after. The trap does not fire when a run is cancelled -- a
# SIGTERM ends bash without it, and SIGKILL is not catchable at all -- and on a machine
# that is not thrown away afterwards a cancelled run leaves its fixed names for the
# next run to collide with. `docker rm -f` shrugs at a name that is not there, so this
# is a no-op on a clean machine.
before=$(docker ps -aq | wc -l)
reap() {
  rm -f "${log:-}"
  docker rm -f cfx-a cfx-b cfx-c cfx-d cfx-e cfx-lan cfx-fb-gw cfx-fb >/dev/null 2>&1 || true
  docker network rm "$NET" "$NET_LAN" "$NET_FB" >/dev/null 2>&1 || true
}
reap
echo "containers on this machine: $before before this run"
docker network create "$NET" >/dev/null

trap reap EXIT

say "taint for this run: $TAINT, enrolling at $API"

say "node A joins"
boot cfx-a
docker exec cfx-a conflux up --api "$API" --taint "$TAINT" --ipv4 10.128.0.1/24 --peers "$NOWHERE"
A_ID=$(anchor_id cfx-a)
[ -n "$A_ID" ] || { echo "node A recorded no AnchorID" >&2; exit 1; }

say "the identity is 0600 and root's alone"
[ "$(docker exec cfx-a stat -c '%a %U' /var/lib/.conflux/manifest.b64)" = "600 root" ] \
  || { echo "manifest.b64 is not 0600 and root's" >&2; exit 1; }

# A TUN on Linux needs CAP_NET_ADMIN and nothing else: the anchor A just brought up, and
# every one after it, is conflux's own account's, holding that alone, and everything the
# rest of this run proves -- the realm, the overlay, the pings, a reboot -- is proved of it.
say "anchord runs as its own account, with CAP_NET_ADMIN alone"
anchord_creds() { # NODE [EXE_GLOB]
  local glob=${2:-/var/lib/.conflux/bin/*/anchord}
  docker exec "$1" sh -c 'for p in /proc/[0-9]*; do
    case "$(readlink "$p/exe" 2>/dev/null)" in '"$glob"')
      awk "/^Uid:/ { u = \$2 } /^CapEff:/ { c = \$2 } /^NoNewPrivs:/ { n = \$2 }
           END { printf \"uid=%s caps=%s nnp=%s\", u, c, n }" "$p/status"; exit 0;; esac
  done; exit 1'
}
fetch_alpha() {
  local m
  m=$(curl -fsS -X POST -H 'Accept: application/json' -H 'Content-Type: application/json' \
    -d "{\"taints\":[\"$TAINT\"]}" --max-time 30 "$API/ghosts/alpha" |
    sed -n 's/^{"credentials":"\([A-Za-z0-9+/=]*\)"}$/\1/p')
  [ -n "$m" ] || { echo "POST /ghosts/alpha did not answer with {\"credentials\": ...}" >&2; exit 1; }
  printf '%s' "$m"
}
want="uid=$(docker exec cfx-a id -u conflux) caps=0000000000001000 nnp=0"
got=$(anchord_creds cfx-a)
row=$(docker exec cfx-a conflux status | sed -n 's/^  anchord *//p')
printf '  anchord: %s\n           %s\n' "$got" "$row"
[ "$got" = "$want" ] || { echo "anchord runs with $got; want $want" >&2; exit 1; }
[ "$row" = "conflux, with CAP_NET_ADMIN for its interface" ] \
  || { echo "status says anchord runs as: $row" >&2; exit 1; }
[ "$(docker exec cfx-a stat -c '%a %U %G' /var/lib/.conflux/run)" = "710 root conflux" ] \
  || { echo "the run directory is $(docker exec cfx-a stat -c '%a %U %G' /var/lib/.conflux/run), want 710 root conflux" >&2; exit 1; }

say "the credential grants the taint A asked for"
[ "$(grants cfx-a "$TAINT")" = 1 ] || { echo "A's credential does not grant $TAINT" >&2; exit 1; }

say "a second up must not enrol again"
docker exec cfx-a conflux up >/dev/null
[ "$(anchor_id cfx-a)" = "$A_ID" ] \
  || { echo "the identity changed on a second up -- conflux re-enrolled" >&2; exit 1; }

# A credential's taints never change, so another one is a new identity, which conflux
# will not draw behind a re-run: it refuses, naming the way out, and nothing is replaced.
say "an up asking for another taint is refused, and the identity stays"
if refusal=$(docker exec cfx-a conflux up --taint cfx-ci-elsewhere 2>&1); then
  echo "A accepted a taint its credential does not grant" >&2
  exit 1
fi
case $refusal in
  *"conflux reset"*) ;;
  *) printf 'the refusal did not name the way out:\n%s\n' "$refusal" >&2; exit 1 ;;
esac
if [ "$(anchor_id cfx-a)" != "$A_ID" ] || [ "$(grants cfx-a "$TAINT")" != 1 ]; then
  echo "the refused up replaced A's identity or credential" >&2; exit 1
fi

# The renewal restates the taint, and the running anchor refuses a chain granting any
# other set: a hot install that succeeds is the proof the two agree.
say "A renews against the live API and installs the chain hot"
docker exec cfx-a conflux renew
[ "$(anchor_id cfx-a)" = "$A_ID" ] || { echo "a renewal changed A's identity" >&2; exit 1; }

# Read-only pairing QR check against A's actual API and taint, ensuring no secret fields appear.
say "A renders a read-only pairing QR code with no secret material"
urlencode() {
  local s=$1 out="" c i LC_ALL=C
  for ((i = 0; i < ${#s}; i++)); do
    c=${s:i:1}
    case $c in
      [a-zA-Z0-9.~_-]) out+=$c ;;
      *) printf -v c '%%%02X' "'$c"; out+=$c ;;
    esac
  done
  printf '%s' "$out"
}
api_no_slash=$API
while [[ $api_no_slash == */ ]]; do api_no_slash=${api_no_slash%/}; done
want_pair_uri="veilnet://pair?v=1&mode=alpha&api=$(urlencode "$api_no_slash")&taint=$(urlencode "$TAINT")"
pair_raw=$(docker exec cfx-a conflux pair --raw)
[ "$pair_raw" = "$want_pair_uri" ] \
  || { echo "conflux pair --raw printed '$pair_raw', want '$want_pair_uri'" >&2; exit 1; }
for out_kind in raw qr ascii; do
  case $out_kind in
    raw) pair_out=$pair_raw ;;
    qr) pair_out=$(docker exec cfx-a conflux pair) ;;
    ascii) pair_out=$(docker exec cfx-a conflux pair --ascii) ;;
  esac
  if grep -qE -- '---|"identity"|"chain"|"renewalSecret"' <<<"$pair_out"; then
    echo "conflux pair ($out_kind) unexpectedly contained delimiter or secret field names" >&2
    exit 1
  fi
  case $out_kind in
    qr)
      grep -qE '█|▀|▄' <<<"$pair_out" \
        || { echo "conflux pair did not render half-block QR characters" >&2; exit 1; }
      grep -q '^  realm        alpha$' <<<"$pair_out" \
        || { echo "conflux pair output missing 'realm alpha' row" >&2; exit 1; }
      grep -qF "  api          $api_no_slash" <<<"$pair_out" \
        || { echo "conflux pair output missing api row" >&2; exit 1; }
      grep -qF "  taint        $TAINT" <<<"$pair_out" \
        || { echo "conflux pair output missing taint row" >&2; exit 1; }
      grep -qF "  uri          $want_pair_uri" <<<"$pair_out" \
        || { echo "conflux pair output missing uri row" >&2; exit 1; }
      ;;
    ascii)
      grep -qF '##' <<<"$pair_out" \
        || { echo "conflux pair --ascii did not render '##' modules" >&2; exit 1; }
      grep -q '^  realm        alpha$' <<<"$pair_out" \
        || { echo "conflux pair --ascii output missing 'realm alpha' row" >&2; exit 1; }
      grep -qF "  api          $api_no_slash" <<<"$pair_out" \
        || { echo "conflux pair --ascii output missing api row" >&2; exit 1; }
      grep -qF "  taint        $TAINT" <<<"$pair_out" \
        || { echo "conflux pair --ascii output missing taint row" >&2; exit 1; }
      grep -qF "  uri          $want_pair_uri" <<<"$pair_out" \
        || { echo "conflux pair --ascii output missing uri row" >&2; exit 1; }
      ;;
  esac
done
unset pair_raw pair_out

say "node B joins with the same taint"
boot cfx-b
docker exec cfx-b conflux up --api "$API" --taint "$TAINT" --ipv4 10.128.0.2/24 --peers "$NOWHERE"

# Nothing names the interface, so the anchor names it after itself: its AnchorID cut to
# Linux's fifteen bytes, which starts `anchor`. Taken from B's own report, so every check
# on the interface below looks for what B holds rather than for a name assumed here.
say "B's interface is the anchor's own name"
B_IF=$(interface cfx-b || true)
if [ -z "$B_IF" ] || [ "$B_IF" != "$(anchor_id cfx-b | cut -c1-15)" ]; then
  echo "B holds interface '$B_IF', and its anchor is $(anchor_id cfx-b)" >&2; exit 1
fi
docker exec cfx-b ip link show "$B_IF" >/dev/null
echo "$B_IF"

# The realm's control over its members is anchorctl's, reached through conflux unchanged.
# Listing blocks needs no power; an order does, and an alpha credential grants none, so
# A asking B how it is must be refused for that -- on A's side, before anything is sent.
say "realm control passes through: blocks lists, and an order is refused for want of the power"
docker exec cfx-a conflux blocks | awk 'NR == 1 && $1 == "ANCHOR" { ok = 1 } END { exit !ok }' \
  || { echo "conflux blocks did not print anchorctl's table" >&2; exit 1; }
if refusal=$(docker exec cfx-a conflux telemetry -from "$(anchor_id cfx-b)" -timeout 10s 2>&1); then
  echo "an alpha credential ordered telemetry from another member" >&2
  exit 1
fi
case $refusal in
  *capability*) echo "refused: ${refusal%%$'\n'*}" ;;
  *) printf 'the order was refused for another reason:\n%s\n' "$refusal" >&2; exit 1 ;;
esac

# Both directions, because each learns the other's IPv4 from a signed advertisement and
# the two need not arrive together. Polled every second, so the figure printed is how
# long it took rather than the next multiple of a sleep.
say "waiting for the two to find each other"
SECONDS=0
while [ "$SECONDS" -lt 120 ]; do
  if docker exec cfx-a ping -c1 -W1 10.128.0.2 >/dev/null 2>&1 &&
    docker exec cfx-b ping -c1 -W1 10.128.0.1 >/dev/null 2>&1; then
    echo "reachable both ways after ${SECONDS}s"
    break
  fi
  sleep 1
done

say "reachable both ways, v4 and v6"
docker exec cfx-a ping -c3 -W3 10.128.0.2
docker exec cfx-b ping -c3 -W3 10.128.0.1
B6=$(docker exec cfx-b sh -c "ip -o -6 addr show $B_IF scope global | awk '{print \$4}' | cut -d/ -f1")
docker exec cfx-a ping -c2 -W3 "$B6"

say "pass-through smoke across anchorctl commands, host-defense lifecycle, events, and managed verbs"
for cmd in nodes peers routes config policy-rules rate-limits residency canary \
  active-defense crypto-gate dns data data-acl data-freeze quarantines jits refusals host-defense; do
  docker exec cfx-a conflux "$cmd" >/dev/null \
    || { echo "conflux $cmd failed on cfx-a" >&2; exit 1; }
done
docker exec cfx-a conflux host-defense -add -id ci-canary -kind canary -listen 127.0.0.1:19999 -action blackhole >/dev/null
hd_out=$(docker exec cfx-a conflux host-defense)
grep -q 'ci-canary' <<<"$hd_out" \
  || { printf '%s\n' "$hd_out" >&2; echo "host-defense did not list ci-canary" >&2; exit 1; }
docker exec cfx-a conflux host-defense -remove ci-canary >/dev/null
ev_code=0
docker exec cfx-a timeout 2 conflux events >/dev/null 2>&1 || ev_code=$?
case $ev_code in
  0 | 124) ;;
  *) echo "timeout 2 conflux events exited $ev_code; want 0 or 124" >&2; exit 1 ;;
esac
docker exec cfx-a conflux anchorctl status >/dev/null
for pair in "stop:conflux down" "restart:conflux start"; do
  verb=${pair%%:*}
  want_hint=${pair#*:}
  v_code=0
  v_out=$(docker exec cfx-a conflux "$verb" 2>&1) || v_code=$?
  if [ "$v_code" != 2 ] || ! grep -q "$want_hint" <<<"$v_out"; then
    printf '%s\n' "$v_out" >&2
    echo "conflux $verb exited $v_code; want 2 naming \"$want_hint\"" >&2
    exit 1
  fi
done

# Both containers sit on one Docker bridge, which is a real link with a real
# multicast-capable kernel -- the one thing no Go test in this tree can arrange. So
# the probe is live here whether or not anything was configured to use it.
#
# Non-zero rather than present, and that is the whole assertion: anchor writes the
# counter only when a probe finds a peer, so a sum above zero is a find, where a grep
# for the name would hold only as long as nothing else ever wrote it.
# They met, and nothing but the link could have introduced them; the counter says the
# probe is what found them. Either end may be the one that counts: whichever probe the
# other answers first, the connection it makes stops the other's.
say "the two found each other on the link"
SECONDS=0
while [ "$SECONDS" -lt 60 ]; do
  found=$(( $(lan_found cfx-a) + $(lan_found cfx-b) ))
  [ "$found" -gt 0 ] && { echo "discovery counter moved after ${SECONDS}s"; break; }
  sleep 1
done
[ "$found" -gt 0 ] \
  || { echo "anchor_lan_peers_found_total never moved on A or B, so they did not meet on the link" >&2; exit 1; }

# C is enrolled the other way: from an alpha manifest fetched here, in the run's taint,
# and handed to `conflux enrol` on stdin, which is the path a commissioned machine takes
# and the one that would otherwise only ever see hand-written fixtures. The taint comes
# from the credential; `up` restating it is accepted, and must start from the manifest
# without enrolling again. --api asserts the manifest renews against the API it came from.
say "node C is enrolled from a live alpha manifest, then joins with --lan-discovery no and no bootstrap list of its own"
boot cfx-c
manifest=$(fetch_alpha)
printf '%s' "$manifest" | docker exec -i cfx-c conflux enrol --api "$API" --manifest -
unset manifest
[ "$(grants cfx-c "$TAINT")" = 1 ] || { echo "C's credential does not grant $TAINT" >&2; exit 1; }
docker exec cfx-c conflux up --taint "$TAINT" --ipv4 10.128.0.3/24 --lan-discovery no
if docker exec cfx-c journalctl -u conflux --no-pager | awk '/enrolling/ { n++ } END { exit n == 0 }'; then
  echo "C enrolled again instead of starting from the manifest it was given" >&2
  exit 1
fi
[ -n "$(anchor_id cfx-c)" ] || { echo "node C recorded no AnchorID" >&2; exit 1; }

# The no-flag path: with discovery off and no --peers, the only way C reaches anything is
# the bootstrap list in the manifest it was given -- A and B cannot carry it, since they
# reach no realm node themselves. A connection proves the issuer's list works as shipped.
say "C reaches the realm through the manifest's own bootstrap list"
SECONDS=0
conns=0
while [ "$SECONDS" -lt 60 ]; do
  conns=$(connections cfx-c)
  [ "${conns:-0}" -gt 0 ] && { echo "C holds $conns connection(s) after ${SECONDS}s"; break; }
  sleep 1
done
# On failure, what C resolved and what anchord said while trying: the containers are
# reaped on exit, so this is the only record of why.
if [ "${conns:-0}" -eq 0 ]; then
  echo "C reached nothing through the manifest's bootstrap list" >&2
  docker exec cfx-c getent ahosts genesis.veilnet.com.au >&2 || echo "C cannot resolve genesis.veilnet.com.au" >&2
  docker exec cfx-c conflux status >&2 || true
  docker exec cfx-c journalctl -u conflux --no-pager -n 60 >&2 || true
  exit 1
fi

# The control, and the reason it is worth a third enrolment: C is up and answering on the
# same link where A and B found each other, so if its counter stays at zero then
# --lan-discovery no reached anchor rather than being accepted by conflux and dropped on
# the floor.
[ "$(lan_found cfx-c)" -eq 0 ] \
  || { echo "C probed the link despite --lan-discovery no: the flag did not reach anchor" >&2; exit 1; }
echo "C has probed the link 0 times: --lan-discovery no reached anchor"

# E seeds: an anchor serving nothing, on a node with no /dev/net/tun, given a bootstrap entry
# that cannot answer, so the members it knows are the ones it finds on the link -- A and B, which
# reach no realm node themselves. C is then pointed at E -- --peers overrides the manifest's
# list, and C's discovery is still off. C still holds the live realm nodes it met through that
# list, and A and B reach them only through E, so C reaching A is C bootstrapping from the
# seed, by the entry the seed printed, and finding another member through it.
say "node E seeds, with no TUN device, and C reaches A through it alone"
boot cfx-e notun
seed_ref_code=0
seed_ref_out=$(docker exec cfx-e conflux seed --subnet 10.0.0.0/8 2>&1) || seed_ref_code=$?
if [ "$seed_ref_code" != 2 ]; then
  printf '%s\n' "$seed_ref_out" >&2
  echo "conflux seed --subnet exited $seed_ref_code, want 2" >&2
  exit 1
fi
seed_out=$(docker exec cfx-e conflux seed --api "$API" --taint "$TAINT" --port 4711 \
  --peers "$NOWHERE" --lan-discovery yes)
printf '%s\n' "$seed_out"
E_ID=$(anchor_id cfx-e)
[ -n "$E_ID" ] || { echo "node E recorded no AnchorID" >&2; exit 1; }
case $seed_out in
  *"--peers $E_ID@HOST:4711"*) ;;
  *) echo "the seed did not print its --peers entry" >&2; exit 1 ;;
esac
grep -q "seed — userspace" <<<"$(docker exec cfx-e conflux status)" \
  || { echo "E's status does not say it is a seed" >&2; exit 1; }
# Userspace, as proxy's: its own account, with no_new_privs. What capability it holds, if
# any, is the host's buffer sizes' (test/service.sh holds that), never an interface's.
e_creds=$(anchord_creds cfx-e)
printf '  anchord: %s\n' "$e_creds"
case $e_creds in
  "uid=$(docker exec cfx-e id -u conflux) caps="*" nnp=1") ;;
  *) echo "the seed's anchord runs with $e_creds" >&2; exit 1 ;;
esac
E_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' cfx-e)
docker exec cfx-c conflux up --peers "$E_ID@$E_IP:4711"
SECONDS=0
until docker exec cfx-c ping -c1 -W1 10.128.0.1 >/dev/null 2>&1; do
  if [ "$SECONDS" -ge 120 ]; then
    echo "C did not reach A through the seed: C holds $(connections cfx-c) connection(s), E $(connections cfx-e)," \
      "E found $(lan_found cfx-e) on the link" >&2
    docker exec cfx-e conflux status >&2 || true
    docker exec cfx-e journalctl -u conflux --no-pager -n 60 >&2 || true
    exit 1
  fi
  sleep 1
done
echo "C reaches A through the seed after ${SECONDS}s; E holds $(connections cfx-e) connection(s)"
[ "$(lan_found cfx-c)" -eq 0 ] \
  || { echo "C probed the link, so the seed is not what introduced it to A" >&2; exit 1; }

say "E serves TLS stream fallback and a co-located DataNode with S3; external --data-dir survives reset"
# Keep files shared with conflux.service outside /tmp: the unit sets PrivateTmp=yes.
docker exec cfx-e sh -c 'mkdir -p /var/lib/cfx-fb && chmod 700 /var/lib/cfx-fb'
docker exec cfx-e conflux cert genkey --out /var/lib/cfx-fb/fb.key >/dev/null
docker exec cfx-e conflux cert selfsign --key /var/lib/cfx-fb/fb.key --subject CN=seed.local --san DNS:seed.local --profile server --out /var/lib/cfx-fb/fb.pem >/dev/null
docker exec cfx-e sh -c 'mkdir -p /var/lib/cfx-data-ext && chown conflux:conflux /var/lib/cfx-data-ext && chmod 700 /var/lib/cfx-data-ext'
docker exec cfx-e conflux seed --fallback-listen :8443 --fallback-cert /var/lib/cfx-fb/fb.pem --fallback-key /var/lib/cfx-fb/fb.key \
  --fallback-path /fb --fallback-advertise tls://seed.example.com:8443 --fallback-after 5s \
  --data --data-dir /var/lib/cfx-data-ext --data-zone ci-zone --data-shards 1 --data-parity-shards 1 \
  --data-scrub-interval 1h --s3-listen 127.0.0.1:19000 --s3-region test-r1 --s3-credentials-file /var/lib/cfx-data-ext/s3.ini
e_status=$(docker exec cfx-e conflux status)
grep -q '^  fallback ' <<<"$e_status" \
  || { printf '%s\n' "$e_status" >&2; echo "E status has no fallback row" >&2; exit 1; }
grep -qE '^  datanode +running' <<<"$e_status" \
  || { printf '%s\n' "$e_status" >&2; echo "E status does not report DataNode running" >&2; exit 1; }
grep -q '127\.0\.0\.1:19000' <<<"$e_status" \
  || { printf '%s\n' "$e_status" >&2; echo "E status does not report S3 listen address" >&2; exit 1; }
[ "$(docker exec cfx-e stat -c '%a' /var/lib/cfx-data-ext/s3.ini)" = "600" ] \
  || { echo "/var/lib/cfx-data-ext/s3.ini is not mode 0600" >&2; exit 1; }
s3_secret=$(docker exec cfx-e awk -F= '/^[[:space:]]*aws_secret_access_key[[:space:]]*=/ { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit }' /var/lib/cfx-data-ext/s3.ini)
[ -n "$s3_secret" ] || { echo "/var/lib/cfx-data-ext/s3.ini holds no aws_secret_access_key" >&2; exit 1; }
if grep -qF -- "$s3_secret" <<<"$e_status"; then
  echo "E status leaked aws_secret_access_key" >&2
  exit 1
fi
unset s3_secret
e_data=$(docker exec cfx-e conflux data)
grep -qE '^running:[[:space:]]+true' <<<"$e_data" \
  || { printf '%s\n' "$e_data" >&2; echo "conflux data on E does not report running: true" >&2; exit 1; }
e_tcp=$(docker exec cfx-e ss -ltnH)
grep -qE ':8443[[:space:]]' <<<"$e_tcp" \
  || { printf '%s\n' "$e_tcp" >&2; echo "TCP 8443 fallback listener is not bound on E" >&2; exit 1; }
grep -qE '127\.0\.0\.1:19000[[:space:]]' <<<"$e_tcp" \
  || { printf '%s\n' "$e_tcp" >&2; echo "TCP 19000 S3 listener is not bound on E" >&2; exit 1; }

say "E exercises DataNode CRUD and local S3 SigV4 gateway"
docker exec cfx-e conflux data -create-bucket ci-crud >/dev/null
docker exec cfx-e conflux data -put -bucket ci-crud -key k1 -data "hello-crud" >/dev/null
crud_list=$(docker exec cfx-e conflux data -list -bucket ci-crud)
grep -q 'k1' <<<"$crud_list" \
  || { printf '%s\n' "$crud_list" >&2; echo "conflux data -list did not show k1" >&2; exit 1; }
crud_got=$(docker exec cfx-e conflux data -get -bucket ci-crud -key k1)
[ "$crud_got" = "hello-crud" ] \
  || { echo "conflux data -get returned '$crud_got', want 'hello-crud'" >&2; exit 1; }
docker exec cfx-e conflux data -delete -bucket ci-crud -key k1 >/dev/null
docker exec cfx-e conflux data -delete-bucket ci-crud >/dev/null
docker exec cfx-e python3 /usr/local/bin/e2e-probe.py s3-test \
  http://127.0.0.1:19000 /var/lib/cfx-data-ext/s3.ini ci-s3 obj.txt "s3-sigv4-payload"
# Verify persisted creds across restart without --s3-credentials-file, conflux s3 export,
# and live conflux s3 rotate (old key 403, new key 200).
docker exec cfx-e conflux data -create-bucket ci-rot >/dev/null
docker exec cfx-e conflux data -put -bucket ci-rot -key r.txt -data "rot-ok" >/dev/null
export_out=$(docker exec cfx-e conflux s3 export /var/lib/cfx-data-ext/exported-before.ini 2>&1) \
  || { printf '%s\n' "$export_out" >&2; echo "conflux s3 export failed" >&2; exit 1; }
[ "$(docker exec cfx-e stat -c '%a' /var/lib/cfx-data-ext/exported-before.ini)" = "600" ] \
  || { echo "/var/lib/cfx-data-ext/exported-before.ini is not mode 0600" >&2; exit 1; }
old_secret=$(docker exec cfx-e awk -F= '/^[[:space:]]*aws_secret_access_key[[:space:]]*=/ { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit }' /var/lib/cfx-data-ext/exported-before.ini)
[ -n "$old_secret" ] || { echo "/var/lib/cfx-data-ext/exported-before.ini holds no aws_secret_access_key" >&2; exit 1; }
if grep -qF -- "$old_secret" <<<"$export_out"; then
  echo "conflux s3 export leaked the secret on stdout/stderr" >&2
  exit 1
fi
docker exec cfx-e python3 /usr/local/bin/e2e-probe.py s3-get \
  http://127.0.0.1:19000 /var/lib/cfx-data-ext/exported-before.ini ci-rot r.txt "rot-ok"
rot_out=$(docker exec cfx-e conflux s3 rotate --out /var/lib/cfx-data-ext/exported-after.ini 2>&1) \
  || { printf '%s\n' "$rot_out" >&2; echo "conflux s3 rotate failed" >&2; exit 1; }
[ "$(docker exec cfx-e stat -c '%a' /var/lib/cfx-data-ext/exported-after.ini)" = "600" ] \
  || { echo "/var/lib/cfx-data-ext/exported-after.ini is not mode 0600" >&2; exit 1; }
new_secret=$(docker exec cfx-e awk -F= '/^[[:space:]]*aws_secret_access_key[[:space:]]*=/ { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit }' /var/lib/cfx-data-ext/exported-after.ini)
[ -n "$new_secret" ] && [ "$new_secret" != "$old_secret" ] \
  || { echo "conflux s3 rotate did not produce a new secret" >&2; exit 1; }
if grep -qF -- "$new_secret" <<<"$rot_out"; then
  echo "conflux s3 rotate leaked the new secret on stdout/stderr" >&2
  exit 1
fi
docker exec cfx-e python3 /usr/local/bin/e2e-probe.py s3-denied \
  http://127.0.0.1:19000 /var/lib/cfx-data-ext/exported-before.ini ci-rot r.txt
docker exec cfx-e python3 /usr/local/bin/e2e-probe.py s3-get \
  http://127.0.0.1:19000 /var/lib/cfx-data-ext/exported-after.ini ci-rot r.txt "rot-ok"
docker exec cfx-e python3 -c '
import json
p = "/var/lib/.conflux/conflux.json"
with open(p) as f:
    cfg = json.load(f)
cfg.get("data", {}).pop("s3CredentialsFile", None)
with open(p, "w") as f:
    json.dump(cfg, f, indent=2)
'
docker exec cfx-e conflux down >/dev/null
docker exec cfx-e conflux start >/dev/null
SECONDS=0
until e_tcp=$(docker exec cfx-e ss -ltnH 2>/dev/null || true) && grep -qE '127\.0\.0\.1:19000[[:space:]]' <<<"$e_tcp"; do
  [ "$SECONDS" -lt 60 ] || { echo "S3 listener 127.0.0.1:19000 did not come back after restart" >&2; exit 1; }
  sleep 1
done
restart_export_out=$(docker exec cfx-e conflux s3 export /var/lib/cfx-data-ext/exported-restart.ini 2>&1) \
  || { printf '%s\n' "$restart_export_out" >&2; echo "conflux s3 export after restart failed" >&2; exit 1; }
[ "$(docker exec cfx-e stat -c '%a' /var/lib/cfx-data-ext/exported-restart.ini)" = "600" ] \
  || { echo "/var/lib/cfx-data-ext/exported-restart.ini is not mode 0600" >&2; exit 1; }
restart_secret=$(docker exec cfx-e awk -F= '/^[[:space:]]*aws_secret_access_key[[:space:]]*=/ { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit }' /var/lib/cfx-data-ext/exported-restart.ini)
[ "$restart_secret" = "$new_secret" ] \
  || { echo "rotated secret did not persist across restart without --s3-credentials-file" >&2; exit 1; }
if grep -qF -- "$new_secret" <<<"$restart_export_out"; then
  echo "conflux s3 export after restart leaked the secret on stdout/stderr" >&2
  exit 1
fi
docker exec cfx-e python3 /usr/local/bin/e2e-probe.py s3-get \
  http://127.0.0.1:19000 /var/lib/cfx-data-ext/exported-restart.ini ci-rot r.txt "rot-ok"
docker exec cfx-e conflux data -delete -bucket ci-rot -key r.txt >/dev/null
docker exec cfx-e conflux data -delete-bucket ci-rot >/dev/null
unset export_out rot_out restart_export_out old_secret new_secret restart_secret
docker exec cfx-e rm -f /var/lib/cfx-data-ext/exported-before.ini /var/lib/cfx-data-ext/exported-after.ini /var/lib/cfx-data-ext/exported-restart.ini
echo "  local DataNode CRUD, s3 export/rotate, and SigV4 S3 test passed on E"

say "A co-locates a local DataNode with IPv6 S3; E encodes a 96 KiB object locally (alpha lacks CapDataNode); B fetches from A over IPv6 S3"
A6=$(overlay_ip cfx-a)
[ -n "$A6" ] || { echo "A has no overlay IPv6 address" >&2; exit 1; }
docker exec cfx-a sh -c 'mkdir -p /var/lib/cfx-a-s3 && chown conflux:conflux /var/lib/cfx-a-s3 && chmod 700 /var/lib/cfx-a-s3'
docker exec cfx-a conflux up --data --data-zone z1 --data-shards 1 --data-parity-shards 1 \
  --s3-listen "[$A6]:19001" --s3-credentials-file /var/lib/cfx-a-s3/s3.ini
SECONDS=0
while [ "$SECONDS" -lt 60 ]; do
  if data_attached cfx-e && data_attached cfx-a; then
    break
  fi
  sleep 1
done
if ! data_attached cfx-e || ! data_attached cfx-a; then
  echo "DataNode did not attach on both E and A" >&2
  docker exec cfx-e conflux data >&2 || true
  docker exec cfx-a conflux data >&2 || true
  exit 1
fi
# Wait for A and E to hold peers and A to reach B over overlay again after restart.
# E is a userspace seed with no TUN interface, so probe reachability via A and connections.
SECONDS=0
until [ "$(connections cfx-a)" -gt 0 ] && [ "$(connections cfx-e)" -gt 0 ] &&
  docker exec cfx-a ping -c1 -W1 10.128.0.2 >/dev/null 2>&1; do
  [ "$SECONDS" -lt 60 ] || { echo "A/E did not reconnect after A enabled DataNode" >&2; exit 1; }
  sleep 1
done
docker exec cfx-e conflux data -create-bucket ci-raid >/dev/null
RAID_SHA=$(docker exec cfx-e python3 -c '
import hashlib
data = (b"RAID-E2E-BLOCK-" * 6554)[:98304]
open("/tmp/raid-in.bin", "wb").write(data)
print(hashlib.sha256(data).hexdigest())
')
# Alpha credentials grant protect only (no CapDataNode), so E encodes the 96 KiB object locally.
put_out=$(docker exec cfx-e conflux data -put -bucket ci-raid -key raid.bin -file /tmp/raid-in.bin 2>&1) \
  || { printf '%s\n' "$put_out" >&2; echo "E failed to put ci-raid/raid.bin" >&2; exit 1; }
grep -qF 'mode=erasure(1+1, stored=2)' <<<"$put_out" \
  || { printf '%s\n' "$put_out" >&2; echo "E did not erasure-code raid.bin locally" >&2; exit 1; }
echo "  $put_out"
docker exec cfx-e conflux data -get -bucket ci-raid -key raid.bin -out /tmp/raid-check.bin
got_sha=$(docker exec cfx-e sha256sum /tmp/raid-check.bin | awk '{print $1}')
if [ "$got_sha" != "$RAID_SHA" ]; then
  echo "E read raid.bin sha256='${got_sha:-missing}', want '$RAID_SHA'" >&2
  exit 1
fi
a_get_code=0
a_get_out=$(docker exec cfx-a conflux data -get -bucket ci-raid -key raid.bin -out /tmp/raid-check.bin 2>&1) || a_get_code=$?
if [ "$a_get_code" = 0 ] || ! grep -q 'not found' <<<"$a_get_out"; then
  printf '%s\n' "$a_get_out" >&2
  echo "A read ci-raid/raid.bin (exit $a_get_code); want not found without CapDataNode" >&2
  exit 1
fi
echo "  E read back raid.bin locally (96 KiB, sha256 match); A did not receive it without CapDataNode"

# IPv6 S3 SigV4 GET from B to A's local DataNode on [$A6]:19001.
docker exec cfx-a conflux data -create-bucket ci-a-s3 >/dev/null
docker exec cfx-a conflux data -put -bucket ci-a-s3 -key s3-peer.txt -data "ipv6-s3-ok" >/dev/null
docker exec cfx-a cat /var/lib/cfx-a-s3/s3.ini | docker exec -i cfx-b sh -c 'umask 077 && cat > /tmp/a-s3.ini'
s3_peer_ok=0
SECONDS=0
while [ "$SECONDS" -lt 30 ]; do
  if docker exec cfx-b python3 /usr/local/bin/e2e-probe.py s3-get \
    "http://[$A6]:19001" /tmp/a-s3.ini ci-a-s3 s3-peer.txt "ipv6-s3-ok" >/dev/null 2>&1; then
    s3_peer_ok=1
    break
  fi
  sleep 1
done
if [ "$s3_peer_ok" != 1 ]; then
  docker exec cfx-b python3 /usr/local/bin/e2e-probe.py s3-get \
    "http://[$A6]:19001" /tmp/a-s3.ini ci-a-s3 s3-peer.txt "ipv6-s3-ok" || true
  echo "B failed IPv6 S3 SigV4 GET from http://[$A6]:19001" >&2
  exit 1
fi
echo "  B fetched ci-a-s3/s3-peer.txt over IPv6 S3 (403 unsigned, 200 signed)"
docker exec cfx-b rm -f /tmp/a-s3.ini
docker exec cfx-e rm -f /tmp/raid-in.bin /tmp/raid-check.bin
docker exec cfx-a conflux up --no-data
docker exec cfx-a rm -rf /var/lib/cfx-a-s3
SECONDS=0
until docker exec cfx-a ping -c1 -W1 10.128.0.2 >/dev/null 2>&1 &&
  docker exec cfx-b ping -c1 -W1 10.128.0.1 >/dev/null 2>&1; do
  [ "$SECONDS" -lt 60 ] || { echo "A and B did not reconnect after A disabled DataNode" >&2; exit 1; }
  sleep 1
done

say "stream-fallback failover (TLS and HTTPS) through an isolated internal network with zero UDP path"
docker network create --internal "$NET_FB" >/dev/null
docker run -d --name cfx-fb-gw --network "$NET" --entrypoint /bin/sh "$IMAGE" \
  -c "exec socat TCP-LISTEN:8443,fork,reuseaddr TCP:${E_IP}:8443" >/dev/null
docker network connect "$NET_FB" cfx-fb-gw
FB_GW_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET_FB\").IPAddress}}" cfx-fb-gw)
[ -n "$FB_GW_IP" ] || { echo "cfx-fb-gw has no IP on $NET_FB" >&2; exit 1; }
boot_on cfx-fb "$NET_FB"
fb_manifest=$(fetch_alpha)
printf '%s' "$fb_manifest" | docker exec -i cfx-fb conflux enrol --api "$API" --manifest -
unset fb_manifest
docker exec cfx-fb conflux up --taint "$TAINT" --ipv4 10.128.0.7/24 --peers "$NOWHERE" \
  --lan-discovery no --fallback-peers "$E_ID@tls://$FB_GW_IP:8443" --fallback-after 1s
SECONDS=0
until docker exec cfx-fb ping -c2 -W2 10.128.0.1 >/dev/null 2>&1; do
  if [ "$SECONDS" -ge 60 ]; then
    echo "cfx-fb did not reach A over TLS stream fallback after ${SECONDS}s" >&2
    docker exec cfx-fb conflux status >&2 || true
    docker exec cfx-e conflux status >&2 || true
    exit 1
  fi
  sleep 1
done
echo "  TLS stream fallback reached A after ${SECONDS}s"
docker exec cfx-fb conflux up --fallback-peers "$E_ID@https://$FB_GW_IP:8443/fb" --fallback-after 1s
SECONDS=0
until docker exec cfx-fb ping -c2 -W2 10.128.0.1 >/dev/null 2>&1; do
  if [ "$SECONDS" -ge 60 ]; then
    echo "cfx-fb did not reach A over HTTPS stream fallback after ${SECONDS}s" >&2
    docker exec cfx-fb conflux status >&2 || true
    docker exec cfx-e conflux status >&2 || true
    exit 1
  fi
  sleep 1
done
echo "  HTTPS stream fallback reached A after ${SECONDS}s"
docker rm -f cfx-fb cfx-fb-gw >/dev/null

# reset leaves C as the install script left it: no unit or its wants link, no root, no account,
# no anchord or interface, and conflux where the installer put it, which still runs and finds
# nothing configured; a second reset, with nothing left, asks nothing and succeeds. It says the
# deleted credential stays valid at its issuer, by C's AnchorID.
say "C refuses duplicate enrol and accepts gateway/serve-exit/subnet flags"
dup_enrol_code=0
dup_enrol_out=$(docker exec cfx-c sh -c 'base64 -d /var/lib/.conflux/manifest.b64 | conflux enrol --manifest -' 2>&1) || dup_enrol_code=$?
if [ "$dup_enrol_code" = 0 ] || ! grep -q 'already has a credential' <<<"$dup_enrol_out"; then
  printf '%s\n' "$dup_enrol_out" >&2
  echo "duplicate conflux enrol exited $dup_enrol_code; want refusal saying already has a credential" >&2
  exit 1
fi
say "C proxies TCP with allow-taint and PROXY v2, denies wrong taint, and proxies UDP"
start_bg cfx-c /tmp/p-v2.pid python3 /usr/local/bin/e2e-probe.py proxy-v2-server 127.0.0.1 28081
start_bg cfx-c /tmp/p-deny.pid python3 /usr/local/bin/e2e-probe.py tcp-echo 127.0.0.1 28082 DENIED-BACKEND:
start_bg cfx-c /tmp/p-udp.pid python3 /usr/local/bin/e2e-probe.py udp-echo 127.0.0.1 28083 UDP-OK:
# Keep C's configured --peers "$E_ID@$E_IP:4711" seed on NET so it reconnects to A and B
# directly rather than falling back to its cached genesis bootstrap entry.
docker exec cfx-c conflux proxy \
  "18081=127.0.0.1:28081;allow-taint=$TAINT;proxy-v2" \
  "18082=127.0.0.1:28082;allow-taint=denied-other-taint" \
  "18083/udp=127.0.0.1:28083" \
  --no-ipv4
C6=$(overlay_ip cfx-c)
[ -n "$C6" ] || { echo "C has no overlay IPv6 address" >&2; exit 1; }
proxy_ok=0
SECONDS=0
while [ "$SECONDS" -lt 90 ]; do
  if docker exec cfx-a python3 /usr/local/bin/e2e-probe.py tcp-client \
    "$C6" 18081 "hello-v2" "PROXYV2-OK:hello-v2" >/dev/null 2>&1; then
    proxy_ok=1
    break
  fi
  sleep 1
done
if [ "$proxy_ok" != 1 ]; then
  docker exec cfx-a python3 /usr/local/bin/e2e-probe.py tcp-client \
    "$C6" 18081 "hello-v2" "PROXYV2-OK:hello-v2" || true
  echo "A holds $(connections cfx-a) connection(s), C $(connections cfx-c), E $(connections cfx-e)" >&2
  docker exec cfx-a conflux status >&2 || true
  docker exec cfx-c conflux status >&2 || true
  echo "A could not reach C's allow-taint+proxy-v2 TCP listener on [$C6]:18081" >&2
  exit 1
fi
docker exec cfx-c python3 /usr/local/bin/e2e-probe.py tcp-client 127.0.0.1 28082 "ctrl" "DENIED-BACKEND:ctrl"
docker exec cfx-a python3 /usr/local/bin/e2e-probe.py tcp-client-fail "$C6" 18082
docker exec cfx-a python3 /usr/local/bin/e2e-probe.py udp-client "$C6" 18083 "hello-udp" "UDP-OK:hello-udp"
echo "  allow-taint allowed (PROXY v2 verified after ${SECONDS}s), wrong taint denied, UDP echoed"
kill_bg cfx-c /tmp/p-v2.pid
kill_bg cfx-c /tmp/p-deny.pid
kill_bg cfx-c /tmp/p-udp.pid

# Userspace gateway mode: anchor forwards without host nft/iptables (absent from this image).
say "C forwards a private LAN subnet in userspace --gateway mode to A"
docker network create --internal "$NET_LAN" >/dev/null
# Keep $NET_FB reserved until $NET_LAN exists so Docker IPAM gives $NET_LAN a disjoint subnet
# instead of recycling $NET_FB's while cfx-a still holds peer underlay addresses on it (which
# anchor's viaOverlay excludes via /32 host routes out eth0).
docker network rm "$NET_FB" >/dev/null
docker run -d --name cfx-lan --network "$NET_LAN" --entrypoint /bin/sh "$IMAGE" -c 'exec sleep 600' >/dev/null
docker cp "$SCRIPT_DIR/e2e-probe.py" cfx-lan:/usr/local/bin/e2e-probe.py >/dev/null
start_bg cfx-lan /tmp/lan-echo.pid python3 /usr/local/bin/e2e-probe.py tcp-echo 0.0.0.0 18088 LAN-OK:
LAN_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET_LAN\").IPAddress}}" cfx-lan)
[ -n "$LAN_IP" ] || { echo "cfx-lan has no IP on $NET_LAN" >&2; exit 1; }
c_ifs_before=$(docker exec cfx-c sh -c "ls /sys/class/net | sort")
docker network connect "$NET_LAN" cfx-c
LAN_IF=""
for _ in $(seq 10); do
  c_ifs_after=$(docker exec cfx-c sh -c "ls /sys/class/net | sort")
  LAN_IF=$(comm -13 <(printf '%s\n' "$c_ifs_before") <(printf '%s\n' "$c_ifs_after") | sed -n 1p)
  [ -n "$LAN_IF" ] && break
  sleep 1
done
[ -n "$LAN_IF" ] || { echo "could not detect new LAN interface on C" >&2; exit 1; }
# Negative control: before C advertises the subnet, A cannot reach cfx-lan.
docker exec cfx-a python3 /usr/local/bin/e2e-probe.py tcp-client-fail "$LAN_IP" 18088
docker exec cfx-c conflux proxy --gateway --serve-exit --no-ipv4 --subnet "${LAN_IF}@$TAINT"
c_status=$(docker exec cfx-c conflux status)
grep -q 'gateway mode' <<<"$c_status" \
  || { printf '%s\n' "$c_status" >&2; echo "C status does not show gateway mode" >&2; exit 1; }
grep -qF "${LAN_IF}@$TAINT" <<<"$c_status" \
  || { printf '%s\n' "$c_status" >&2; echo "C status does not show forwarding ${LAN_IF}@$TAINT" >&2; exit 1; }
c_routes=$(docker exec cfx-c conflux routes)
awk '$1 == "0.0.0.0/0" && $3 == "served" { ok = 1 } END { exit !ok }' <<<"$c_routes" \
  || { printf '%s\n' "$c_routes" >&2; echo "C routes does not list served routes" >&2; exit 1; }
gw_ok=0
SECONDS=0
while [ "$SECONDS" -lt 60 ]; do
  if docker exec cfx-a python3 /usr/local/bin/e2e-probe.py tcp-client \
    "$LAN_IP" 18088 "via-gw" "LAN-OK:via-gw" >/dev/null 2>&1; then
    gw_ok=1
    break
  fi
  sleep 1
done
if [ "$gw_ok" != 1 ]; then
  docker exec cfx-a python3 /usr/local/bin/e2e-probe.py tcp-client \
    "$LAN_IP" 18088 "via-gw" "LAN-OK:via-gw" || true
  docker exec cfx-a ip route >&2 || true
  docker exec cfx-c conflux routes >&2 || true
  echo "A could not reach cfx-lan ($LAN_IP:18088) via C's userspace gateway ($LAN_IF)" >&2
  exit 1
fi
echo "  A reached cfx-lan ($LAN_IP:18088) through C's userspace gateway ($LAN_IF) after ${SECONDS}s"
docker exec cfx-c conflux up --no-gateway --no-serve-exit --no-subnet --no-ipv4
docker network disconnect "$NET_LAN" cfx-c >/dev/null 2>&1 || true
docker rm -f cfx-lan >/dev/null
docker network rm "$NET_LAN" >/dev/null

e_reset=$(docker exec cfx-e conflux reset --yes 2>&1)
grep -q '/var/lib/cfx-data-ext' <<<"$e_reset" \
  || { printf '%s\n' "$e_reset" >&2; echo "E reset did not note external --data-dir" >&2; exit 1; }
docker exec cfx-e test -d /var/lib/cfx-data-ext \
  || { echo "E reset removed external --data-dir /var/lib/cfx-data-ext" >&2; exit 1; }

# Gone before D's leg, which finds A on the link as it always has.
docker rm -f cfx-e >/dev/null

say "reset leaves C as just installed: the identity gone, conflux kept"
C_ID=$(anchor_id cfx-c)
C_IF=$(interface cfx-c)
[ -n "$C_IF" ] || { echo "C holds no interface before the reset" >&2; exit 1; }
reset_out=$(docker exec cfx-c conflux reset --yes)
printf '%s\n' "$reset_out"
case $reset_out in
  *"$C_ID"*"still valid"*) ;;
  *) echo "reset did not say C's credential stays valid at its issuer" >&2; exit 1 ;;
esac
docker exec cfx-c sh -c 'test ! -e /etc/systemd/system/conflux.service && test ! -e /var/lib/.conflux &&
  test ! -L /etc/systemd/system/multi-user.target.wants/conflux.service' \
  || { echo "reset left the unit, its wants link or /var/lib/.conflux" >&2; exit 1; }
# By its name, not its executable's path: the root it ran from is gone, so a survivor's exe
# would read "(deleted)" and match no path.
# pidof exits 1 for none found, and only that passes. Its code is printed from inside the
# container, since docker exec's own failures exit 1 too: a failed exec prints nothing.
pidof_out=$(docker exec cfx-c sh -c 'pidof anchord >/dev/null; echo "pidof=$?"') || true
[ "$pidof_out" = "pidof=1" ] \
  || { echo "reset left anchord running, or pidof gave no answer (${pidof_out:-docker exec failed})" >&2; exit 1; }
docker exec cfx-c sh -c "! ip link show $C_IF" >/dev/null 2>&1 \
  || { echo "reset left C's interface $C_IF" >&2; exit 1; }
if docker exec cfx-c id conflux >/dev/null 2>&1; then
  echo "reset left the conflux account" >&2
  exit 1
fi
docker exec cfx-c test -x /usr/local/bin/conflux || { echo "reset removed conflux" >&2; exit 1; }
docker exec cfx-c conflux version >/dev/null || { echo "the conflux reset kept does not run" >&2; exit 1; }
code=0
docker exec cfx-c conflux status >/dev/null || code=$?
[ "$code" = 78 ] || { echo "status after reset exited $code, want 78: nothing configured" >&2; exit 1; }
docker exec cfx-c conflux reset || { echo "a second reset, with nothing left, failed" >&2; exit 1; }

say "reboot A: it must come back by itself, same identity"
docker restart cfx-a >/dev/null
wait_active cfx-a
docker exec cfx-a conflux status
[ "$(anchor_id cfx-a)" = "$A_ID" ] \
  || { echo "the identity changed across a reboot" >&2; exit 1; }
[ "$(anchord_creds cfx-a)" = "$want" ] \
  || { echo "after a reboot anchord runs with $(anchord_creds cfx-a); want $want" >&2; exit 1; }

# A daemon that dies is the supervisor's to restart, with no reboot and nothing typed.
# The Go tests hold shutdown to returning once anchord has gone; this is the whole path,
# a real anchord killed under a real systemd, until the anchor is back on the overlay.
# The readiness marker is withdrawn on the way down and written once the anchor is up,
# so a new pid with a marker beside it is the new anchor, not the old one's leftovers.
say "anchord dies on A: the supervisor brings it back, same identity, without a reboot"
A_PID=$(docker exec cfx-a pidof anchord)
docker exec cfx-a sh -c "kill -9 $A_PID"
SECONDS=0
while [ "$SECONDS" -lt 60 ]; do
  pid=$(docker exec cfx-a pidof anchord || true)
  if [ -n "$pid" ] && [ "$pid" != "$A_PID" ] && docker exec cfx-a test -f /var/lib/.conflux/run/ready; then
    echo "anchord $pid replaced $A_PID after ${SECONDS}s"
    break
  fi
  sleep 1
done
if [ -z "${pid:-}" ] || [ "$pid" = "$A_PID" ] || ! docker exec cfx-a test -f /var/lib/.conflux/run/ready; then
  echo "the supervisor did not bring anchord back after it died" >&2
  docker exec cfx-a journalctl -u conflux --no-pager -n 30 >&2 || true
  exit 1
fi
[ "$(anchor_id cfx-a)" = "$A_ID" ] \
  || { echo "the identity changed across a restart of anchord" >&2; exit 1; }
[ "$(anchord_creds cfx-a)" = "$want" ] \
  || { echo "the anchord brought back runs with $(anchord_creds cfx-a); want $want" >&2; exit 1; }
# Over B's IPv6, which is derived from its identity: back on the overlay is what this
# stage asks, and that address needs nothing from B but its record.
SECONDS=0
until docker exec cfx-a ping -c1 -W1 "$B6" >/dev/null 2>&1; do
  [ "$SECONDS" -lt 60 ] || { echo "A did not reach B again after anchord came back" >&2; exit 1; }
  sleep 1
done
echo "A reaches B again after ${SECONDS}s"

say "A exercises all 5 host-defense bindings (canary blackhole/banner, tarpit, mirage, redirect to B) and event watch"
# host-defense -kind redirect dials the target's overlay IPv6 address (B6), not its IPv4 alias.
start_bg cfx-b /tmp/hd-echo.pid python3 /usr/local/bin/e2e-probe.py tcp-echo "$B6" 18080 HONEYPOT-OK:
sleep 1
docker exec cfx-a sh -c 'rm -f /tmp/hd-watch.log; setsid conflux host-defense -watch >/tmp/hd-watch.log 2>&1 </dev/null & echo $! > /tmp/hd-watch.pid'
sleep 1
docker exec cfx-a conflux host-defense -add -id ci-cbh -kind canary -listen 127.0.0.1:19901 -action blackhole >/dev/null
docker exec cfx-a conflux host-defense -add -id ci-cban -kind canary -listen 127.0.0.1:19902 -action banner -banner 'CANARY-BANNER' >/dev/null
docker exec cfx-a conflux host-defense -add -id ci-tarpit -kind tarpit -listen 127.0.0.1:19903 -banner 'TARPIT-SLOW' -trickle-interval 200ms -trickle-bytes 2 -tiny-window >/dev/null
docker exec cfx-a conflux host-defense -add -id ci-mirage -kind mirage -listen 127.0.0.1:19904 -banners 'MIRAGE-ALPHA|MIRAGE-BETA' -rotate-interval 1s >/dev/null
docker exec cfx-a conflux host-defense -add -id ci-redir -kind redirect -listen 127.0.0.1:19905 -target "$B6" -target-port 18080 >/dev/null
docker exec cfx-a python3 /usr/local/bin/e2e-probe.py hd-test canary-blackhole 127.0.0.1 19901
docker exec cfx-a python3 /usr/local/bin/e2e-probe.py hd-test canary-banner 127.0.0.1 19902 CANARY-BANNER
docker exec cfx-a python3 /usr/local/bin/e2e-probe.py hd-test tarpit 127.0.0.1 19903 TARPIT-SLOW 300
docker exec cfx-a python3 /usr/local/bin/e2e-probe.py hd-test mirage 127.0.0.1 19904 MIRAGE-ALPHA MIRAGE-BETA
docker exec cfx-a python3 /usr/local/bin/e2e-probe.py hd-test redirect 127.0.0.1 19905 probe HONEYPOT-OK:probe
sleep 1
hd_watch=$(docker exec cfx-a cat /tmp/hd-watch.log)
for id in ci-cbh ci-cban ci-tarpit ci-mirage ci-redir; do
  grep -qF "$id" <<<"$hd_watch" \
    || { printf '%s\n' "$hd_watch" >&2; echo "host-defense -watch missed event for $id" >&2; exit 1; }
  docker exec cfx-a conflux host-defense -remove "$id" >/dev/null
done
hd_after=$(docker exec cfx-a conflux host-defense)
grep -q 'no active host-defense bindings' <<<"$hd_after" \
  || { printf '%s\n' "$hd_after" >&2; echo "host-defense still listed bindings after removal" >&2; exit 1; }
docker exec cfx-a python3 /usr/local/bin/e2e-probe.py hd-test refused 127.0.0.1 19901
kill_bg cfx-a /tmp/hd-watch.pid
kill_bg cfx-b /tmp/hd-echo.pid
docker exec cfx-a rm -f /tmp/hd-watch.log
echo "  all 5 host-defense decoys, watch stream, and removal verified"

say "B refuses conflicting exit flags and applies custom interface, security, rate-limit, crypto-gate, DNS stub, and renewal-lead flags"
mut_code=0
mut_out=$(docker exec cfx-b conflux up --serve-exit --use-exit 2>&1) || mut_code=$?
if [ "$mut_code" = 0 ] || ! grep -q 'serveExit and useExit are both set' <<<"$mut_out"; then
  printf '%s\n' "$mut_out" >&2
  echo "conflux up --serve-exit --use-exit exited $mut_code; want mutual-exclusion refusal" >&2
  exit 1
fi
docker exec cfx-b conflux up --interface cfxtun0 --low-latency --outbound-only \
  --crypto-gate-mode audit --crypto-gate-deny-plaintext --crypto-gate-min-tls 1.2 \
  --crypto-gate-require-pqc --crypto-gate-unknown allow --crypto-gate-exempt-dns \
  --crypto-gate-allow-ports 8080 --crypto-gate-match-taints "$TAINT" \
  --rate-limit-pps 1000 --rate-limit-flows 100 --rate-limit-syns 50 \
  --dns-listen 127.0.0.1:5353 --cred-renewal-lead 15m
B_IF=cfxtun0
b_status=$(docker exec cfx-b conflux status)
grep -qE 'interface[[:space:]]+cfxtun0' <<<"$b_status" \
  || { printf '%s\n' "$b_status" >&2; echo "B status does not show interface cfxtun0" >&2; exit 1; }
grep -qE 'dns[[:space:]]+127\.0\.0\.1:5353' <<<"$b_status" \
  || { printf '%s\n' "$b_status" >&2; echo "B status does not show dns 127.0.0.1:5353" >&2; exit 1; }
for label in "outbound" "renew lead" "rate limit" "crypto gate" "dns stub"; do
  grep -q "^  $label " <<<"$b_status" \
    || { printf '%s\n' "$b_status" >&2; echo "B status missing \"$label\" row" >&2; exit 1; }
done
b_udp=$(docker exec cfx-b ss -lunH)
grep -qE '127\.0\.0\.1:5353[[:space:]]' <<<"$b_udp" \
  || { printf '%s\n' "$b_udp" >&2; echo "UDP 127.0.0.1:5353 DNS stub is not listening on B" >&2; exit 1; }
docker exec cfx-b python3 /usr/local/bin/e2e-probe.py dns-query 127.0.0.1 5353 test.internal
start_bg cfx-b /tmp/out-b.pid python3 /usr/local/bin/e2e-probe.py tcp-echo 10.128.0.2 18090 INBOUND-OK:
start_bg cfx-a /tmp/out-a.pid python3 /usr/local/bin/e2e-probe.py tcp-echo 10.128.0.1 18091 OUTBOUND-OK:
out_ok=0
SECONDS=0
while [ "$SECONDS" -lt 45 ]; do
  if docker exec cfx-b python3 /usr/local/bin/e2e-probe.py tcp-client \
    10.128.0.1 18091 "hello" "OUTBOUND-OK:hello" >/dev/null 2>&1; then
    out_ok=1
    break
  fi
  sleep 1
done
[ "$out_ok" = 1 ] || { echo "B outbound to A:18091 failed with --outbound-only" >&2; exit 1; }
docker exec cfx-a python3 /usr/local/bin/e2e-probe.py tcp-client-fail 10.128.0.2 18090
docker exec cfx-b conflux up --no-outbound-only --no-crypto-gate --no-rate-limit --no-dns-listen --no-cred-renewal-lead
in_ok=0
SECONDS=0
while [ "$SECONDS" -lt 45 ]; do
  if docker exec cfx-a python3 /usr/local/bin/e2e-probe.py tcp-client \
    10.128.0.2 18090 "after-disable" "INBOUND-OK:after-disable" >/dev/null 2>&1; then
    in_ok=1
    break
  fi
  sleep 1
done
[ "$in_ok" = 1 ] || { echo "A inbound to B:18090 did not recover after disabling --outbound-only" >&2; exit 1; }
docker exec cfx-b python3 /usr/local/bin/e2e-probe.py dns-closed 127.0.0.1 5353 test.internal
kill_bg cfx-b /tmp/out-b.pid
kill_bg cfx-a /tmp/out-a.pid
echo "  DNS stub REFUSED/drop/closed and --outbound-only block/allow verified"

say "down leaves the registration, the configuration, and the service serving the channel"
docker exec cfx-b conflux down
[ "$(docker exec cfx-b systemctl is-enabled conflux.service)" = enabled ] \
  || { echo "down disabled the boot service" >&2; exit 1; }
[ "$(docker exec cfx-b systemctl is-active conflux.service)" = active ] \
  || { echo "down stopped the service, which serves the control channel with no anchor" >&2; exit 1; }
docker exec cfx-b test -S /run/conflux/control.sock \
  || { echo "down took the control channel with the anchor" >&2; exit 1; }
docker exec cfx-b sh -c 'test -f /var/lib/.conflux/conflux.json' \
  || { echo "down removed the configuration" >&2; exit 1; }
docker exec cfx-b sh -c 'test -f /var/lib/.conflux/manifest.b64' \
  || { echo "down removed the identity" >&2; exit 1; }
docker exec cfx-b sh -c "! ip link show $B_IF" >/dev/null 2>&1 \
  || { echo "down left the interface up" >&2; exit 1; }

say "start brings B back without a reboot, and without retyping anything"
B_BEFORE=$(anchor_id cfx-b)
docker exec cfx-b conflux start
for _ in $(seq 40); do
  docker exec cfx-b ip link show "$B_IF" >/dev/null 2>&1 && break
  sleep 1
done
docker exec cfx-b ip link show "$B_IF" >/dev/null 2>&1 \
  || { echo "start did not bring the interface back" >&2; exit 1; }
[ "$(anchor_id cfx-b)" = "$B_BEFORE" ] \
  || { echo "B's identity changed across down and start" >&2; exit 1; }

# Kept down through a reboot: the service comes back serving the channel and starts no anchor,
# until start.
say "down again: a reboot keeps B down, and start brings it back"
docker exec cfx-b conflux down
B_ID=$(anchor_id cfx-b)
# Whether the service's run since the reboot has said it is kept down: its own invocation's
# lines, so that the down's own restart, before the reboot, does not answer for it.
kept_down() {
  grep -qF 'kept down (conflux down)' <<<"$(docker exec cfx-b sh -c \
    'journalctl --no-pager _SYSTEMD_INVOCATION_ID="$(systemctl show -p InvocationID --value conflux)"')"
}
docker restart cfx-b >/dev/null
wait_active cfx-b
for _ in $(seq 20); do
  docker exec cfx-b test -S /run/conflux/control.sock && break
  sleep 1
done
docker exec cfx-b test -S /run/conflux/control.sock \
  || { echo "B serves no control channel after a reboot kept down" >&2; exit 1; }
# The supervisor says it keeps the machine down once it has read the mark, after which nothing
# would start the anchor; until it has, the interface's absence would prove nothing.
for _ in $(seq 20); do
  kept_down && break
  sleep 1
done
kept_down \
  || { docker exec cfx-b journalctl -u conflux --no-pager -n 30 >&2; echo "B's supervisor never said it was kept down after a reboot" >&2; exit 1; }
docker exec cfx-b sh -c "! ip link show $B_IF" >/dev/null 2>&1 \
  || { echo "a reboot brought B's anchor back after down" >&2; exit 1; }
docker exec cfx-b conflux start
[ "$(anchor_id cfx-b)" = "$B_ID" ] \
  || { echo "B's identity changed across down, a reboot and start" >&2; exit 1; }

say "uninstall removes everything"
docker exec cfx-b conflux uninstall --yes
docker exec cfx-b sh -c 'test ! -f /etc/systemd/system/conflux.service' \
  || { echo "the unit survived uninstall" >&2; exit 1; }
docker exec cfx-b sh -c 'test ! -L /etc/systemd/system/multi-user.target.wants/conflux.service' \
  || { echo "the unit's wants link survived uninstall" >&2; exit 1; }
docker exec cfx-b test ! -e /var/lib/.conflux || { echo "/var/lib/.conflux survived uninstall" >&2; exit 1; }
docker exec cfx-b test ! -e /usr/local/bin/conflux \
  || { echo "the installed executable survived uninstall" >&2; exit 1; }
docker exec cfx-b sh -c "! ip link show $B_IF" >/dev/null 2>&1 \
  || { echo "uninstall left the interface up" >&2; exit 1; }
if docker exec cfx-b id conflux >/dev/null 2>&1; then
  echo "uninstall left the account anchord ran as" >&2
  exit 1
fi

# D runs ephemeral: an anchor from a credential held in memory, in the foreground, that
# writes nothing of the machine's and leaves nothing when it stops -- first enrolled in
# memory, then from an alpha manifest piped in, killed outright and started again. Its anchord
# and anchorctl run from memory too, so no file of the pair is ever on disk. uninstall is
# refused while a run is live, and once the last has stopped it takes the run's account.

# EPH_ANCHORD is how the kernel names the executable of an anchord run from memory.
EPH_ANCHORD='/memfd:anchord*'

# pids_of is the processes on NODE whose executable matches PATTERN, as a case pattern.
pids_of() { # NODE PATTERN
  docker exec "$1" sh -c 'for p in /proc/[0-9]*; do
    case "$(readlink "$p/exe" 2>/dev/null)" in '"$2"') echo "${p#/proc/}";; esac
  done'
}

# eph_running is whether status on NODE reports an ephemeral anchor up: running, and not
# still starting, which a run is from taking its lock until its anchor has started.
# Read whole, then searched: a pipe into grep -q ends status on SIGPIPE, failing under pipefail.
eph_running() { grep -qE '^  running +from ' <<<"$(docker exec "$1" conflux status 2>/dev/null || true)"; }

# eph_gone waits for NODE to have no ephemeral root and no ephemeral anchord.
eph_gone() { # NODE WHAT
  for _ in $(seq 20); do
    if [ -z "$(pids_of "$1" "$EPH_ANCHORD")" ] && docker exec "$1" test ! -e /run/conflux-ephemeral; then
      return 0
    fi
    sleep 1
  done
  echo "$2 left its anchord or its root behind" >&2
  docker exec "$1" ls -la /run/conflux-ephemeral >&2 || true
  return 1
}

say "node D runs ephemeral: enrolled in memory, in the foreground, and nothing of the machine's written"
boot cfx-d
docker exec cfx-d sh -c "setsid conflux up --ephemeral --api '$API' --taint '$TAINT' --ipv4 10.128.0.4/24 \
  --peers '$NOWHERE' > /tmp/ephemeral.log 2>&1 &"
for _ in $(seq 60); do eph_running cfx-d && break; sleep 1; done
eph_running cfx-d || { docker exec cfx-d cat /tmp/ephemeral.log >&2; echo "D's ephemeral anchor never came up" >&2; exit 1; }
SECONDS=0
until docker exec cfx-a ping -c1 -W1 10.128.0.4 >/dev/null 2>&1; do
  [ "$SECONDS" -lt 120 ] || { docker exec cfx-d cat /tmp/ephemeral.log >&2; echo "A never reached D" >&2; exit 1; }
  sleep 1
done
echo "A reaches D after ${SECONDS}s"
for path in /var/lib/.conflux /etc/systemd/system/conflux.service; do
  docker exec cfx-d test ! -e "$path" || { echo "an ephemeral run made $path" >&2; exit 1; }
done
if [ -n "$(docker exec cfx-d sh -c 'find /run/conflux-ephemeral \
  \( -name manifest.b64 -o -name conflux.json -o -name state.json -o -name anchord.json \) 2>/dev/null')" ]; then
  echo "an ephemeral run wrote its credential or a configuration" >&2
  exit 1
fi
on_disk=$(docker exec cfx-d sh -c 'find / \( -path /proc -o -path /sys \) -prune -o -type f \
  \( -name anchord -o -name anchord.exe -o -name anchorctl \) -print')
[ -z "$on_disk" ] || { echo "an ephemeral run put its pair on disk: $on_disk" >&2; exit 1; }
d_creds=$(anchord_creds cfx-d '/memfd:anchord*')
want="uid=$(docker exec cfx-d id -u conflux-ephemeral) caps=0000000000001000 nnp=0"
echo "  anchord, from memory: $d_creds"
[ "$d_creds" = "$want" ] || { echo "D's ephemeral anchord runs with $d_creds, or not from memory; want $want" >&2; exit 1; }
D_IF=$(interface cfx-d)
[ -n "$D_IF" ] || { echo "D's status names no interface" >&2; exit 1; }
docker exec -e CONFLUX_EPHEMERAL=1 cfx-d conflux anchorctl status >/dev/null
dn_eph_code=0
dn_eph_out=$(docker exec cfx-d conflux datanode --ephemeral --data-dir /tmp/x 2>&1) || dn_eph_code=$?
if [ "$dn_eph_code" = 0 ] || ! grep -q -- '--ephemeral' <<<"$dn_eph_out"; then
  printf '%s\n' "$dn_eph_out" >&2
  echo "conflux datanode --ephemeral --data-dir exited $dn_eph_code; want refusal" >&2
  exit 1
fi

say "SIGTERM stops D cleanly: anchord, its interface and the root go, and the account stays"
for pid in $(pids_of cfx-d /usr/local/bin/conflux); do docker exec cfx-d sh -c "kill -TERM $pid"; done
eph_gone cfx-d "a stopped ephemeral run"
docker exec cfx-d sh -c "! ip link show $D_IF" >/dev/null 2>&1 \
  || { echo "a stopped ephemeral run left its interface up" >&2; exit 1; }
docker exec cfx-d id conflux-ephemeral >/dev/null \
  || { echo "the ephemeral account went with the run; it is kept until uninstall" >&2; exit 1; }
docker exec cfx-d grep -q 'Nothing of the run remains' /tmp/ephemeral.log \
  || { docker exec cfx-d cat /tmp/ephemeral.log >&2; echo "D did not say it stopped cleanly" >&2; exit 1; }

say "D runs ephemeral from a manifest piped in; killed outright, its anchord goes with it"
manifest=$(fetch_alpha)
log=$(mktemp)
printf '%s' "$manifest" | docker exec -i cfx-d conflux proxy --ephemeral --manifest - --no-ipv4 \
  8080=127.0.0.1:1 >"$log" 2>&1 &
for _ in $(seq 60); do eph_running cfx-d && break; sleep 1; done
eph_running cfx-d || { cat "$log" >&2; echo "D's piped ephemeral anchor never came up" >&2; exit 1; }
for pid in $(pids_of cfx-d /usr/local/bin/conflux); do docker exec cfx-d sh -c "kill -KILL $pid"; done
for _ in $(seq 10); do [ -z "$(pids_of cfx-d "$EPH_ANCHORD")" ] && break; sleep 1; done
[ -z "$(pids_of cfx-d "$EPH_ANCHORD")" ] \
  || { echo "a killed ephemeral run left anchord running" >&2; exit 1; }

say "the same credential again: what the killed run left is cleared, and it comes up"
printf '%s' "$manifest" | docker exec -i cfx-d conflux proxy --ephemeral --manifest - --no-ipv4 \
  8080=127.0.0.1:1 >"$log" 2>&1 &
for _ in $(seq 60); do eph_running cfx-d && break; sleep 1; done
eph_running cfx-d || { cat "$log" >&2; echo "D did not come up again after a kill" >&2; exit 1; }

# uninstall removes the account the run's anchord runs as, so it is refused while a run is
# live, and the run, its root, its account and conflux itself are left as they were.
say "uninstall is refused while D's ephemeral run is live, and removes nothing"
d_anchord=$(pids_of cfx-d "$EPH_ANCHORD")
[ -n "$d_anchord" ] || { echo "D's ephemeral run is up with no anchord running from memory" >&2; exit 1; }
code=0
out=$(docker exec cfx-d conflux uninstall --yes 2>&1) || code=$?
printf '%s\n' "$out"
[ "$code" = 2 ] || { echo "uninstall beside a live ephemeral run exited $code, want 2" >&2; exit 1; }
case $out in
  *"an ephemeral anchor is running"*) ;;
  *) echo "uninstall did not say an ephemeral run is live" >&2; exit 1 ;;
esac
eph_running cfx-d || { cat "$log" >&2; echo "the refused uninstall stopped D's ephemeral run" >&2; exit 1; }
[ "$(pids_of cfx-d "$EPH_ANCHORD")" = "$d_anchord" ] \
  || { echo "the refused uninstall touched the run's anchord" >&2; exit 1; }
docker exec cfx-d test -d /run/conflux-ephemeral || { echo "the refused uninstall removed the run's root" >&2; exit 1; }
docker exec cfx-d id conflux-ephemeral >/dev/null \
  || { echo "the refused uninstall removed the account the run's anchord runs as" >&2; exit 1; }
docker exec cfx-d test -x /usr/local/bin/conflux || { echo "the refused uninstall removed conflux" >&2; exit 1; }

for pid in $(pids_of cfx-d /usr/local/bin/conflux); do docker exec cfx-d sh -c "kill -INT $pid"; done
eph_gone cfx-d "an interrupted ephemeral run"
wait

say "D runs seed --ephemeral from the same manifest and stops cleanly"
printf '%s' "$manifest" | docker exec -i cfx-d conflux seed --ephemeral --port 4712 --manifest - >"$log" 2>&1 &
unset manifest
for _ in $(seq 60); do eph_running cfx-d && break; sleep 1; done
eph_running cfx-d || { cat "$log" >&2; echo "D's ephemeral seed never came up" >&2; exit 1; }
for pid in $(pids_of cfx-d /usr/local/bin/conflux); do docker exec cfx-d sh -c "kill -INT $pid"; done
eph_gone cfx-d "an ephemeral seed run"
wait
rm -f "$log"

say "with the run stopped, uninstall removes the ephemeral account"
docker exec cfx-d conflux uninstall --yes
if docker exec cfx-d id conflux-ephemeral >/dev/null 2>&1; then
  echo "the conflux-ephemeral account survived uninstall" >&2
  exit 1
fi

say "all assertions passed"
