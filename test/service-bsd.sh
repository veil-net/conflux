#!/bin/sh
# The boot service on FreeBSD and OpenBSD, against rc, as root in a VM CI boots for it.
#
#   test/service-bsd.sh CONFLUX
#
# What test/service.sh is for systemd and test/service-host.sh for launchd and the SCM:
# install registers and starts nothing; in userspace anchord runs as conflux's own account
# -- conflux on FreeBSD, _conflux on OpenBSD -- made the first time it is needed; a TUN and
# a port only root may bind keep it root, saying why; and uninstall leaves nothing behind,
# the account included. Nothing is enrolled: the configuration names an API that accepts
# and answers nothing, so anchord stays up while the enrolment waits. Before all of it,
# install.sh installs the published release with the base system's own tools, as the
# platforms legs install it elsewhere: `latest`, or the release CONFLUX_VERSION names.
# CONFLUX_VERSION is install.sh's own setting, and CI gives it `dev-latest` for a hand-run with
# channel=dev-latest. POSIX sh, which is what both have.
set -eu

CONFLUX=${1:?usage: test/service-bsd.sh CONFLUX}

say() { printf '\n== %s\n' "$*"; }
fail() { echo "$*" >&2; exit 1; }

case "$(uname -s)" in
  FreeBSD) os=freebsd account=conflux script=/usr/local/etc/rc.d/conflux log=/var/log/messages ;;
  OpenBSD) os=openbsd account=_conflux script=/etc/rc.d/conflux log=/var/log/daemon ;;
  *) fail "service-bsd.sh is for FreeBSD and OpenBSD" ;;
esac

state=/var/db/.conflux
priv=$state/anchord.priv

rc() { # VERB
  if [ "$os" = freebsd ]; then service conflux "$1"; else rcctl "$1" conflux; fi
}

# install.sh as a person runs it, against the published release it is asked for: the script on
# stdin, as root, with root's own PATH and nothing on it to download with but the base system's
# client -- curl and wget, where a package put them, are set aside for the leg -- so FreeBSD's
# fetch or OpenBSD's ftp downloads, and the base system's own tool checks the digest. Run
# again, it finds the release's conflux already there. The build under test goes over it below.
#
# The first run is asked again while it says it could not download the release: a dev build
# deletes dev-latest and publishes it again, and for half a minute there is none to install,
# or one whose files are still arriving. Twenty tries at most, fifteen seconds apart; any
# other refusal fails the leg at once.
tag=${CONFLUX_VERSION:-latest}
say "install.sh installs the $tag release with the base system's own tools"
installer=$(dirname "$0")/../install.sh
(
  PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
  export PATH
  aside=""
  restore_aside() {
    for p in $aside; do
      if [ -e "$p.aside" ] || [ -L "$p.aside" ]; then
        mv "$p.aside" "$p"
      fi
    done
    aside=""
  }
  trap restore_aside EXIT
  for c in curl wget; do
    while p=$(command -v "$c"); do
      case " $aside " in *" $p "*) fail "$p is still found after it was set aside" ;; esac
      mv "$p" "$p.aside" || fail "could not set $p aside"
      aside="$aside $p"
    done
  done
  tries=0
  until out=$(sh < "$installer" 2>&1); do
    printf '%s\n' "$out" >&2
    tries=$((tries + 1))
    case $out in
      *'could not download'*) [ "$tries" -lt 20 ] || fail "install.sh could not download the $tag release in twenty tries" ;;
      *) fail "install.sh did not install the $tag release" ;;
    esac
    sleep 15
  done
  printf '%s\n' "$out"
  [ "$(command -v conflux)" = /usr/local/bin/conflux ] ||
    fail "conflux is $(command -v conflux || echo nowhere) on PATH, not /usr/local/bin/conflux"
  conflux version || fail "the conflux install.sh installed does not run"
  again=$(sh < "$installer") || fail "install.sh, run again, failed"
  printf '%s\n' "$again"
  case $again in
    *"is already the $tag release"*) ;;
    *) fail "install.sh, run again, did not find the $tag release already installed" ;;
  esac
  restore_aside
)

# FreeBSD's conflux runs the Go Cryptographic Module in FIPS 140-3 mode, here on the kernel it
# ships for, held to the half of make buildcheck that needs no Go, which this VM has none of, by
# the script buildcheck runs (scripts/fips-check.sh, which reads the module from the Makefile the
# VM is handed): `version` names the module, its integrity check passes as it starts, and with
# the mode switched off it refuses, exit 70, rather than run without it. OpenBSD's is built
# without it, which the module refuses to run on. Each answer is read whole, then searched.
if [ "$os" = freebsd ]; then
  say "conflux runs in FIPS 140-3 mode, its integrity check verified, and refuses to run with the mode off"
  sh "$(dirname "$0")/../scripts/fips-check.sh" "$CONFLUX" || fail "conflux does not run in FIPS 140-3 mode as its build must"
else
  say "conflux reports that its build carries no Go Cryptographic Module"
  v=$("$CONFLUX" version) || fail "conflux version failed"
  printf '%s\n' "$v" | grep -qx 'fips140 off, this build carries no frozen Go Cryptographic Module' ||
    fail "conflux version does not say its build carries no module:
$v"
fi

# The certificate toolkit makes artifacts other people rely on, so it runs only where the
# module does: FreeBSD makes and checks an ML-DSA certificate, OpenBSD refuses with 70.
say "conflux cert runs where the module does, and refuses where it does not"
certs=$(mktemp -d)
trap 'rm -rf "${certs:-}"' EXIT
if [ "$os" = freebsd ]; then
  "$CONFLUX" cert genkey --out "$certs/k.pem" || fail "cert genkey failed"
  "$CONFLUX" cert selfsign --key "$certs/k.pem" --subject CN=bsd.test --profile server --out "$certs/c.pem" ||
    fail "cert selfsign failed"
  "$CONFLUX" cert verify "$certs/c.pem" --ca "$certs/c.pem" --name bsd.test --require-pq >/dev/null ||
    fail "a self-signed ML-DSA certificate does not verify"
else
  code=0
  "$CONFLUX" cert genkey --out "$certs/k.pem" 2>/dev/null || code=$?
  [ "$code" = 70 ] || fail "cert genkey on a build without the module exited $code, not 70"
  [ ! -e "$certs/k.pem" ] || fail "cert genkey wrote a key on a build without the module"
fi
rm -rf "$certs"

# A run cut short leaves its registration behind; a fresh VM has none to remove.
"$CONFLUX" uninstall --yes >/dev/null 2>&1 || true

# Run from where install.sh puts it, so that uninstall's removal of it is seen below: the
# build under test, over the release install.sh put there.
cp "$CONFLUX" /usr/local/bin/conflux
CONFLUX=/usr/local/bin/conflux

# An API that accepts and never answers: the base system's nc holds each connection, so an
# enrolment waits out its timeout and anchord stays up while it does.
nc -k -l 127.0.0.1 9443 </dev/null >/dev/null 2>&1 &
silent=$!
trap 'kill "$silent" 2>/dev/null || true' EXIT

say "install registers and starts nothing"
"$CONFLUX" install
[ -x "$script" ] || fail "install wrote no rc script at $script"
if [ "$os" = freebsd ]; then
  [ "$(sysrc -n conflux_enable)" = YES ] || fail "install did not enable the service"
else
  rcctl ls on | grep -qx conflux || fail "install did not enable the service"
fi
if pgrep -f 'conflux serve' >/dev/null; then
  fail "install started the service; it must only register"
fi

say "status: registered, nothing to start"
code=0
"$CONFLUX" status || code=$?
[ "$code" = 78 ] || fail "status exited $code with no configuration, want 78"

# configure writes a configuration conflux could have written, with any more fields.
configure() { # MODE [FIELDS]
  extra='"proxies":["8080=127.0.0.1:3000"],'
  [ "$1" = tun ] && extra=''
  (umask 077; printf '%s\n' "{\"version\":1,\"mode\":\"$1\",$extra${2:+$2,}\"taints\":[\"cfx-service-bsd\"],\"apiBaseUrl\":\"https://127.0.0.1:9443\",\"createdAt\":\"2026-01-01T00:00:00Z\",\"updatedAt\":\"2026-01-01T00:00:00Z\"}" \
    > /var/db/.conflux/conflux.json)
}

# started starts the service afresh and waits for the record of what the supervisor
# started anchord as, which it writes once anchord is running.
started() {
  rc stop >/dev/null 2>&1 || true
  rm -f "$priv"
  rc start >/dev/null
  i=0
  while [ "$i" -lt 120 ]; do
    [ -s "$priv" ] && { cat "$priv"; return 0; }
    sleep 0.5
    i=$((i + 1))
  done
  tail -n 30 "$log" >&2 || true
  fail "the supervisor recorded no anchord"
}

say "in userspace anchord runs as $account, with no privilege"
configure proxy
got=$(started)
echo "  anchord: $got"
case $got in
  *'"account":true'*"\"as\":\"$account\""*) ;;
  *) fail "anchord did not run as $account" ;;
esac
id "$account" >/dev/null || fail "no $account account was made"

# The process itself, while the enrolment it waits on holds it up.
i=0
user=""
while [ "$i" -lt 60 ]; do
  # One -o for each column: FreeBSD's ps, as POSIX has it, takes everything after the
  # first = as that column's header, the rest of the list included.
  user=$(ps -ax -o user= -o command= | awk '$2 ~ /\/anchord$/ && $3 == "-socket" { print $1; exit }')
  [ -n "$user" ] && break
  sleep 0.5
  i=$((i + 1))
done
[ "$user" = "$account" ] || fail "the running anchord is ${user:-not there}'s, want $account's"

[ "$(stat -f '%Sp %Su %Sg' "$state")" = "drwx--x--- root $account" ] \
  || fail "the state directory is $(stat -f '%Sp %Su %Sg' "$state"), want root's with $account let through"
[ "$(stat -f '%Su' "$state/anchor")" = "$account" ] || fail "anchord's directory is not $account's"
[ "$(stat -f '%Sp %Su' /var/db/.conflux/run/token)" = "-rw------- root" ] || fail "the token is not root's alone"

# OpenBSD's rc.subr runs conflux through su(1) under the login class named after its script,
# which conflux writes with the daemon class's open files, 1024, raised. OpenBSD shows no other
# process's limits, so what is asked is what that su gives: the supervisor's limit, which is
# what anchord is started with.
if [ "$os" = openbsd ]; then
  say "conflux runs under a login class of its own, with its open files raised"
  [ -f /etc/login.conf.d/conflux ] || fail "install wrote no login class at /etc/login.conf.d/conflux"
  class=$(rcctl get conflux class)
  [ "$class" = conflux ] || fail "rc.subr runs conflux under the $class class, not its own"
  files=$(su -fl -c conflux -s /bin/sh root -c 'ulimit -n')
  echo "  open files: $files"
  [ "$files" -gt 1024 ] || fail "the conflux class gives $files open files, no more than the daemon class"
fi

# Every start puts the registration back to what conflux writes, and writes none of it that
# is that already: the rc script, rc.conf, which is the administrator's, and OpenBSD's login
# class keep their inode and their mtime across a restart.
say "a start rewrites nothing of the registration that is already conflux's"
kept="$script /etc/rc.conf"
[ "$os" = openbsd ] && kept="$script /etc/rc.conf.local /etc/login.conf.d/conflux"
before=$(for f in $kept; do stat -f '%i %m %N' "$f"; done)
sleep 1
started >/dev/null
after=$(for f in $kept; do stat -f '%i %m %N' "$f"; done)
[ "$before" = "$after" ] || fail "a start rewrote the registration:
$before
$after"

# A port below 1024 is root's on both, and a TUN is root's: anchord stays root for each,
# and says why.
say "a port only root may bind keeps anchord root"
configure proxy '"port":80'
got=$(started)
echo "  anchord: $got"
case $got in
  *'"account":false'*'reserved for root'*) ;;
  *) fail "anchord with port 80 is not root, or does not say why" ;;
esac

say "a TUN keeps anchord root"
configure tun
got=$(started)
echo "  anchord: $got"
case $got in
  *'"account":false'*'only root can open a tun'*) ;;
  *) fail "anchord with a TUN is not root, or does not say why" ;;
esac
rc stop >/dev/null 2>&1 || true

# anchor has nothing to capture with here, so conflux refuses the observer before it asks
# for anything, and a configuration asking for one is refused by the supervisor too.
say "observing is refused: there is no capture here"
code=0
out=$("$CONFLUX" observe 2>&1) || code=$?
echo "  $out"
[ "$code" = 2 ] || fail "conflux observe exited $code here, want 2"
case $out in
  *"no capture"*) ;;
  *) fail "conflux observe does not say there is no capture here" ;;
esac
code=0
out=$("$CONFLUX" up --observe --no-ipv4 2>&1) || code=$?
[ "$code" != 0 ] || fail "conflux up --observe succeeded here, want refusal"
case $out in
  *"no capture"*) ;;
  *) fail "conflux up --observe does not say there is no capture here (exit $code)" ;;
esac

# An ephemeral run killed outright leaves its anchord on the BSDs, where nothing can ask at the
# start for it to end with conflux, and the next ephemeral run stops it. The API answers
# nothing, so anchord is up and the run waits on its enrolment when it is killed.
say "an ephemeral run killed outright: the next one stops the anchord it left"
eroot=/var/run/conflux-ephemeral
eph_start() {
  "$CONFLUX" proxy --ephemeral --api https://127.0.0.1:9443 --no-ipv4 --taint cfx-bsd 8080=127.0.0.1:1 \
    >/tmp/ephemeral.log 2>&1 &
  eph=$!
}
eph_pid() {
  for _ in $(seq 60); do
    if [ -s "$eroot/run/anchord.pid" ]; then head -1 "$eroot/run/anchord.pid"; return 0; fi
    sleep 1
  done
  return 1
}
eph_start
first=$(eph_pid) || { cat /tmp/ephemeral.log >&2; fail "the ephemeral run never recorded its anchord"; }
kill -9 "$eph"
sleep 2
kill -0 "$first" 2>/dev/null || fail "anchord went with the killed run, which nothing on $os arranges"
eph_start
for _ in $(seq 60); do kill -0 "$first" 2>/dev/null || break; sleep 1; done
if kill -0 "$first" 2>/dev/null; then
  cat /tmp/ephemeral.log >&2
  fail "the next ephemeral run did not stop the anchord a killed one left"
fi
kill -INT "$eph"
wait "$eph" 2>/dev/null || true
for _ in $(seq 20); do [ ! -e "$eroot" ] && break; sleep 1; done
[ ! -e "$eroot" ] || fail "the ephemeral run left $eroot behind"
eaccount=$(printf '%s' "$account" | sed 's/conflux$/conflux-ephemeral/')
id "$eaccount" >/dev/null 2>&1 || fail "no $eaccount account was made for the ephemeral run"

say "uninstall leaves nothing"
"$CONFLUX" uninstall --yes
[ ! -e "$script" ] || fail "the rc script survived uninstall"
[ ! -e "$state" ] || fail "$state survived uninstall"
[ ! -e "$CONFLUX" ] || fail "$CONFLUX, the installed executable, survived uninstall"
if [ "$os" = freebsd ]; then
  ! grep -q '^conflux_' /etc/rc.conf || fail "uninstall left conflux in /etc/rc.conf"
else
  ! grep -qs '^conflux_' /etc/rc.conf.local || fail "uninstall left conflux in /etc/rc.conf.local"
fi
if id "$eaccount" >/dev/null 2>&1; then
  fail "the $eaccount account survived uninstall"
fi
if id "$account" >/dev/null 2>&1; then
  fail "the $account account survived uninstall"
fi

if [ "$os" = openbsd ]; then
  say "uninstall removes the login class"
  [ ! -e /etc/login.conf.d/conflux ] || fail "the login class survived uninstall"
fi

say "all assertions passed"
