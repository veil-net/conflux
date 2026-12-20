#!/usr/bin/env bash
# The boot service on macOS and Windows, against the real service manager.
#
#   test/service-host.sh CONFLUX     (as root on macOS; as Administrator on Windows)
#
# What test/service.sh is for systemd: install starts the service serving the control channel
# with nothing to run, status and down answer for it, down keeps the service serving and the
# anchor stopped, a userspace anchord runs as
# an account of its own -- _conflux on macOS, LOCAL SERVICE on Windows -- an observing one
# captures as that account, given only what the capture needs, and uninstall leaves nothing
# behind: launchd's disabled database, the SCM's entry, the account and the BPF devices'
# access included. The configurations name an API that answers nothing, but for the observing
# leg's: the observer runs only under a credential, so that leg enrols one anonymous alpha
# credential at $VEILNET_API, in a random taint, and nothing else is enrolled. It needs no
# anchor, and takes seconds. It runs on the machine itself, which is why it is for a CI runner
# that is thrown away afterwards.
#
# bash 3.2, which is what a Mac has, and Git Bash on Windows.
set -euo pipefail

# Nothing here pipes a command into grep -q: grep stops at its first match, the command still
# writing is then ended by SIGPIPE, and under pipefail that fails the line however right its
# output was. Each answer is read whole, then searched (grep -q PATTERN <<<"$(COMMAND)").

CONFLUX=${1:?usage: test/service-host.sh CONFLUX}

say() { printf '\n== %s\n' "$*"; }
fail() { echo "$*" >&2; exit 1; }

case "$(uname -s)" in
  Darwin) os=darwin ;;
  MINGW* | MSYS* | CYGWIN*) os=windows ;;
  *) fail "service-host.sh is for macOS and Windows; systemd has test/service.sh" ;;
esac

LABEL=org.veilnet.conflux

# The API the observing leg enrols its one anonymous alpha credential at,
# https://api.veilnet.com.au when unset.
API=${VEILNET_API:-https://api.veilnet.com.au}

# logs prints what the service wrote to the system's log: the unified log, which a logger(1)
# the supervisor started fills on macOS, and the Application event log, under conflux's own
# source, on Windows.
logs() {
  if [ "$os" = darwin ]; then
    log show --last 15m --style compact --predicate 'process == "logger"' 2>/dev/null
  else
    powershell.exe -NoProfile -Command "Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='conflux'} -MaxEvents 500 -ErrorAction SilentlyContinue | Sort-Object TimeCreated | ForEach-Object { \$_.Message }" 2>/dev/null
  fi
}

# What a failed check would leave running or behind: the start waiting in the background, an
# ephemeral run still up, and its log.
starting=""
eph=""
elog=""
cleanup() {
  [ -z "$eph" ] || kill "$eph" 2>/dev/null || true
  [ -z "$starting" ] || kill "$starting" 2>/dev/null || true
  [ -z "$elog" ] || rm -f "$elog"
}
trap cleanup EXIT

# running is whether the service is: install starts it, and down keeps it running, serving the
# channel. The SCM answers START_PENDING until the supervisor says it runs, which is waited out.
running() {
  if [ "$os" = darwin ]; then
    # Root's down boots the job out and bootstraps it again, which returns before launchd has
    # spawned it: that start is waited out, as a pending start is on Windows.
    for _ in $(seq 40); do
      grep -q 'state = running' <<<"$(launchctl print "system/$LABEL" 2>/dev/null)" && return 0
      sleep 0.5
    done
    return 1
  fi

  local state=""
  for _ in $(seq 40); do
    state=$(sc.exe query conflux 2>/dev/null || true)
    grep -q START_PENDING <<<"$state" || break
    sleep 0.5
  done
  grep -q RUNNING <<<"$state"
}

# service_pid is the process the service runs as, nothing where none runs. Read whole, as the
# rule above says, so that awk ending at its match ends no writer.
service_pid() {
  if [ "$os" = darwin ]; then
    awk '$1 == "pid" && $2 == "=" { print $3; exit }' <<<"$(launchctl print "system/$LABEL" 2>/dev/null || true)"
  else
    awk '$1 == "PID" { print $3; exit }' <<<"$(sc.exe queryex conflux 2>/dev/null | tr -d '\r' || true)"
  fi
}

# launches is how many times launchd has spawned the job since it was bootstrapped, nothing
# where launchctl print names no count, which up_after_down takes for a failure rather than
# a check passed unseen.
launches() {
  awk '$1 == "runs" && $2 == "=" { print $3; exit }' <<<"$(launchctl print "system/$LABEL" 2>/dev/null || true)"
}

# up_after_down is root's down seen through: down restarts the service, so it runs again as
# another process than before, and still as that one past launchd's ThrottleInterval (5s), so
# that a supervisor that dies again and again at the restart is not taken for one that ran on.
# On macOS, where down bootstraps the job afresh, it is also the first process launchd spawned,
# so that one that died once, quicker than a look, and was spawned again is caught too; the SCM
# keeps no such count, and on Windows that one is not.
up_after_down() {
  local before=$1 now="" end=$((SECONDS + 20)) runs=""
  while [ "$SECONDS" -lt "$end" ]; do
    if running; then
      now=$(service_pid)
      [ -n "$now" ] && [ "$now" != "$before" ] && break
    fi
    now=""
    sleep 0.5
  done
  [ -n "$now" ] || return 1
  if [ "$os" = darwin ]; then
    runs=$(launches)
    [ -n "$runs" ] || { echo "  launchctl print names no runs count" >&2; return 1; }
    echo "  launchd spawned the job $runs time(s) since down"
    [ "$runs" = 1 ] || return 1
  fi
  sleep 6
  running && [ "$(service_pid)" = "$now" ]
}

# A run cut short leaves its registration behind; a fresh runner has none to remove.
"$CONFLUX" uninstall --yes >/dev/null 2>&1 || true

# Run from where the installer puts it, and on Windows on the machine's Path as install.ps1
# puts it, so that uninstall's removal of both is seen below.
if [ "$os" = darwin ]; then
  installed=/usr/local/bin/conflux
else
  pf=$(powershell.exe -NoProfile -Command '[Environment]::GetFolderPath("ProgramFiles")' | tr -d '\r')
  installed="$(cygpath -u "$pf")/conflux/conflux.exe"
fi
mkdir -p "$(dirname "$installed")"
cp "$CONFLUX" "$installed"
CONFLUX=$installed
if [ "$os" = windows ]; then
  # Preserve REG_EXPAND_SZ and unexpanded %SystemRoot% entries, as install.ps1 does.
  # shellcheck disable=SC2016 # PowerShell's variables, for PowerShell to expand
  powershell.exe -NoProfile -Command '$d = Join-Path ([Environment]::GetFolderPath("ProgramFiles")) conflux; $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Control\Session Manager\Environment", $true); try { $p = $k.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); $kind = $k.GetValueKind("Path"); if (($p -split ";") -notcontains $d) { $k.SetValue("Path", ($p.TrimEnd(";") + ";" + $d), $kind) } } finally { $k.Close() }'
fi

# With nothing configured, install starts the service all the same, and its supervisor stays up
# serving the control channel: on macOS the socket, root's, the control group's, 0660; on Windows
# the pipe.
say "install registers, and the service serves the channel with nothing to start"
"$CONFLUX" install

if [ "$os" = darwin ]; then
  [ -f "/Library/LaunchDaemons/$LABEL.plist" ] || fail "install wrote no plist"
  launchctl print "system/$LABEL" >/dev/null 2>&1 || fail "install did not start the job"
  sock=""
  for _ in $(seq 40); do
    sock=$(stat -f '%HT %Lp %Su %Sg' /var/run/conflux/control.sock 2>/dev/null || true)
    [ -n "$sock" ] && break
    sleep 0.5
  done
  [ "$sock" = "Socket 660 root conflux-control" ] || { logs >&2; fail "the control socket is ${sock:-missing}, want Socket 660 root conflux-control"; }
  dscl . -read /Groups/conflux-control >/dev/null 2>&1 || fail "install made no control group"
else
  running || { sc.exe query conflux >&2; fail "the service is not registered and running"; }
  piped=1
  for _ in $(seq 40); do
    powershell.exe -NoProfile -Command 'if (Test-Path "\\.\pipe\conflux-control") { exit 0 } else { exit 1 }' && { piped=0; break; }
    sleep 0.5
  done
  [ "$piped" = 0 ] || { logs >&2; fail "the service serves no control pipe"; }
  net localgroup "Conflux Control" >/dev/null || fail "install made no control group"
  # Restarted when it stops with an error as well as when it dies: the supervisor's exit 1.
  sc.exe qfailureflag conflux | grep 'NONCRASH_FAILURES *: *TRUE' >/dev/null \
    || { sc.exe qfailureflag conflux >&2; fail "recovery does not cover a service that stops with an error"; }
  [ "$(sc.exe qfailure conflux | grep -c RESTART)" -ge 3 ] \
    || { sc.exe qfailure conflux >&2; fail "the recovery actions are not the three restarts"; }
  # Its own SID, and nobody but SYSTEM and the Administrators allowed to start, stop or change it.
  grep -q 'UNRESTRICTED' <<<"$(sc.exe qsidtype conflux)" || { sc.exe qsidtype conflux >&2; fail "the service has no SID of its own"; }
  # The DACL alone: sdshow prints the SACL after it, the SCM's default audit entry, which
  # conflux sets no part of.
  sd=$(sc.exe sdshow conflux | tr -d '\r\n ')
  dacl=${sd%%S:*}
  [ "$dacl" = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)' ] \
    || fail "the service's DACL is $dacl (of $sd)"
fi

say "status: running, nothing to start"
code=0
out=$("$CONFLUX" status 2>&1) || code=$?
printf '%s\n' "$out"
[ "$code" = 78 ] || fail "status exited $code with no configuration, want 78"
case "$out" in
  *"service      running"*) ;;
  *) fail "status does not say the service is running" ;;
esac

say "down on a service with nothing to start"
pid=$(service_pid)
"$CONFLUX" down || fail "down failed on a service with nothing to start"

up_after_down "$pid" || fail "down stopped the service, which serves the control channel with no anchor"

if [ "$os" = darwin ]; then
  root="/Library/Application Support/.conflux"
else
  # Git Bash imports Windows's variables upper-cased; the fallback is Windows's default.
  root="$(cygpath -u "${PROGRAMDATA:-C:\\ProgramData}")/.conflux"
fi

# A configuration conflux could have written, with an API that answers nothing: the
# supervisor starts anchord, records what it started it as, and retries the enrolment.
# The record is read rather than the process, which lives only as long as a try. start, which
# withdraws the down, waits for an anchor that cannot come up here, so it is left to wait in
# the background and stopped once the record is read.
say "in userspace anchord runs as an account of its own"
(umask 077; printf '%s\n' '{"version":1,"mode":"proxy","proxies":["8080=127.0.0.1:3000"],"taints":["cfx-service-host"],"apiBaseUrl":"https://192.0.2.1:9","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"}' > "$root/conflux.json")
"$CONFLUX" start >/dev/null 2>&1 &
starting=$!
if [ "$os" = darwin ]; then
  account='"as":"_conflux"'
  who='starting anchord as _conflux, with no privilege'
else
  account='LOCAL SERVICE'
  who='starting anchord as NT AUTHORITY\LOCAL SERVICE, with no privilege'
fi
priv=""
for _ in $(seq 120); do
  priv=$(cat "$root/anchord.priv" 2>/dev/null || true)
  [ -n "$priv" ] && break
  sleep 0.5
done
echo "  anchord: $priv"
case $priv in
  *'"account":true'*"$account"*) ;;
  *) fail "anchord did not run as its own account: ${priv:-nothing was recorded}" ;;
esac

# The record says what anchord was started as. The supervisor enrols only once anchord has
# answered an authenticated call on the socket it made, so "enrolling" after that start is
# anchord serving as its own account, not merely started as it.
for _ in $(seq 120); do
  grep -q 'enrolling' <<<"$(logs)" && break
  sleep 0.5
done
grep -qF "$who" <<<"$(logs)" || { logs >&2; fail "the system log does not say anchord started as its own account"; }
grep -q 'enrolling' <<<"$(logs)" || { logs >&2; fail "anchord never answered on its socket as its own account"; }
kill "$starting" 2>/dev/null || true
wait "$starting" 2>/dev/null || true
starting=""
pid=$(service_pid)
"$CONFLUX" down || fail "down failed on a running service"
up_after_down "$pid" || fail "down stopped the service with the anchor"
[ -e "$root/down" ] || fail "down did not keep the machine down"

# Observing alone comes all the way up, under the credential the observer runs as: one
# anonymous alpha enrolment in a random taint at the API the embedded anchord is pinned to,
# and start waits for the observer as it waits for an anchor. As its own account, with the
# capture and nothing else: on macOS the BPF devices given to its group by the supervisor, on
# Windows LOCAL SERVICE's own leave to start the trace session.
say "observing alone, anchord captures as its own account"
taint=cfx-host-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n')
(umask 077; printf '{"version":1,"mode":"observe","observer":{},"taints":["%s"],"apiBaseUrl":"%s","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"}\n' "$taint" "$API" > "$root/conflux.json")
if [ "$os" = darwin ]; then
  capture=bpf
  who='_conflux, with read access to /dev/bpf*, for the observer'
else
  capture=etw
  who='NT AUTHORITY\LOCAL SERVICE, with no privilege'
fi
"$CONFLUX" start || { logs >&2; fail "the observer did not come up"; }
out=$("$CONFLUX" status)
printf '%s\n' "$out"
case $out in
  *"observer     $capture,"*) ;;
  *) logs >&2; fail "status does not show the observer capturing with $capture" ;;
esac
case $out in
  *"anchord      $who"*) ;;
  *) fail "anchord does not observe as its own account with only the capture" ;;
esac
[ -s "$root/manifest.b64" ] || fail "the observer is capturing, and there is no credential it runs under"
if [ "$os" = darwin ]; then
  bpf=$(stat -f '%Sg %Sp' /dev/bpf0)
  [ "$bpf" = "_conflux crw-r-----" ] || fail "/dev/bpf0 is $bpf while _conflux observes, want _conflux crw-r-----"
fi
"$CONFLUX" down || fail "down failed on an observing service"

# An ephemeral run killed outright: on Windows its anchord goes with it, in its job; on macOS
# nothing can ask at the start, so it is left, and the next ephemeral run stops it. The API
# answers nothing, so anchord is up and the run waits on its enrolment when it is killed.
say "an ephemeral run killed outright, and what becomes of its anchord"
if [ "$os" = darwin ]; then
  eroot=/var/run/conflux-ephemeral
else
  # The running account's temporary directory, as Windows gives it to conflux.
  eroot="$(cygpath -u "$(powershell.exe -NoProfile -Command '[IO.Path]::GetTempPath()' | tr -d '\r')")/conflux-ephemeral"
fi
eph_start() { # LOG
  : >"$1"
  "$CONFLUX" proxy --ephemeral --api https://192.0.2.1:9 --no-ipv4 --taint cfx-host 8080=127.0.0.1:1 >"$1" 2>&1 &
  eph=$!
}
eph_pid() { # LOG -- waits for anchord to be serving and recorded, and prints its pid
  for _ in $(seq 60); do
    # Wait until conflux reaches enrolment (after waitReady), not just anchord.pid: killing
    # conflux before anchord finishes its startup log lines closes its stderr pipe and ends
    # anchord with SIGPIPE.
    if [ -s "$eroot/run/anchord.pid" ] && grep -Fq "enrolling, into memory alone" "$1" 2>/dev/null; then
      head -1 "$eroot/run/anchord.pid" | tr -d '\r'
      return 0
    fi
    sleep 1
  done
  return 1
}
alive() { # PID
  if [ "$os" = darwin ]; then kill -0 "$1" 2>/dev/null; else grep -qi anchord <<<"$(tasklist //FI "PID eq $1" 2>/dev/null)"; fi
}
elog=$(mktemp)
eph_start "$elog"
first=$(eph_pid "$elog") || { cat "$elog" >&2; fail "the ephemeral run never recorded its anchord"; }
if [ "$os" = darwin ]; then
  kill -9 "$eph"
  eph=""
  sleep 2
  alive "$first" || { cat "$elog" >&2; fail "anchord went with the killed run on macOS, which nothing there arranges"; }
  eph_start "$elog"
  for _ in $(seq 60); do alive "$first" || break; sleep 1; done
  alive "$first" && { cat "$elog" >&2; fail "the next ephemeral run did not stop the anchord a killed one left"; }
  second=$(eph_pid "$elog") || { cat "$elog" >&2; fail "the next ephemeral run never recorded its anchord"; }
  [ "$second" != "$first" ] || fail "the next run reports the killed one's anchord as its own"
  kill -INT "$eph"
  wait "$eph" 2>/dev/null || true
  eph=""
else
  # This run's conflux alone, by its Windows pid: the service's runs as conflux.exe too.
  taskkill //F //PID "$(cat "/proc/$eph/winpid")" >/dev/null
  eph=""
  for _ in $(seq 20); do alive "$first" || break; sleep 1; done
  alive "$first" && fail "anchord outlived the ephemeral run that was killed; its job should have ended it"
  wait 2>/dev/null || true
fi
rm -f "$elog"
# A run stopped with Ctrl-C removes its root; a killed one leaves it to the next run, or to
# uninstall, which must remove it below.
if [ "$os" = darwin ]; then
  [ ! -e "$eroot" ] || fail "the ephemeral run stopped with Ctrl-C left $eroot behind"
else
  [ -e "$eroot" ] || fail "the killed ephemeral run left no root, so uninstall's removal of one goes untested"
fi

say "uninstall leaves nothing"
"$CONFLUX" uninstall --yes

if [ "$os" = darwin ]; then
  [ ! -e "/Library/LaunchDaemons/$LABEL.plist" ] || fail "the plist survived uninstall"
  if launchctl print-disabled system | grep -F "\"$LABEL\"" >/dev/null; then
    launchctl print-disabled system | grep -F "\"$LABEL\"" >&2
    fail "uninstall left the label in launchd's disabled database"
  fi
  [ ! -e "$root" ] || fail "$root survived uninstall"
  if dscl . -read /Users/_conflux >/dev/null 2>&1; then
    fail "the _conflux account survived uninstall"
  fi
  if dscl . -read /Users/_conflux-ephemeral >/dev/null 2>&1; then
    fail "the _conflux-ephemeral account survived uninstall"
  fi
  if dscl . -read /Groups/conflux-control >/dev/null 2>&1; then
    fail "the control group survived uninstall"
  fi
  [ ! -e /var/run/conflux/control.sock ] || fail "the control socket survived uninstall"
  bpf=$(stat -f '%Sg %Sp' /dev/bpf0)
  [ "$bpf" = "wheel crw-------" ] || fail "/dev/bpf0 is $bpf after uninstall, want root's alone: wheel crw-------"
  for d in /dev/bpf*; do
    [ "$(stat -f '%Sg' "$d")" = wheel ] || fail "$d is still $(stat -f '%Sg' "$d")'s after uninstall"
  done
else
  if sc.exe query conflux >/dev/null 2>&1; then
    fail "the service survived uninstall"
  fi
  if reg.exe query 'HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\conflux' >/dev/null 2>&1; then
    fail "the service's event source survived uninstall"
  fi
  if net localgroup "Conflux Control" >/dev/null 2>&1; then
    fail "the control group survived uninstall"
  fi
  [ ! -e "$root" ] || fail "$root survived uninstall"
  # A running executable cannot delete itself, so its directory goes a few seconds after
  # uninstall has exited.
  dir=$(dirname "$CONFLUX")
  for _ in $(seq 30); do [ -e "$dir" ] || break; sleep 1; done
  [ ! -e "$dir" ] || fail "$dir, where conflux was installed, survived uninstall"
  # shellcheck disable=SC2016 # PowerShell's variables, for PowerShell to expand
  powershell.exe -NoProfile -Command '$d = Join-Path ([Environment]::GetFolderPath("ProgramFiles")) conflux; if (([Environment]::GetEnvironmentVariable("Path", "Machine") -split ";") -contains $d) { exit 1 }' \
    || fail "uninstall left conflux's directory on the machine's Path"
fi
[ ! -e "$CONFLUX" ] || fail "$CONFLUX, the installed executable, survived uninstall"
[ ! -e "$eroot" ] || fail "$eroot, a killed ephemeral run's root, survived uninstall"

say "all assertions passed"
