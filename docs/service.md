# The boot service

## What it does at boot

The service manager runs one process: `conflux serve`. That process is the supervisor,
and it is not itself the daemon:

```
systemd / launchd / rc / SCM
  └── conflux serve                     root, or SYSTEM
        ├── anchord -socket … -config …   its own account wherever that costs it nothing
        ├── the renewal timer, under the credential: beside an anchor, or observing alone
        ├── the watcher: a lost anchor, on an uplink an ended link, and an observer whose capture ended
        ├── the restart loop
        └── the control channel: Linux, macOS and Windows
```

Registering `anchord` directly was the obvious alternative and does not work: anchord
is configured with nothing and holds no anchor until something calls `start` over its
socket. Something has to make that call, and it may as well be the thing the service
manager watches.

At every boot the supervisor takes the root's `serve.lock` — one supervisor per root —
stops any `anchord` a supervisor that died left running (below), empties `run/`, reads
`conflux.json`, removes from the root whatever neither conflux nor anchor put there and gives
the root's own files back their owner and modes ([config.md](config.md#where)) — a start that
stops here, with nothing configured or a configuration it refuses, included, the refused file's
bytes left as they were written — extracts the anchor pair if it is not already on disk and
holds the one that is to this build's SHA-256s — a binary changed on disk is extracted again rather than run, and a
pair whose files are as they were when extracted or last checked is taken on a stat of each,
so a start reads it only when something touched it — writes a fresh bearer token,
decides what `anchord` runs as — its own account, with exactly the capabilities its mode
needs, wherever that costs it nothing; see [security.md](security.md#what-anchord-runs-as)
— makes the account the first time, removes from both anchor directories whatever anchor did
not put there, as it does before every start of `anchord`, since the account writes in its
own, lays out the directories that identity reaches,
starts `anchord`, waits until it answers an authenticated `status` call, on Windows fetches
`wintun.dll` for an interface where the set has none ([windows.md](windows.md)), enrols the
machine if it has no credential yet or renews the one it has if it is past two thirds of its
window, starts the observer under it where the configuration observes, and starts the anchor.
No prompts, and nothing typed. The fetch, a rebuild's as well, comes before `conflux.lock` is
taken, so a download that hangs holds up neither `conflux renew` nor `up`'s save of the
configuration, which wait for that lock.

The credential comes first because both run under it: anchor's observer runs as the identity
the credential names, checked as an anchor's start is, and the manifest reaches it on
anchorctl's stdin, as it reaches the anchor. The observer comes before the anchor, and is
started on every start because anchord keeps none across one. Observing alone, there is no
anchor, and the observer is what readiness waits for; the AnchorID the observer reports in full
is what the credential is renewed by, and the renewal timer runs as it does beside an anchor.
Beside an anchor, an anchor that does not come up — a start that fails, even one refused for
good, or on Windows one whose driver could not be fetched — leaves the daemon running, and
with it the observer and the inventory it holds, for the watcher to bring the anchor up when
it can, as it rebuilds one that is lost, or to give it up, the start's refusal counted as a
rebuild's (below); a credential that cannot be had, an
enrolment nobody answers, starts neither, and the start is tried again. anchord serves the observer unasked, so nothing on its
command line says whether it observes. See [observe.md](observe.md). A start that fails because the decision no longer fits — the first
enrolment named a port below 1024, an uplink's device appeared — starts `anchord` again
with what it now needs. A start or a rebuild that the service's stop cuts short has not failed,
and neither has the observer's start, beside the anchor, which ends the start there rather than
starting the anchor without it, or the watcher's, once its capture ended: nothing is said of it
or counted against it, and the decision is not made again. A rebuild, or the watcher's start of
the observer, still running when the cycle ends on `anchord`'s exit is not said or counted
either; the exit is, with `anchord`'s last lines. One that has already failed by then is said
and counted as any failure is, before the exit: `anchord` closes its socket before it flushes
its export and exits, and a crash can beat the cycle to it.

Readiness is a real probe and not a sleep. A socket file on disk proves nothing —
a crashed daemon leaves one behind — so the supervisor polls until `anchorctl status`
succeeds, which proves the socket is bound, gRPC is serving, and the two sides agree
on the token. It also watches the child, so a daemon that dies during startup is
reported at once, with its own last lines attached, rather than after a timeout.

Once the anchor is up — or, observing alone, the observer — the supervisor writes a
**readiness marker** at `<run>/ready`, and removes it when the anchor goes. It is how `conflux up` and `conflux start` learn
the anchor is up the moment it happens. systemd's `Type=notify` already gives Linux the
answer — `systemctl restart conflux` returns once the supervisor has sent `READY=1` —
but launchd, rc and the Windows SCM say nothing, and without the marker the wait there
would be a status call, and a fork, once a second.

The marker is advisory. Every reader falls back to the status call it replaced, so a
marker that is missing, stale or half-written costs a second and never a start. It lives
in `run/` rather than beside the state, which is what stops it outliving the anchor it
describes: `run/` is on disk with the rest of the root, so the supervisor empties it as it
starts — once it has stopped any `anchord` a dead supervisor left, which the record there
names (below) — and withdraws the marker on the way down. Every path that restarts the service
clears it *before* restarting, so the marker that appears afterwards can only have been
written by the instance that restart started — otherwise `up` could report success for an
anchor that was seconds from being torn down.

A supervisor that gives the anchor up — on a configuration it will not start on, a start
refused for good three times in a row, or beside the observer the watcher's three, about a
minute in (below) — writes why at `<run>/refused`, in the words it ends on, anchor's among
them, under the time it started. Whatever waits for the anchor reads it: `conflux up`,
`start` and `install` fail with those words about a second after it is written, where they
would otherwise wait out ninety seconds for an anchor nothing will start, or on Linux say only that
`systemctl restart` failed, as `Type=notify` makes it when the unit ends before it is ready. A
refusal of a TUN on a host without IPv6 adds what to run, `conflux up --ipv4 ADDRESS`. It
lives in `run/` with the marker, and for its reason; every path that restarts the service
clears it with the marker first, and reads only one from a supervisor started since — on
launchd, rc and the Windows SCM the restart returns before the new supervisor empties `run/`,
and the old one can still give up in that moment.

Shutdown runs in one order everywhere: stop the renewal timer, withdraw the readiness
marker, close the anchor so it says goodbye, and only then let the daemon go. The close
is the important step — an announced departure saves every peer from working it out by
timeout — and nothing is killed before it has happened.

On Unix the close is a `SIGTERM` to anchord's process group: anchord closes its anchor
on it, flushes its telemetry and exits, and the twenty-second grace before `SIGKILL` is
a real grace. Inside a Windows service no signal can be delivered at all, so there the
anchor is closed over the socket with `anchorctl stop` and the daemon, holding nothing
by then, is killed; see the Windows section. The observer is stopped over the socket first
there: its capture is a kernel trace session, which would go on copying every packet the
host carries after the daemon that started it was killed. A daemon that has already died is asked
nothing: there is no anchor left to close, and its pid may belong to something else.

### Where it serves the control channel

On Linux, macOS and Windows the service's supervisor serves the [control channel](control.md)
from the moment it holds `serve.lock`, and so stays up whatever runs under it. With nothing configured it
starts no anchor and waits, serving; a configuration it refuses, a start refused, and an anchor
the watcher gives up on are written to the log as on the BSDs, and it waits the same way, with no
exit 78 or 70 for the service manager to see, and a start that fails short of the anchor tried
again rather than ended on (below). It exits only before it serves: 1 where its root, `serve.lock`
or the run directory cannot be had, or another supervisor holds it; 70 where the root's socket
path is too long for the kernel (a clean stop to launchd and the SCM). A `start` over the channel reads `conflux.json`
again and starts the anchor it describes, without restarting the service; root's `conflux start`
restarts the service, whose new supervisor does the same. So `install` with nothing configured
starts the service there, and its `conflux status` says it is running with nothing to start.

A machine `down` stopped is kept down by a record in the root, `down`: while it is there the
supervisor starts no anchor, however it was started, and waits, serving. A `down` over the
channel stops the anchor the supervisor is running and answers once it has stopped; root's
`conflux down` writes the record and restarts the service. A `start`, over the channel or from
root, and `install`, `up`, `proxy`, `seed`, `datanode` and `observe` remove it before they start the anchor.
`conflux serve --foreground` does not read it: run by hand, it runs what is configured, and
serves no channel. A channel it cannot serve — the control group gone and not made again, the
socket's directory replaced by a link or a file, another process holding the pipe's name — costs no anchor: the
supervisor says why in the log, runs what is configured, and tries the channel again while it
runs, after five seconds and then twice as long each time, to a minute. A start that fails short
of the anchor and not for good — the configuration not read, the binaries not extracted onto a
full disk — is tried again the same way, without the service manager.

### When the supervisor itself dies

A supervisor that is killed, rather than stopped, does not stop its `anchord`. systemd
ends the unit's whole cgroup, and the job object every `anchord` is put in on Windows ends
with the process that made it; but launchd ends the job's process group, which `anchord`
has its own of, and rc ends only the process it started. The `anchord` left behind keeps
the control socket and anchor's lock on it, so every `anchord` the next supervisor starts
is refused as "already served by a running daemon", and a node nobody can reach goes on
running beside a service retrying for ever.

So the supervisor writes down the `anchord` it starts — its pid and its executable, in
`<run>/anchord.pid` — and removes the record once it has waited for it. A supervisor that
finds a record stops what it names before it starts its own: `SIGTERM` to its group, then
`SIGKILL` past the same twenty seconds, or on Windows `TerminateProcess`. A pid is only a
number, so it is taken for `anchord` only when the process runs the recorded executable
or, on OpenBSD, which reports none, when something holds the socket's lock — which only a
daemon serving it does. That is safe only with one supervisor per root, which
`serve.lock` makes so: a second `conflux serve` beside the service is refused rather than
left to stop the first one's daemon. `conflux reset` and `conflux uninstall` do the same once
the service is removed, so nothing is left running out of the directory they delete.

A start that fails is retried with a backoff up to thirty seconds. One that no retry
changes stops the supervisor with exit 70 after three attempts — a configuration conflux
refuses (at once, where the supervisor finds it so as it starts), taints the credential does
not grant, an expired credential with nowhere to renew it or no AnchorID recorded to renew it
with, a credential for another realm tree, a TUN the host will not give, a host that will not
be set up to forward, an argument vector anchorctl refuses. Only a refusal of the anchor's own
start once the observer runs beside it — a TUN, the forwarding, an argument vector — leaves
the observer running, since an anchor that does not come up never takes it down: the watcher
gives the anchor up instead (below). The rest — the configuration, the taints, a credential
expired or from another tree — are refused before the observer runs, or refuse it as well,
since it runs under the credential too, and stop the supervisor beside an observer as without
one. Nothing to start at all is exit 78. All of that is the BSDs' alone: on Linux, macOS and
Windows the service's supervisor serves the control channel, and never ends of its own accord
(below); one run with `--foreground` ends on its answer as here. Anything else such a supervisor
stops on — an extraction onto a full disk, say — exits 1. The service's supervisor tries that
start again itself (above), and exits 1 only before it serves (its root, `serve.lock` or the run
directory not had, another supervisor holding it), which systemd, launchd and the Windows SCM
restart. On the BSDs nothing
restarts an exit 1: FreeBSD's `daemon(8)` runs without `-r`, which would
restart 78 and 70 as well, and OpenBSD's `rc.subr` does not supervise, so there a supervisor
that exits 1 waits for `conflux start` or the next boot. What each does with 78 and 70 is below.

anchord can also lose its anchor without exiting, so the supervisor asks it every thirty
seconds whether it still holds one (every ten, through the link watcher's gauge, on an
uplink) and rebuilds it through the same bring-up when it does not. A blocked anchor is
not one of these: a realm's block leaves it running, outside the realm, and rebuilding
it would change nothing. A rebuild refused for good three times in a row — a
`conflux.json` edited under a running service into one that will not build an anchor,
say, and beside the observer a start refused for good counts as the first — makes the
watcher give up on the anchor and say so in the log: the service stays up
holding none until it is started again with `conflux start` or a reboot. The observer, where
it runs beside the anchor, outlives that: it goes on observing, renewed and watched as
before. With no observer, the service renews nothing until then.

## One machine, one service

There is one installation per machine, in its one root, and its service is named `conflux`
everywhere: the unit, the launchd label `org.veilnet.conflux`, the rc script and the SCM
entry. That is what "one configuration per machine" means in practice.

## The four verbs, and which pair is which

Two pairs that are easy to confuse, because both look like they turn something off:

| | Pair | What it touches |
|---|---|---|
| now | `conflux start` / `conflux down` | the running anchor. The registration and the configuration are untouched. On Linux, macOS and Windows `down` keeps the anchor stopped through a reboot, with the service running, serving the control channel, until `start`; on the BSDs it stops the service, and a reboot starts it. |
| permanently | `conflux install` / `conflux uninstall` | the boot registration. `uninstall` also deletes the configuration, the identity and conflux itself, leaving nothing. `conflux reset` does all of that but the last, and keeps conflux. |

`down` then `start` is the restart. `install` starts a configured machine as well, but
registration is its subject and starting is a side effect — `start` is the verb whose
subject is starting.

None of `up`, `proxy`, `seed`, `datanode` and `observe` belongs in that table: they decide the
configuration and then do both. `start` decides nothing, which is exactly what makes it the way back from
`down` on a userspace machine, where `up` would change the mode and drop the proxies.

## systemd

Unit at `/etc/systemd/system/conflux.service`, and `service.Manager.Install` writes it,
`daemon-reload`s and `enable`s it — or, finding that exact unit already there and
enabled, as every re-run of `up`, `proxy`, `seed`, `datanode` and `observe` does, leaves it be. The
registration step itself does not start the unit, and then `conflux install` starts it so
the supervisor stays up serving the control channel even on a machine with no
configuration yet. `ExecStart=` names the copy of conflux
kept in `/var/lib/.conflux`, which only root can change, never the file conflux was run
from; see [install.md](install.md).

The registration is the supervisor's to keep, as the root is: every start places the copy it
runs again if it differs and puts the definition back to what this conflux writes — on
systemd removing the unit's four drop-in directories, which would change the unit that runs:
`conflux.service.d/` in `/etc/systemd/system`, and in `system.control`, where
`systemctl set-property` writes, and the same two under `/run` — so a unit, plist, rc script or SCM entry changed by hand lasts until the next start and no
longer. What is already that is not written again: an unchanged unit, plist or rc script keeps
its inode and its mtime, and the BSDs' `rc.conf` line is set only where the service is not
enabled. One whose bytes are conflux's but whose mode was widened, made group- or
world-writable, is given its mode back, and one another account has come to own is written
again, a file of conflux's own: its owner could make it writable, or write it, whenever it liked. On macOS the plist is rewritten without unloading the job that is running it, and
takes effect at its next load.

```ini
[Unit]
Description=Conflux — VeilNet anchor
Documentation=https://github.com/veil-net/conflux
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
ExecStart=/var/lib/.conflux/conflux serve
Restart=on-failure
RestartSec=5
RestartPreventExitStatus=78 70
TimeoutStartSec=90
TimeoutStopSec=30
KillMode=mixed
KillSignal=SIGTERM
LimitNOFILE=1048576
UMask=0077
PrivateTmp=yes
ProtectHome=read-only
ProtectHostname=yes
ProtectControlGroups=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
```

A few of those lines are worth explaining.

`Type=notify`, with `sd_notify` from the supervisor, makes `systemctl start conflux`
return when the anchor is genuinely up rather than when `fork` succeeded. Anything
ordered `After=conflux.service` gets the same guarantee for free. Beside an anchor that
does not come up, the supervisor sends `READY=1` once the observer is running and writes
no marker: a unit still waiting at `TimeoutStartSec` would be failed and stopped, observer and
inventory with it, which an anchor that cannot come up must never cause. With nothing to
start, kept down, or once it has given up, the service's supervisor says it is ready as it
begins to wait, serving the control channel. The Windows SCM is told the same.

`RestartPreventExitStatus=78 70` is the two answers a restart would only repeat.
A `conflux serve` that serves no control channel — `--foreground`, or on the BSDs — exits 78
when there is nothing to start and 70 when it has given up on something no retry changes;
without this the unit would restart into the same answer every five seconds forever. On Linux
the service's own supervisor serves the channel and waits instead
([above](#where-it-serves-the-control-channel)), so the unit sees neither but where the root's
socket path is too long for the kernel, which exits 70 before anything is served.

`Restart=on-failure`, not `always`, so a deliberate clean exit stays exited.

`PrivateTmp=yes` and `ProtectHome=read-only` isolate `/tmp` and `/var/tmp` and make `/home`,
`/root`, and `/run/user` read-only inside the service. Non-ephemeral `--s3-credentials-file`
and `conflux s3 export`/`rotate --out` paths must resolve outside `<root>`, `/tmp`, `/var/tmp`,
`/home`, `/root`, and `/run/user` on Linux.
paths are refused inside `<root>` and, on Linux, inside those directories.

`up`, `proxy`, `seed`, `datanode`, `observe` and `start` clear a failed unit before they restart it. systemd refuses
every start of a unit started more than five times in ten seconds until the ten seconds
are up, and a few quick attempts at a configuration that does not work are enough to get
there; the operator's next start, with it fixed, is not one more of them.

No `User=` or `Group=` line, and no capability line. A system service that names neither
is root's, which is what the supervisor has to be. A unit that names a user, root included,
has systemd change to that user before it runs the command, and where the unit also asks for
a system-call filter — `ProtectHostname=`, `LockPersonality=`, `RestrictRealtime=`,
`RestrictSUIDSGID=` and `SystemCallArchitectures=` here are each one — systemd 255 and later
keep `CAP_SYS_ADMIN` across the change to install it. Where systemd has none to keep, in a
container that is not privileged, the start fails at that change, before conflux has run:
`Failed to keep CAP_SYS_ADMIN: Operation not permitted`, then `status=217/USER`. It is the
supervisor that gives `anchord`, as an account of its own, exactly the capabilities its mode
needs — `CAP_NET_ADMIN` for a TUN, none in userspace — and nothing else. An
`AmbientCapabilities=` here would go to the supervisor, which as root has them all
anyway, and reach nothing more.

The last nine lines are the protections a system service is given wherever they take nothing
the supervisor or `anchord` needs: nothing either creates is anybody else's to read
(`UMask=0077`), `/tmp` is the unit's own, home directories are read-only, and the hostname,
the cgroup tree, the execution domain, realtime scheduling, set-user-ID files and foreign
system-call ABIs are out of reach — for `anchord` and what it runs as well.

No `RuntimeDirectory=` or `ConfigurationDirectory=`: everything conflux keeps is in its one
root, which the supervisor makes and holds to its modes itself, `run/` included, which it
empties as it starts. A few more things are deliberately absent. `StateDirectory=`, because
systemd gives a directory it claims back to `User=` and `Group=`, recursively, at every
start once its top belongs to anybody else — and the root's group is `anchord`'s account,
so every start would hand `anchord`'s own directory back to root. `ProtectSystem=`, because
the supervisor writes `/etc`: the account `anchord` runs as, and its own unit when it puts it
back. `ProtectKernelTunables=` and `ProtectKernelModules=`, because anchor's router sets
sysctls and its firewall commands load modules. `ProtectClock=`, because it brings
`DeviceAllow=char-rtc r` with it, and any `DeviceAllow=` closes every device it does not name
to the service: `/dev/net/tun`, and an uplink's serial line, to `anchord`. And `NoNewPrivileges=`, which would hold for
a root `anchord` too, where the host's firewall answers only root, and stop its firewall
commands' SELinux transitions; the supervisor sets `no_new_privs` itself on the `anchord`
that runs nothing.

`up`, `proxy`, `seed`, `datanode`, `observe`, `install`, `start` and `update` all register the unit as this conflux
writes it, which is nothing at all when it is already exactly that — so an upgrade's unit
reaches the machine with the upgrade.

Logs go to the journal: `journalctl -u conflux -n 50`.

## launchd

Job at `/Library/LaunchDaemons/org.veilnet.conflux.plist`, label `org.veilnet.conflux`.

`KeepAlive` is `{SuccessfulExit: false}` rather than `true`, so a deliberate clean exit
stays exited. launchd has no way to name the exit codes that should not restart, so a
supervisor launchd started (`XPC_SERVICE_NAME` is the job's label) that would exit 78 or 70 —
such as a socket path too long for the kernel, or a supervisor serving no control channel —
writes why to
the log and exits 0 instead, which `KeepAlive` leaves stopped, as the Windows
SCM is told; `conflux up`, `proxy`, `seed`, `datanode`, `observe` or `start` starts it again. `ProcessType`
is `Interactive` rather than the `Background` daemons default to, because `Background`
brings a low-priority I/O class and App Nap eligibility, and a networking daemon the
scheduler throttles is a support ticket nobody can diagnose.

**`service.Manager.Install` writes the plist and loads nothing.** That is what
registration means here: launchd bootstraps everything in `/Library/LaunchDaemons` at
boot, so the file on disk is the registration and nothing about coming back after a reboot
depends on loading it now. Loading would also start it — `bootstrap` honours `RunAtLoad`,
and `launchd.plist(5)` says `KeepAlive` implies it — so leaving the job unloaded during
registration is what makes the caller's `Restart` (including `conflux install`'s own start
of the service to serve the control channel) the one start.

So `restart` asks first whether the job is loaded:

| State | `restart` |
|---|---|
| not loaded | `bootstrap` — loading is the start |
| loaded | `kickstart -k` |

Re-running `bootstrap` on a loaded job fails with `Bootstrap failed: 37: Operation
already in progress`, and a `kickstart -k` on a job that was *just* bootstrapped kills the
instance launchd had only now made. Asking which state it is in is what avoids both.

**A disabled label is enabled before `bootstrap`, and `reset` and `uninstall` disable nothing.**
`launchctl(1)`: *"Once a service is disabled, it cannot be loaded in the specified domain
until it is once again enabled. This state persists across boots of the device."* A
disabled label makes `bootstrap` fail with `Bootstrap failed: 5: Input/output error`,
which names nothing; a `bootstrap` that still fails is answered with the four things
that actually cause error 5. `enable` is run only for a label `launchctl print-disabled`
shows disabled, because an enable is itself an entry in that database, outliving the plist
where `reset` and `uninstall` cannot reach it.

`conflux down` keeps the job running, serving the control channel, as on Linux and Windows: it
re-registers the job (unloading any running instance with `launchctl bootout` and waiting for it
to unload), records the down, and loads it again with `launchctl bootstrap`. `reset` and
`uninstall` deregister it with `launchctl bootout`, wait for launchd to finish unloading it, and
delete the plist.

macOS needs no driver: `utun` is in the kernel and a root LaunchDaemon can open it.

Logs are the system's: the unified log, which keeps and trims them. launchd keeps no
output, so the supervisor launchd starts hands its standard output and error to a
`logger -t conflux` of its own, in a process group of its own so it reads to the end of
what conflux wrote when the job is stopped, and a crash's trace goes the same way. The plist
names no file. `log show --last 1h --style compact --predicate 'process == "logger"' | grep conflux` reads them.

## The Windows service

Service name `conflux`, display name `VeilNet Conflux`, running as `LocalSystem`,
automatic at boot, depending on `Tcpip`, `Dnscache` and `NSI`. Recovery actions restart
it after 5, 10 and 30 seconds, the last repeating, and apply to a service that stops with
an error as well as to one that dies. It runs with a SID of its own, `NT SERVICE\conflux`
(an unrestricted SID type), and its DACL is set explicitly: SYSTEM and the Administrators
control it, and an interactive or a service account may ask what it is and how it runs, and
nothing more.

The service name has no space in it deliberately: a name with one makes every `sc.exe`
invocation quoting-sensitive for no benefit.

The stop handler cancels the supervisor's context, which runs the full shutdown.

The signal it would send cannot work here. `GenerateConsoleCtrlEvent` needs a console
shared with the target process and a service has none, so `CTRL_BREAK` is refused every
time conflux runs the way conflux actually runs on Windows. Shutdown knows it was never
delivered, closes the anchor over the socket with `anchorctl stop` instead, and kills a
daemon that is holding nothing rather than waiting out a grace for a signal nobody
sent. The graceful alternatives — a named event `anchord` waits on, or a
daemon-shutdown RPC — are `anchord`'s to offer and it offers neither.

The service's supervisor serves the control channel, so nothing to start and a
configuration no restart changes do not stop it: it writes why to the log and waits, serving,
for `conflux start` (above). A supervisor that stops on what the next start may not meet —
exit 1, its root not made, another supervisor holding it — reports a service-specific error,
which the recovery actions restart; a 78 or a 70 — such as a socket path too long for the
kernel, or a supervisor serving no channel — reports a clean stop, so that they do not restart
it into the same
answer. A service that cannot make its root at all stops as exit 1 does, and writes why to
the log too. The SCM is told once,
with that exit, when the handler returns. The service accepts Stop from the moment it
starts, so `conflux down`, a restart, `reset` and `uninstall` need not wait out a bring-up
that is slow or keeps failing.

`conflux down`, a restart, `reset` and `uninstall` return once the service's process has exited, not
when the SCM first reports it stopped — which it does from inside the process, while
`conflux.exe` and `anchord.exe` are still open. `down` on a service that is already
stopped succeeds. Reading the service's state, as `conflux status` does, needs no more
access than any account has.

`install` on an existing service re-registers it with the same type it was created with;
`up`, `proxy`, `seed`, `datanode` and `observe` do that on every run.

Windows also needs `wintun.dll` for TUN mode; see [windows.md](windows.md).

Logs: a service has no console, so the supervisor writes what it and `anchord` say to the
Application event log, a line an event, under its own source, `conflux`, which `install`
registers with the system's own message file and `reset` and `uninstall` remove; the events
are the log's, which Windows keeps and trims. `Get-WinEvent -FilterHashtable @{LogName='Application';
ProviderName='conflux'}` reads them.

## rc: FreeBSD and OpenBSD

**FreeBSD.** Script at `/usr/local/etc/rc.d/conflux`, enabled with
`sysrc conflux_enable=YES` where `service conflux enabled` says it is not. It runs `conflux serve` under `daemon(8)`, which backgrounds it,
sends its output to syslog tagged `conflux` (`/var/log/messages`), and records conflux's own
pid in the root, `/var/db/.conflux/rc.pid` — so `service conflux stop` signals the supervisor, which closes the anchor before anything
is killed. It starts after the network and `syslogd` (`REQUIRE: NETWORKING syslogd`), so
nothing it says before the system log is up is lost. `daemon(8)` is not told to restart it: conflux restarts `anchord` itself, and a
supervisor that exits 78 or 70 would only repeat the answer. `conflux down` on a service
that is not running succeeds rather than passing on `rc.subr`'s "not running?".
`reset` and `uninstall` stop it, remove the `rc.conf` line and then the script, and say a line
they could not remove, keeping the script with it: asked again after `sysrc -x`, `sysrc -n conflux_enable` must
find none.

**OpenBSD.** Script at `/etc/rc.d/conflux`, enabled with `rcctl enable conflux` where
`rcctl get conflux status` says it is not.
`rc.subr` backgrounds it and sends its output to syslog, so the logs are in
`/var/log/daemon`. It runs it through `su(1)` under the login class named after the script
where there is one, and conflux writes one, `/etc/login.conf.d/conflux`: the `daemon` class,
which holds a process to 1,024 open files, with both limits raised to 1,048,576, as systemd's
`LimitNOFILE=` raises them, which the kernel holds to `kern.maxfiles`. `anchord` starts with
the supervisor's limit. `login.conf(5)` reads a class in `login.conf.d` before one of that
name in `/etc/login.conf`, and `cgetent(3)` reads a `cap_mkdb(1)` database in place of the file
beside it, so a `conflux.db` there is removed rather than left to stand for the class. Every
start puts the class back as conflux writes it. `reset` and `uninstall` stop and disable the
service and remove the class, and the script once the line is gone, and say a line they could
not take out of `rc.conf.local`: after `rcctl disable`, `rcctl get conflux status` must say it
is not enabled. `rcctl get` answers nothing for a service whose script is not there (exit 2,
which is not taken for a no), so a line left keeps the script, for the next `reset` or
`uninstall` to ask again; with no script to ask by, `rcctl disable`'s own answer stands.

Both find the running service again by matching its command line, unquoted — FreeBSD's
`rc.subr` the first word `ps` prints against `procname`, OpenBSD's `rcctl` the whole of it
as a pattern — and OpenBSD's runs it through a shell as well, so no quoting survives. The
command line is held to letters, digits and `. _ - /`, which the BSDs' root,
`/var/db/.conflux`, keeps to; a word with anything else in it would be refused at `install`
rather than registered as a service that starts and can then be neither stopped nor asked
about.

On both, `install` enables and starts nothing, and `restart` starts a service that was
not running. One platform note: OpenBSD's `tunN` device persists after close, so
`conflux down` leaves the device node behind. The routes are withdrawn before the close;
the node itself is the platform's, not conflux's.

## Running it in the foreground

```console
$ sudo conflux serve --foreground
```

Not to be confused with an ephemeral run (`conflux up --ephemeral`,
[ephemeral.md](ephemeral.md)), which is in the foreground too but registers no service,
reads no configuration and keeps nothing, and does not come back when anchord ends.

Runs the supervisor attached to the terminal, with anchord's own output prefixed. This
is the first thing to try when the service starts and the anchor does not — see
[troubleshooting.md](troubleshooting.md). Stop the service first: a second supervisor for
the same root is refused, since each stops the `anchord` the last one left. `anchord` is
given what the service would give it; on Windows, a console has no `SeTcbPrivilege` to log
`LOCAL SERVICE` on with, so there it runs as the console's account, and says so. It serves
no control channel, and ends on what stops the anchor rather than waiting, so its exit is the
answer.
