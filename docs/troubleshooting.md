# Troubleshooting

Start with `conflux status`. It prints conflux's own state and `anchorctl status`
beneath it, and most of what follows is a way of reading that output.

| Symptom | Cause | What to do |
|---|---|---|
| `nothing is running here` | no daemon on the socket | `conflux start` if a configuration already exists, otherwise `conflux up`, `conflux proxy`, `conflux seed` or `conflux observe` |
| `… needs root` (`… needs Administrator` on Windows) | every state-changing verb needs it | run the command it names — yours, flags and all — with `sudo`, or from an elevated PowerShell |
| `status` exits 78 | never configured | `conflux up`, `conflux proxy`, `conflux seed` or `conflux observe` |
| `has not been given an IPv4 yet and there is no terminal to ask at` | `up` or `proxy` in a script, on a machine never asked | pass `--ipv4 ADDRESS` or `--no-ipv4`; that is what they are for |
| `this host has no IPv6, so its interface can hold only an IPv4`, in anchor's refusal, and `conflux up`, `start` or `install` names `--ipv4` | a TUN on a host whose kernel has no IPv6 (`ipv6.disable=1`), and the machine has no IPv4: `--no-ipv4`, or a blank answer to the prompt. No retry changes it, so the supervisor gives up after three | `sudo conflux up --ipv4 ADDRESS`, or `conflux proxy`, which needs no IPv6 from the host; see [modes.md](modes.md#tun--conflux-up) |
| `is not a unicast address a host sends from` | a loopback, link-local, multicast or broadcast IPv4 | pick an address a host could send from; any other is accepted |
| `a reverse proxy needs userspace mode` | a proxy spec in a `tun` configuration | the modes are exclusive; see [modes.md](modes.md) |
| `"-add" is not one of conflux proxy's flags` | anchorctl's proxy was meant | `conflux anchorctl proxy -add …` |
| `"-identity" is anchorctl's start` | anchorctl's flags given to `conflux start`, which takes none | `conflux anchorctl start …` |
| `the anchor binaries … will not run` | `noexec`, or SELinux | see below |
| `wintun.dll, and it could not be fetched` | Windows, offline | see [windows.md](windows.md) |
| `taint … contains a comma` | a comma-separated list was passed to `--taint` | use `--taint` twice |
| `taint … has '@'` (or `'+'`) | those bind a served network to compartments, `SUBNET@a+b`, so no taint may hold them | pick a name without them |
| `this machine's credential grants …`, naming `conflux reset --yes` | `--taint` or `conflux.json` names a set the credential does not grant — or an alpha machine enrolled before the realm granted taints, whose credential grants none | a credential's taints never change: keep the ones it grants, or draw a new identity as the message says; see [credentials.md](credentials.md#taints-are-the-credentials) |
| `realm root is not the pinned genesis`, from anchord, and no anchor runs | the credential is from the other tree than the one this build's anchor is pinned to: a dev build's credential under the release, after a plain `conflux update`, or a release's under a dev build, after `conflux update --dev`. No retry changes it, so the supervisor gives up after three in a row: on Linux, macOS and Windows it waits with no anchor, serving the control channel, for `conflux start`, and on the BSDs it exits 70, which no service manager restarts | put back the build of the credential's tree (`sudo conflux update --dev` or `sudo conflux update`, which ask first) and `sudo conflux start`; or draw a new identity in this build's tree: `sudo conflux reset --yes` and `sudo conflux up --taint T`, `T` the network's taint in that tree (without it conflux mints a network of its own), with `--api https://api-dev.veilnet.com.au` for a dev build; see [commands.md](commands.md#conflux-update) |
| `… does not grant this anchor's taints`, from anchord | the manifest names taints its chain does not commit to: the issuer's mistake, which no retry changes, so the supervisor gives up | ask the issuer for a new credential |
| `… the realm credential was refused …; this credential is renewed by the app that installed it`, from the supervisor | anchor will not run this anchor on the chain the app installed or pushed, for another AnchorID say; conflux never renews one the app renews, so the supervisor gives up after three tries, waiting for the app. One not valid yet by this host's clock is tried on, and starts once the clock is set. A `push-renewal` anchor refuses a start on puts back the credential it replaced and starts the anchor again ([control.md](control.md#push-renewal)) | the app pushes a renewal of this machine's credential; or `conflux reset` and configure it again |
| `the credential is gone, and … records the anchor it was`, and no anchor runs: met at a start, the supervisor gives up (on the BSDs it exits); met by a rebuild, it runs on with none | `manifest.b64` was removed from a machine that had enrolled; conflux will not draw a new identity in its place | put the manifest back from a backup, or, for a credential an issuer grants, `conflux enrol --manifest FILE`, and then `conflux start`; or start over with a new identity and address: keep a copy of `conflux.json` outside `.conflux`, `conflux reset`, and run `conflux up`, `proxy`, `seed` or `observe` with the copy's settings (`--taint`, and `--api` where it names an API) -- the steps are in [credentials.md](credentials.md#the-response-is-the-only-copy) |
| `credential EXPIRED` in status | renewal has been failing | the next line names the error; see below |
| `clock is … away from the server's` | bad clock | fix NTP first; nothing will connect until you do |
| two machines up, cannot reach each other | almost always taints | see below |
| `subnet … is not a private network` | a public prefix | anchor forwards private networks only |
| `the subnet list a Subnets order wrote, … remove the file`, and no anchor runs | a member's Subnets order left a list in the anchor directory that anchor cannot read, and it will not start until the file goes, which no retry does | `conflux up --subnet …` (or `--no-subnet`, or `conflux proxy` with either) sets the list again and drops the order's file |
| `subnet … has host bits set` | `192.168.1.7/24` | write the network, `192.168.1.0/24` |
| `the control socket path is N bytes` | an ephemeral run's root, under `$XDG_RUNTIME_DIR` or `$TMPDIR`, is too deep | point that at a shorter directory; the kernel's limit is 104–108 bytes |
| `fd:3 adopts a descriptor …` | `--uplink fd:N` | conflux's supervisor hands anchord no descriptors; name the device, or use `conflux anchorctl start` |
| `anchor has no way to open a link on Windows` | `--uplink` on Windows | anchor opens a link on unix only; see [uplink.md](uplink.md) |
| an uplink machine is up and reaches nothing | usually the far end, the line speed, or an enrolment that never happened | see below |
| `capturing needs CAP_NET_RAW for the daemon …`, and observing stops | the host would not let `anchord` capture | see below |
| `"-start" is anchorctl's observe` (or `"-stop"`) | anchorctl's observe was meant | `conflux anchorctl observe -start`; or `conflux observe` to observe from every boot, `conflux down` or `--no-observe` to stop |
| `this machine runs an anchor … Pass --yes` | `conflux observe` in a script on a machine running an anchor, which it would stop | pass `--yes` if that is meant; `conflux up --observe` observes beside it |
| `update asks before it installs the release in place of a dev build, and there is no terminal to ask at` | `conflux update` in a script, on a machine whose installed conflux is a dev build: the release's anchor does not start on a credential from the dev tree | run it at a terminal, where it says so and asks; no flag gets past it |
| `update --dev asks before it installs a dev build, and there is no terminal to ask at` | `conflux update --dev` in a script | pass `--yes` if that is meant: it answers the question, for scripts and CI |
| `freebsd has no capture for anchord to observe with` | the observer on FreeBSD or OpenBSD | anchor captures on Linux, macOS and Windows only |
| `conflux inventory` says `nothing observed` | no flow has ended or lasted a minute yet, or the daemon restarted | a record is made every minute of a flow and at its end, and the inventory lasts as long as the daemon; an export keeps them for good |

## An uplink machine is up and reaches nothing

`conflux status` on a machine with an uplink shows the link and no underlay address,
which is correct and not the fault: an anchor on a cable advertises no way to be
reached, because a cable has none.

**Check that both ends are on the link.** One link carries one peer, and both ends
have to have been brought up with `--uplink`. An anchor on a socket and an anchor on
a cable have no medium in common.

**Check the line speed on both ends, and that they match.** A link opened without a
speed is left exactly as it is, so a device configured elsewhere at 9600 stays there.
A realm handshake is twenty to thirty kilobytes: comfortable at 115200, marginal at
9600 against a 60-second idle timeout. `/dev/ttyUSB0:115200` sets it.

**Check that this machine was ever enrolled.** Enrolment is an HTTPS call, and the
link cannot carry it. A machine that has only ever seen the cable has no credential
and is not a member of anything — `conflux status` says `credential none — nothing
enrolled yet`. Bring it up once where it has the internet.

**Check that the credential has not lapsed.** Renewal needs the same API. A machine
permanently on a cable stops being admitted after thirty days; `conflux status` says
`credential EXPIRED`.

**A link that ended is reopened for you.** A device is not reopened by anchor, so
conflux watches it: a device that leaves the filesystem is acted on at once, and a
link carrying nothing for 90 seconds is treated as ended. Either way the anchor is
rebuilt on it. `conflux status` shows the tally, which is the thing to look at when a
machine seems fine but keeps losing peers:

```console
$ sudo conflux status
  uplink       7 reopens, last 2026-09-08T11:04:12Z
```

Seven reopens is a cable, a connector or a far end at fault — conflux is papering over
it, not fixing it. If it is reopening and never staying up, check the far end is
running at all: an idle link whose far end is switched off is indistinguishable from a
dead one, and gets restarted on the same 90-second grace.

To force one by hand: `sudo conflux start`.

## Two machines are up and cannot reach each other

In order of likelihood.

**Give it a minute.** Peers find each other by gossip through the bootstrap node, not
instantly. Across test runs this took anywhere from 15 to 60 seconds after the second
machine started — it varies, so do not read the first failed ping as a fault.

**Then check the taints.** Plain `conflux peers` lists only the peers this machine can
exchange data with, and says on stderr how many it left out and why. `-all` lists every one,
with a `REALM` column (your own realm starred) and a `DATA` column:

```console
$ sudo conflux peers
ANCHOR      RELAY  STATE      CONN     IPV4        RTT
i46dpakhug  yes    connected  out*,in  10.128.0.2  990µs
1 of 2 peers can exchange data with you. Hidden: 1 blocked (-all shows them).

$ sudo conflux peers -all
ANCHOR      REALM        DATA     RELAY  STATE      CONN     IPV4        RTT
i46dpakhug  k3v9qzt2mw*  yes      yes    connected  out*,in  10.128.0.2  990µs
s5g3oefl2s  k3v9qzt2mw*  blocked  yes    connected  out      -           1.2ms
* your realm
```

`DATA` is `yes`; `blocked`, a peer in your realm that data is refused to; `waiting`, one in
your realm whose taints are not yet compared; or `-`, a peer in another realm, where data
never flows. `-wide` shows every column, the overlay address among them, and `-ids` full
IDs.

`DATA blocked` on a peer you expected to reach means taint separation, and it is working as
designed. Two anchors exchange data only if one carries every taint the other does —
so `{office,laptop}` and `{office,desktop}` cannot talk despite sharing `office`. Read
the table in [concepts.md](concepts.md).

`conflux status` prints the taints this machine's credential grants. Compare them,
character for character, with the other machine's. A credential's taints cannot be
changed, so a machine enrolled in the wrong one needs a new identity:
`conflux reset --yes`, then `conflux up --taint` with the right one. A member's
Taints order may also have moved one of them, which `status` does not show.

**No peer that can exchange data** — plain `peers` printing `None of the N peers can exchange
data with you` — can also mean this machine is blocked: a block leaves the
anchor running, outside the realm, and every member treats it as an outsider. `conflux blocks` on
another member lists the blocks in force; see [commands.md](commands.md#realm-control).

**If the peer is not listed at all**, the two are not seeing each other yet. Check that
both have `peers` greater than zero — if one has none, it has not reached the
bootstrap node, which is a network problem rather than a conflux one.

## A peer is connected, has a round-trip time, and every ping times out

`conflux peers` lists the peer as `connected`, an RTT is reported, and `ping` gets
nothing back. That combination is not a peering problem at all — the control plane runs
over UDP on the host's own interface and is in perfect health. It is the host's routing
table: nothing sends overlay addresses to the overlay interface.

Check that the overlay networks route to the anchor's interface:

```console
$ netstat -rn -f inet | grep utun      # macOS; ip route on Linux, route print on Windows
$ netstat -rn -f inet6 | grep utun
```

anchor installs a route for each network it reaches, on every platform and for both
families, so an overlay network routed anywhere else — out of Wi-Fi by the default
route — is anchor's to fix, and worth reporting there with that output attached.

## An ephemeral run is refused, or left something behind

- **"an ephemeral anchor is already running from …"**: one ephemeral run per user at a time.
  `conflux status` reports the one that is running; stop it where it runs (Ctrl-C).
- **"the anchor binaries cannot run from memory here"**: on Linux the run starts `anchord`
  from a memory file, and this kernel refused it — `vm.memfd_noexec=2`, or a policy such as
  SELinux's. The run carries on with the pair extracted into its root, which then has to be on
  a filesystem that allows execution; for a user other than root, `$XDG_RUNTIME_DIR`, or
  `$TMPDIR` where that is unset, decides where that is.
- **`conflux status` says a root was left behind**: an ephemeral run was killed before it
  could clean up, which on macOS and the BSDs can leave its anchord running. The next
  ephemeral run stops it and clears the root; so does a reboot, except where the root is under
  `$TMPDIR` on FreeBSD, whose `/tmp` outlives a reboot unless `clear_tmp_enable` is set: there
  the next run clears it.

See [ephemeral.md](ephemeral.md).

## The extracted binaries will not run

A "permission denied" on a `0700` file you own is the most confusing failure in this
design, and there are only two causes. conflux detects both and names them. `anchord` runs
from the root's `bin/`, so the filesystem holding the root has to allow execution:

```
conflux: the anchor binaries were extracted to /var/lib/.conflux/bin/998ece52739a7c74 but will not run from there.
  that filesystem is mounted noexec: conflux runs anchord from there, so it has to allow execution.
```

or, where SELinux keeps it from running there:

```
  SELinux is enforcing, and a binary under this path is probably labelled var_lib_t.
  try:  sudo semanage fcontext -a -t bin_t '/var/lib/.conflux/bin(/.*)?' && sudo restorecon -R /var/lib/.conflux/bin
```

On macOS, `killed: 9` instead means the signature was rejected — an Apple Silicon Mac
refuses a Mach-O with no code signature at all.

## macOS: "Bootstrap failed: 5: Input/output error"

Seen on `conflux up` or `conflux install` after a `conflux uninstall` or `conflux reset`:

```
conflux: launchctl bootstrap system /Library/LaunchDaemons/org.veilnet.conflux.plist:
Bootstrap failed: 5: Input/output error
```

Error 5 is launchd's answer for most refusals and names none of them. conflux enables
a disabled label before every bootstrap — a disabled label
[persists across boots](https://keith.github.io/xcode-man-pages/launchctl.1.html) and
blocks loading until it is enabled again — so when it still fails, the message lists the
other causes: the plist is not root-owned, or is group- or world-writable; the job is
already loaded (`sudo launchctl bootout system/org.veilnet.conflux`); or the executable
the plist names is gone or sits on a volume that is not mounted yet.

## anchord runs as root, or with a capability, and you expected neither

`conflux status` says why, on its `anchord` line, and the log says it at every start:

```
  anchord      root — firewalld takes changes only from root, and anchord lets its port in through it
  anchord      conflux, with CAP_NET_ADMIN to size its UDP buffers: net.core.rmem_max and wmem_max at 3670016 or more remove the need
  anchord      root — the account it runs as could not be used: could not create the account conflux that anchord runs as: this host has neither useradd nor busybox's adduser
```

Each is a host's answer, and each is fixed on the host: raise the two buffer limits with
`sysctl`, give the account's group `/dev/net/tun` or the uplink's device, or create the
account with the commands the line names. The next start uses it. A supervisor that is not
root, or a container that gave it too few capabilities to hand `anchord` over, runs
`anchord` as itself — never with more than it was given. See
[security.md](security.md#what-anchord-runs-as).

## The observer will not capture

The supervisor gives `anchord` what capturing needs at every start
([observe.md](observe.md#what-it-is-given)), so a refusal is the host's: anchorctl's
`capturing needs CAP_NET_RAW for the daemon on Linux, read access to /dev/bpf* on macOS, …`,
which no retry changes. Observing alone, the supervisor gives up after three: the boot service
stays up, serving the control channel, until `conflux start` (`conflux serve --foreground`
exits 70); beside an anchor the anchor runs on without it, and `conflux status` shows the
observer `not observing`.

- **Linux.** The `anchord` line in `conflux status` names `CAP_NET_RAW`, or says why
  `anchord` is root. A container that holds `CAP_NET_RAW` back from the supervisor cannot give
  it on, and root inside it does not have it either: run the container with it
  (`--cap-add NET_RAW`). conflux's own service test observes in a `--privileged` container,
  which gives it that and more.
- **macOS.** `ls -l /dev/bpf0` should show the account's group with read access while it
  observes. Wireshark's ChmodBPF, or anything else that rewrites the devices after the
  supervisor has started, can take that away again; `conflux start` gives it back.
- **Windows.** `anchord` runs as `LOCAL SERVICE`, which may start the trace session the
  capture is. A host whose policy narrows ETW's security descriptors is the case where it
  cannot.

## A command that writes a file is refused

`conflux keygen -out ~/key` and the like make `anchord` write the file, and `anchord` runs as
an account of its own, which cannot write into `/root` or a `0700` home. Name a path that
account can write, or leave out `-out` and the key comes back to your terminal instead.

## The service starts and the anchor does not

Run the supervisor in the foreground and watch:

```console
$ sudo systemctl stop conflux
$ sudo conflux serve --foreground
```

The service has to be stopped first — a second supervisor for the same root is refused.
anchord's own output is prefixed `anchord:`, so the daemon's explanation of its own
refusal is visible directly. The supervisor retries a failed start with a backoff up
to thirty seconds — a `--subnet` whose interface is not up yet does come right — and
gives up after three attempts on what no retry changes rather than looping. Giving up, it
starts nothing more: on Linux, macOS and Windows the service stays up, with no anchor,
serving the control channel, until `conflux start`; on the BSDs it exits 70 and the service
stays stopped until `conflux start` or the next boot, and `serve --foreground` exits 70
everywhere. What no retry changes is
a configuration or a manifest conflux refuses — taints the
credential does not grant among them — a credential that has expired with nowhere to
renew it, a credential for a realm tree other than the one
these binaries are pinned to, a TUN the host will not give (no capability or device, or
the name held by another interface), a TUN on a host without IPv6 for a machine with no
IPv4, a host that will not be set up to forward for the realm, and an argument vector
anchorctl refuses outright. Giving up, it records why in `run/refused`, and a
`conflux up`, `start` or `install` waiting for the anchor fails with those words about a second
after it is written ([service.md](service.md)).

Where the logs are: the system's, everywhere. `journalctl -u conflux -n 50` on Linux,
`/var/log/messages` on FreeBSD, `/var/log/daemon` on OpenBSD, the unified log on macOS
(`log show --last 1h --predicate 'process == "logger"' | grep conflux`), and the
Application event log on Windows, under the source `conflux`. A start that times out names
the right one for the machine.

## Renewal is failing

`conflux status` says so and names the last error:

```
  credential   valid until 2026-10-06T06:35:43Z (8d 4h)
  renewal      failing since 2026-09-26T08:10:00Z: dial tcp: no route to host
```

While the credential is still valid this is a warning: conflux retries every minute
and there are days of budget. Once it says `EXPIRED`, a running anchor stays up but every
handshake it attempts is refused, and a restarted one does not start at all — anchor
will not build an anchor on an expired credential — so the supervisor keeps retrying,
renewing first each time, until a renewal gets through.

**It will recover on its own.** The renewal route works after expiry — it asks for
the AnchorID and the taints the manifest names, and a guardian's for the bearer the
manifest carries as well — so a machine that has been off for a month renews on its next
launch and keeps its address. conflux will
never re-enrol to work around a failed renewal, because that would draw a new identity
and orphan every peer — see [credentials.md](credentials.md).

## Collecting a bug report

```console
$ conflux version           # names the exact anchor binaries
$ sudo conflux status
$ sudo journalctl -u conflux -n 100 --no-pager
$ sudo conflux peers
$ sudo conflux routes
```

`conflux version` prints both anchor SHA-256s, which is what identifies the build.
Nothing in that output contains key material.
