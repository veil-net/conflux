# conflux

conflux puts one machine on a VeilNet overlay with a single command. It bundles
`anchord` and `anchorctl`, enrols against the public realm with no account and no key
to manage, and comes back at the same overlay address after a reboot. Joining takes
one command; rejoining takes none.

Everything `anchorctl` can do, conflux can do too — any command conflux doesn't
recognise is passed straight through to it unchanged. What conflux adds on top is
enrolment, credential renewal, a configuration file, a boot service, `conflux update` for
itself, and `conflux cert`, a FIPS 140-3 certificate toolkit.

It can also run no anchor at all: `conflux observe` runs the daemon's observer alone, an
inventory of which services this host's traffic reaches and whether each key exchange is
post-quantum, from every boot, under the machine's own credential.

It also runs against a **self-hosted guardian**: an operator running their own control
plane and their own subtree of the realm tree. That deployment is the opposite shape —
machines are commissioned in advance and there is no enrolment route at all, so
`conflux enrol --manifest FILE --api URL` installs the credential and `conflux up`
starts from it. Renewal then authenticates, and revocation exists, because there is
somebody keeping a record. See [credentials.md](docs/credentials.md).

## Quick start

Install the binary, run `conflux up` on one machine, then run it on every other
machine with the taint it printed. That's the whole setup.

### 1. Install the binary

```console
$ curl -fsSL https://raw.githubusercontent.com/veil-net/conflux/HEAD/install.sh | sh
```

On Windows, in 64-bit PowerShell as Administrator:

```powershell
irm https://raw.githubusercontent.com/veil-net/conflux/HEAD/install.ps1 | iex
```

The script takes this machine's build from the `latest` release, checks it against the
release's `SHA256SUMS`, and installs it as `/usr/local/bin/conflux`, or on Windows as
`C:\Program Files\conflux\conflux.exe`, on the PATH. It starts nothing and enrols
nothing: that is the next step, and yours to run. To pin a version or download by hand,
see [install.md](docs/install.md), which also has the platform-specific notes.

In a container, `ghcr.io/veil-net/conflux` runs the same release as an ephemeral anchor,
which keeps nothing and is gone when the container stops: see [container.md](docs/container.md).

The boot service runs a copy conflux places in its own directory (`/var/lib/.conflux/conflux` on Linux), which only root can
change, and `up`, `proxy`, `seed`, `observe`, `install`, `start` and `update` keep that copy current. To
build from source instead, see [build.md](docs/build.md)
(`make anchor-bins && make build`).

### 2. Bring up the first machine

```console
$ sudo conflux up

Minted a taint for this network:

    brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf

This machine's credential is issued in it, for the life of its identity. Share it:
any machine that runs

    conflux up --taint brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf

is issued a credential in it too, and joins this network and nothing else. Anybody
may ask for any name, so a taint is as private as it is hard to guess: keep it to
the machines meant to join.

An IPv4 lets the other machines on this network reach this one by a v4 address.
A private address is advertised to them; give each machine that should be
reachable on its own a different one. The IPv6 address is derived from this
machine's identity and needs no answer.

  IPv4 [e.g. 10.128.0.7/24, blank for none]: 10.128.0.1/24

Starting.

  anchor       anchor6btpa3gn6w4stipba4hekzho7caw6srfyy5puvbz7mfanaiept5a
  overlay      fd80:c4b9:99ae:4411:c531:fd4f:754f:f08a/48
  ipv4         10.128.0.1/24
  interface    anchor6btpa3gn6
  taint        brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf
  credential   valid until 2026-10-06T06:35:43Z (29d 23h)
  service      active (systemd: conflux.service, enabled at boot)
```

There's no account to create and no key to manage — `up` enrols this machine against
the public realm in the taint it minted, starts an anchor, writes the configuration,
and registers the boot service.

### 3. Bring up every other machine

Give each one the taint from step 2 and its own address:

```console
$ sudo conflux up --taint brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf --ipv4 10.128.0.2/24
```

Passing `--taint` and `--ipv4` on the command line answers the prompt in advance, so
this is safe to run from a provisioning script. The taint is what the machine's
enrolment asks for, so it counts the first time: once a machine holds a credential its
taints are fixed, and a later `--taint` may only repeat them.

### 4. Check that it worked

```console
$ ping 10.128.0.1
$ sudo conflux status
$ sudo conflux peers
```

`status` prints conflux's state — mode, taint, address, credential expiry, service —
and `anchorctl status` beneath it. `peers` isn't conflux's at all; it's one of the
commands handed straight to `anchorctl`. Both read what only root may: the configuration, and
the daemon's token.

**That's the whole setup.** A reboot needs nothing typed: the service is registered
and enabled, the credential renews itself, and the machine comes back at the same
overlay address. `conflux down` stops the anchor now and keeps it stopped (through a reboot,
but on the BSDs), leaving the service and configuration in place, `conflux start` brings it
back, and
`conflux reset` removes them and the identity, keeping conflux as the installer left it, and
`conflux uninstall` removes every trace of conflux.

### Reverse proxy: publish a service without an interface

On a machine where you can't get `CAP_NET_ADMIN` — a container, a locked-down host, a
CI runner — skip the interface and publish the ports you want reachable instead:

```console
$ sudo conflux proxy 8080=127.0.0.1:3000 53/udp=127.0.0.1:53
```

A peer that connects to this machine's overlay port 8080 gets a fresh connection to
`127.0.0.1:3000`. Enrolment, `--taint`, and the boot service all work the same as
`up`; nothing appears on the host, and the anchor itself needs no privilege at all, so it
gets none: `anchord` runs as an account of its own with no capabilities — `sudo` is only
for registering the boot service, so the proxy survives a reboot.

Each spec is `OVERLAYPORT[/NETWORK]=BACKEND`; give more than one to publish more than
one port:

| Spec | Means |
|---|---|
| `8080=127.0.0.1:3000` | TCP on overlay port 8080 → `127.0.0.1:3000` |
| `53/udp=127.0.0.1:53` | UDP on overlay port 53 → `127.0.0.1:53` |
| `5432=[::1]:5432` | an IPv6 backend, bracketed |

The network defaults to `tcp`. The backend is dialled fresh per connection rather than
resolved up front, so a name that doesn't resolve yet is fine.

To add or remove a proxy on an anchor that's already running, without a restart, use
`anchorctl`'s own proxy command — it's a different thing from `conflux proxy`, which
decides the mode the machine boots into:

```console
$ sudo conflux anchorctl proxy                            # what it is serving
$ sudo conflux anchorctl proxy -add 9000=127.0.0.1:9000   # one more, now
```

Both are listed under [Commands](#commands).

### Generic uplink: join over a cable

An anchor normally binds a UDP socket, so it needs a host IP network underneath it. An
uplink replaces that: a file descriptor becomes the medium instead, and no socket is
bound at all. Point each end of a cable at its device, and the two machines share a
realm with no IP network between them:

```console
$ sudo conflux up --uplink /dev/ttyUSB0:115200 --taint brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf --no-ipv4
  anchor       anchor6btpa3gn6w4stipba4hekzho7caw6srfyy5puvbz7mfanaiept5a
  uplink       /dev/ttyUSB0:115200 — no socket bound, no address advertised
  interface    anchor6btpa3gn6
  taint        brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf
  service      active (systemd: conflux.service, enabled at boot)
```

`--uplink` decides the *medium*; the verb you put it on decides what the machine gets
out of it. The two questions are independent, so it works on `up`, `proxy` and `seed`:

```console
$ sudo conflux up --uplink /dev/ttyUSB0:115200               # a cable, and an interface
$ sudo conflux proxy 8080=127.0.0.1:3000 --uplink /dev/ttyS1  # a cable, and no interface
$ sudo conflux up --no-uplink                                 # back to the host's network
```

Two things worth knowing before you rely on the cable alone:

**Enrol while the machine still has internet access.** Enrolment is an HTTPS call to
the realm's API, and the cable can't carry it — the credential that admits this
machine to the realm has to exist before the realm is reachable at all. Run the
command once on a network, then move the machine; a second `conflux up` reuses the
identity and enrols nothing. Renewal needs the same connectivity, so a machine that
never sees the internet again only stays enrolled for thirty days.

**The line needs to be fast enough for a realm handshake.** That's a full TLS 1.3
exchange with ML-DSA certificates in both directions — twenty to thirty kilobytes,
comfortable at 115200 baud, usable at 19200, and marginal at 9600 against a
sixty-second idle timeout. conflux warns when the speed you give is under 19200. The
limit comes from the identity model, not the link, which is why LoRa and other
duty-cycled radios can't reach it at all rather than just being slow.

See [uplink.md](docs/uplink.md) for the device forms, what an uplink refuses beside
it, and the limits it still has.

### Observer: an inventory of this host's cryptography

To find out which of the connections this machine makes, serves or passes on are
post-quantum, and which side holds the rest back, observe instead of joining:

```console
$ sudo conflux observe --export collector.example:4317
  observer     af_packet, 0 flows held, 0 packets taken; credential valid until 2026-12-24T05:17:38Z
  records      each sent to collector.example:4317 as it is made, and kept in the inventory
  service      active (systemd: conflux.service, enabled at boot)
  anchord      conflux, with CAP_NET_RAW to copy what the host's interfaces carry, for the observer

$ sudo conflux inventory
SERVICE        PORT     PROTOCOL  KEY EXCHANGE  GROUP           LAGGING  ROLE    SOURCE      PROCESS  FLOWS
a.example      443/tcp  tls       hybrid        X25519MLKEM768  -        client  interfaces  curl     3
```

The host copies the start of every flow to the daemon, which reads each handshake and
records it; it carries nothing, so it can slow or break nothing. It runs under the machine's
credential, as an identity its realm admits, so a machine with none is enrolled as `up`
enrols one — in `--taint`'s taint, or a minted one — and it runs from every boot until it is
stopped. With `--export`, each record goes to that OpenTelemetry collector as it is made;
without one they stay in the daemon's inventory, which `conflux inventory` prints and
`conflux inventory -cbom` gives as a CycloneDX CBOM. `anchord` is given the capture and
nothing else — `CAP_NET_RAW` on Linux, read access to `/dev/bpf*` on macOS — and the
FreeBSD and OpenBSD builds refuse, having nothing to capture with.

`--observe` on `up`, `proxy` or `seed` runs the same observer beside an anchor, and it then records
what the anchor carries over the overlay too, in userspace as with an interface. Switching a
machine that runs an anchor to `conflux observe` stops the anchor, so it asks first. See
[observe.md](docs/observe.md).

### Four things worth knowing

**The prompt appears once.** conflux asks for an IPv4 because thirty-two bits are
too few to derive without collisions; the IPv6 address comes from the machine's
identity and needs no answer. Blank is a valid answer, and a common one, and conflux
remembers it. A second `conflux up` reads the existing configuration and prompts for
nothing — conflux will never change a machine's address just because a command got
run again. A host whose kernel has no IPv6 is the exception to blank: its interface can
hold only an IPv4, so `conflux up` there fails without one and says to run
`conflux up --ipv4 ADDRESS` ([modes.md](docs/modes.md#tun--conflux-up)).

**The taint decides who can reach you.** conflux generates one for the first machine
of a network, because the alternative isn't "no restriction" — an anchor with no
taints sits in the realm's default compartment, the same one every other unconfigured
anchor sits in. Machines with the same taint can exchange data; machines with
different ones aren't merely unreachable, they have no address for each other at all.
With more than one taint the rule is containment, not overlap — see
[concepts.md](docs/concepts.md).

**The taint is granted, and fixed for the life of the identity.** The enrolment asks
for it, the credential that comes back commits to it, and a renewal restates it. A
different taint is a different identity — `conflux reset --yes`, then `conflux up --taint` —
with a new AnchorID and a new overlay address. See
[credentials.md](docs/credentials.md#taints-are-the-credentials).

**`up`, `proxy`, `seed` and `observe` are exclusive.** One daemon holds one anchor, and an
anchor with a host interface can't also serve a reverse proxy — the kernel owns the
overlay address in that mode, so a service just binds it directly — a seed serves nothing,
and `observe` runs no anchor at all. Running any of them replaces another, and conflux
says so when it does.

## The four modes

| | `conflux up` | `conflux proxy` | `conflux seed` | `conflux observe` |
|---|---|---|---|---|
| What the host gets | a TUN interface: `ping`, `ssh`, everything | nothing on the host | nothing on the host | an inventory of its own traffic's cryptography |
| What the realm gets | this machine, at an overlay address | the named services, at overlay ports | a bootstrap entry and relay, at a fixed port | nothing: no anchor joins it |
| Privilege to run | root, to register the boot service | root, to register the boot service | root, to register the boot service | root, to register the boot service |
| What `anchord` runs with | its own account and `CAP_NET_ADMIN` on Linux; root on macOS and the BSDs, SYSTEM on Windows | its own account and nothing else (`LOCAL SERVICE` on Windows) | as `proxy` | its own account and the capture: `CAP_NET_RAW` on Linux, `/dev/bpf*` on macOS, `LOCAL SERVICE` on Windows |
| Needs a credential | yes, enrolled or installed | yes, enrolled or installed | yes, enrolled or installed | yes, enrolled or installed: the observer runs under it |
| Needs `wintun.dll` on Windows | yes | no | no | no |
| Can forward a subnet or serve an exit | yes, the host forwards | yes, from the anchor's own process | a subnet only by a member's Subnets order, which the next `conflux seed` drops; no exit | no |
| Can run over an uplink | yes, `--uplink` | yes, `--uplink` | yes, `--uplink` | no |
| Boot service | yes | yes | yes | yes |

The observer also runs beside any anchor, with `--observe`, and then adds its capture
to what `anchord` is given.

**Mode and medium are different questions.** The mode is what this machine gets out
of the realm, and `up`, `proxy`, `seed` and `observe` are exclusive. The medium is what the
anchor reaches the realm over — the host's IP network by default, or a link named by
`--uplink` — and `up`, `proxy` and `seed` each work over either medium. See
[modes.md](docs/modes.md) and [uplink.md](docs/uplink.md).

**An anchor that keeps nothing.** `--ephemeral` on `up`, `proxy` or `seed` runs in the foreground
from a credential held in memory alone — enrolled, or piped in with `--manifest -` — and
writes and registers nothing. When anchord stops, everything is gone. `proxy --ephemeral`
and `seed --ephemeral` need no root at all. See [ephemeral.md](docs/ephemeral.md).

**Post-quantum certificates.** `conflux cert` is a certificate toolkit in the spirit of
OpenSSL's: keys, requests, certificates, revocation lists and chain checks, ML-DSA-87 by default,
made and checked with the Go Cryptographic Module in FIPS 140-3 mode; a managed CA that remembers
what it issued and revoked; and a TLS client and server
that say whether a handshake's key exchange and authentication are post-quantum. Its output is
read by OpenSSL 3.5, and it reads OpenSSL's. See [cert.md](docs/cert.md).

## Commands

| Command | What it does |
|---|---|
| `conflux up [--taint T] [--ipv4 ADDRESS \| --no-ipv4] [--subnet CIDR]... [--uplink DEV \| --no-uplink] [--peers [ANCHORID@]HOST:PORT] [--lan-discovery yes\|no\|auto]` | enrol if needed, start in TUN mode, register the boot service |
| `conflux proxy PORT[/NETWORK]=BACKEND ... [--taint T] [--ipv4 ADDRESS \| --no-ipv4] [--uplink DEV] [--peers [ANCHORID@]HOST:PORT] [--lan-discovery yes\|no\|auto]` | enrol if needed, start in userspace mode serving those backends |
| `conflux seed [--port N \| --uplink DEV] [--taint T] [--peers [ANCHORID@]HOST:PORT] [--lan-discovery yes\|no\|auto]` | enrol if needed, start in userspace serving nothing: a bootstrap entry and relay for the realm |
| `conflux observe [--loopback] [--hide-names] [--export HOST:PORT] [--yes]` | run the observer and no anchor, from every boot; `--observe` on `up`, `proxy` or `seed` runs it beside one |
| `conflux enrol --manifest FILE [--api URL] [--ipv4 ADDRESS]` | install a credential this machine was given, instead of drawing one |
| `conflux down` | stop the anchor now, and keep it stopped until `conflux start`; the boot service and the configuration stay |
| `conflux start` | start it again now, from the configuration already on disk |
| `conflux renew` | fetch a fresh credential and install it on the running anchor and observer, hot |
| `conflux status` | conflux's state, and `anchorctl status` beneath it |
| `conflux install` | register the boot service; start it if a configuration exists |
| `conflux reset` | leave the machine as the installer left it: remove the boot service, the configuration and the identity, and keep conflux |
| `conflux uninstall` | remove everything of conflux's from the machine: the boot service, the configuration, the identity and conflux itself |
| `conflux version` | conflux's version, and the anchor build it carries |
| `conflux update [--dev [--yes]] [--check]` | replace the installed conflux with the newest release, `latest`, once asked at a terminal where the installed one is a dev build, or with `--dev`, once asked or given `--yes` (for scripts and CI), the newest dev build, `dev-latest`; verified, and the anchor restarted on it |
| `conflux cert genkey \| req \| selfsign \| sign \| verify \| show \| convert \| match \| fingerprint \| crl \| ca \| p12 \| probe \| serve` | make and check ML-DSA (and ECDSA, RSA, Ed25519) keys, certificates and revocation lists, keep a CA, bundle PKCS#12, and probe and serve TLS, in FIPS 140-3 mode; see [cert.md](docs/cert.md) |
| `conflux anchorctl ARGS...` | run the embedded `anchorctl`, uninterpreted |
| *anything else* | passed to `anchorctl` unchanged: `peers`, `routes`, `events`, `metrics`, `send`, `inspect`, … and the realm's control over its members, `block`, `taints`, `subnets`, `telemetry` |

**A closed set of names is conflux's; everything else is anchorctl's.** Five of them
shadow a command anchorctl already has, and each collision is resolved rather than
guessed: bare `conflux status` is conflux's, and prints anchorctl's status beneath it,
while `conflux status -watch 5s` forwards to anchorctl because it was given arguments.
`conflux proxy 8080=127.0.0.1:3000` starts userspace mode; `conflux anchorctl proxy
-add 8080=127.0.0.1:3000` adds a proxy to an anchor that's already running. Bare
`conflux renew` fetches a credential and installs it, while `conflux anchorctl renew
-cred FILE` installs one you already hold, and `conflux start` starts from the saved
configuration where `conflux anchorctl start -identity FILE …` builds one from
arguments; `conflux observe` decides what the machine runs from every boot, where
`conflux anchorctl observe` reports on the observer running now, and `-start` and `-stop`
are pointed there. `inventory` is anchorctl's and passes straight through. `stop` and
`restart` are refused outright rather than passed through —
running them directly would leave conflux's configuration describing an anchor that
isn't the one actually running. The set is checked against the embedded binary by a
test.

## Where things live

| Linux | macOS | FreeBSD, OpenBSD | Windows |
|---|---|---|---|
| `/var/lib/.conflux/` | `/Library/Application Support/.conflux/` | `/var/db/.conflux/` | `%ProgramData%\.conflux\` |

One directory per machine — the configuration, the identity and state, the extracted
anchor binaries, the service's copy of conflux, and in `run/` the socket and token —
root-owned, fixed, and with no home directory involved anywhere: the boot service runs
as root, and a path under `$HOME` is a path it can't read. `anchord` itself runs as an
account of its own wherever that costs it nothing, which reaches only its own corners of
it. See [config.md](docs/config.md) and
[security.md](docs/security.md#what-anchord-runs-as).

## Documentation

| Page | What it covers |
|---|---|
| [install.md](docs/install.md) | Getting a binary onto each platform, and verifying it. |
| [concepts.md](docs/concepts.md) | Realm, anchor, overlay address, and taints — including the arithmetic people get wrong. |
| [modes.md](docs/modes.md) | TUN, userspace, seed and observing, why they cannot be combined, subnets and their prerequisites. |
| [observe.md](docs/observe.md) | The observer: what it records, where its records go, what `anchord` is given to capture on each platform. |
| [cert.md](docs/cert.md) | `conflux cert`: ML-DSA keys, requests, certificates and revocation lists, made and checked in FIPS 140-3 mode; probing and serving TLS; and how they meet OpenSSL's. |
| [ephemeral.md](docs/ephemeral.md) | An anchor in the foreground from a credential held in memory alone: nothing written, nothing registered, nothing left when it stops. |
| [container.md](docs/container.md) | The image, `ghcr.io/veil-net/conflux`: what is in it, its tags, and what each ephemeral run needs from the container. |
| [uplink.md](docs/uplink.md) | Running over a link instead of a host IP network: the device forms, the line speeds, the limits. |
| [commands.md](docs/commands.md) | Every command, every flag, what reaches anchorctl, and the exit codes. |
| [config.md](docs/config.md) | The configuration file, the manifest, file modes, and the layout on each OS. |
| [service.md](docs/service.md) | The boot service: systemd, launchd, rc on the BSDs, and the Windows service. |
| [control.md](docs/control.md) | The control channel: the group whose members may run the VPN without root, and what it answers. |
| [credentials.md](docs/credentials.md) | The two issuers, enrolment, the window, renewal, and what "the only copy" means. |
| [windows.md](docs/windows.md) | `wintun.dll`, why it is not embedded, the pinned digest, and Defender. |
| [security.md](docs/security.md) | What conflux adds to anchor's threat model: an executable on disk and a key in a file. FIPS 140-3 mode, and what may be claimed of it. |
| [troubleshooting.md](docs/troubleshooting.md) | Symptom, cause, and what to do about it. |
| [build.md](docs/build.md) | Building from source, where the anchor binaries come from, cross-compiling. |
| [testing.md](docs/testing.md) | What is tested, how, and what has no coverage. |

## What conflux is not

It's not a second implementation of anything. Every packet decision, every credential
check, and every route belongs to [anchor](https://github.com/veil-net/anchor);
conflux just chooses the arguments and keeps the files. If something goes wrong on the
wire, anchor's documentation is where to look.

It doesn't change anchor's credential format or protocol, and it doesn't reimplement
anything `anchorctl` already does.

## License

[CC BY-NC-SA 4.0](LICENSE) — free to share and adapt, with attribution, for
non-commercial purposes, as long as anything built on it carries the same license.
