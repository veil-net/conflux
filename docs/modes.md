# The five modes

conflux runs an anchor one of two ways, and they are mutually exclusive. Not by
conflux's choice — anchor refuses a configuration that asks for both, before anything
starts. The third mode is the second way with nothing served: a seed, an anchor that is a
bootstrap entry and relay for the realm and nothing else ([Seed](#seed--conflux-seed)).
The fourth runs no anchor at all: the daemon's observer alone, which
inventories the cryptography of the host's traffic under the machine's credential
([Observing](#observing--conflux-observe)). The observer also runs beside any anchor.
The fifth runs a dedicated PQC RAID data node (`anchor/data/1`) attached to an anchor
([DataNode](#datanode--conflux-datanode)).

This page is about what the machine gets out of the realm. What the anchor reaches
the realm *over* is a separate question with its own page — the host's IP network by
default, or a link named by `--uplink`, which works with `up`, `proxy`, `seed` and `datanode` below.
See [uplink.md](uplink.md).

## TUN — `conflux up`

The daemon creates a real network interface — on Linux and Windows named after the
anchor, `anchor` and the start of its AnchorID (`anchor6btpa3gn6`), unless `--interface`
names another; macOS numbers its own `utunN` and the BSDs their own `tunN` — and the host
kernel owns the overlay addresses; `conflux status` names the one the anchor holds.
`ping`, `ssh`, a browser, anything on the machine can use the overlay without knowing it
exists. This needs `CAP_NET_ADMIN` on Linux, root on macOS and the BSDs, Administrator and
`wintun.dll` on Windows — and that is what `anchord` is given: on Linux it runs as
conflux's own account with `CAP_NET_ADMIN` and nothing else, unless the host's firewall
takes changes only from root. See
[security.md](security.md#what-anchord-runs-as).

Because the kernel owns the address, a service published on the overlay is an ordinary
`bind` — there is no proxy to configure and conflux offers none.

A host whose kernel has no IPv6 (Linux booted with `ipv6.disable=1`, a BSD kernel without
`INET6`) cannot hold the overlay's IPv6 address, which is every overlay address: its
interface holds the machine's IPv4 alone, which anchor encapsulates across the overlay
([ipv4.md](https://github.com/veil-net/anchor/blob/main/docs/ipv4.md)), and it serves only IPv4 as a router or an exit. So such a host needs an
IPv4 of its own. Without one, from `--no-ipv4` or a blank answer to the prompt, anchor refuses
the start, and `conflux up` fails once the supervisor gives up, saying so and what to
run: `conflux up --ipv4 ADDRESS`. IPv6 merely turned off by `sysctl` is a host with IPv6, and
userspace mode, below, needs none from the host.

### Exits

Both exit flags work in either mode, on `up` and on `proxy`:

```console
$ sudo conflux up --serve-exit      # be a way out to the public internet for the realm
$ sudo conflux up --use-exit        # send this machine's own internet over the overlay
```

They are alternatives — a machine can do either or neither, and anchor refuses both,
since an exit sends the internet out of this host and `--use-exit` sends this host's
internet to an exit — and both are off unless asked for. conflux passes them explicitly in whichever direction they were set
rather than letting the enrolment manifest supply them, because an anchor that became
an internet exit because a document said so is the worst kind of surprise. `--no-serve-exit`
and `--no-use-exit` are the way back.

An exit with an interface forwards out of the host, which anchor sets up on Linux; see
[`--subnet`, and what the host has to be](#--subnet-and-what-the-host-has-to-be),
which has the same requirement for the same reason. In userspace `--use-exit` covers only
the anchor's own traffic, since nothing else on the host sees the overlay.

`--gateway` puts an exit or subnet router into forward-only gateway mode (available on both
`up` and `proxy`): the anchor forwards traffic for peers without answering on an overlay
address of its own. It requires `--serve-exit` or `--subnet`, refuses `--ipv4`,
`--use-exit` and reverse proxies, and like the exit flags is passed explicitly rather than
taken from the manifest (`--no-gateway` turns it off).

## Userspace — `conflux proxy`

The overlay lives entirely inside the daemon, in a userspace network stack. Nothing on
the host can see it, there is no interface, and no privilege is required to run it.
The way in is a reverse proxy you name:

```console
$ sudo conflux proxy 8080=127.0.0.1:3000
```

A peer connecting to overlay port 8080 gets a fresh connection to `127.0.0.1:3000`.
The backend is dialled per connection and is not resolved in advance, so a name that
does not resolve yet is legitimate.

conflux still needs root to *register the boot service* — a proxy that vanishes on the
next reboot is not what anyone asked for — but the anchor itself needs nothing, and is
given nothing: `anchord` runs as an account of its own, with no capability, on every
platform. On Linux, where the kernel's UDP buffer limits are below what quic-go sizes its
socket to, that account is given `CAP_NET_ADMIN` for the buffers alone; raising
`net.core.rmem_max` and `wmem_max` to 3670016 or more takes it away again. See
[security.md](security.md#what-anchord-runs-as).

The way out is a subnet or an exit, which this mode serves too: a **userspace router**.
Every connection a peer sends through it ends inside the anchor's own process, which
dials the destination from an ordinary socket of its own, TCP and UDP, so the far end
sees this host's address, as it would behind a translating router. Nothing on the host
is set up and no privilege is needed for that either. With `--subnet` or `--serve-exit`
the port specs may be left out:

```console
$ sudo conflux proxy --subnet 192.168.1.0/24 --serve-exit
```

An IPv4 works in both modes. Here the anchor's own stack holds it, so a peer reaches
the published ports at it as well as at the overlay IPv6 address.

## Seed — `conflux seed`

An anchor in userspace that serves nothing of this machine's: no interface, no proxied
service, no subnet, no exit, no gateway and no IPv4. What it gives the realm is itself — an entry other
machines bootstrap from, and a relay for them — which is what a node that only seeds a realm,
or a realm's first node, needs to be. Nothing on the host changes, and `anchord` runs as it
does for `proxy`: its own account and no privilege.

```console
$ sudo conflux seed --port 4700
$ sudo conflux up --peers ANCHORID@seed.example:4700     # on a machine bootstrapping from it
```

A bootstrap entry is a port as well as an address, so a seed needs a fixed `--port`, kept
for every run after it: one the kernel picks moves at every restart, and nobody could name
it. A credential that lists the port its anchor is found at (an issuer's `listenPort`) gives
it one, which anchor binds where conflux.json names none. Over an `--uplink` it binds no
socket and needs none; a seed that kept a port moves onto a link with
`--uplink DEV --no-port`. Once it is up, conflux prints the `--peers` entry the others name, with this
machine's AnchorID; the host part is whatever address they reach it at.

What a seed does not serve, `up` and `proxy` were given and kept: the IPv4, the subnets,
the exits, gateway mode, `outboundOnly`, `cryptoGate` and `dnsListen` stay in `conflux.json` for the next of them. Its proxy specs go, as `up` drops them.
A seed sets the served list to nothing, so a Subnets order an earlier anchor was given goes
with it ([The last set wins](#the-last-set-wins)). A member's Subnets order still reaches a
running seed, as it does any anchor, and the seed then forwards what it names, from its own
process, which `conflux status` says, until the next `conflux seed` sets the list to nothing
again. Relaying is as the credential says, and where it says nothing anchor's own `auto`,
which relays unless it knows it is behind a symmetric NAT.

## Observing — `conflux observe`

The daemon runs its observer and nothing else. The host copies the start of every flow
its interfaces carry to `anchord`, which reads each handshake and records whether its key
exchange was post-quantum, hybrid, classical or none, and which side held it back — each
record sent to a collector as it is made where an export is configured, and kept in the
daemon's inventory either way. The observer runs under the machine's credential, as an identity
its realm admits — enrolled as `up` enrols one where there is none, and renewed — and there is
no anchor, so the anchor's settings — the IPv4, the subnets and exits, the uplink, the peers
and the port — are kept, unused, for the next `up`, `proxy`, `seed` or `datanode`, which comes back with the
same identity.

```console
$ sudo conflux observe
$ sudo conflux up --observe              # beside an anchor with an interface
$ sudo conflux proxy 8080=127.0.0.1:3000 --observe
$ sudo conflux seed --port 4700 --observe
$ sudo conflux datanode --observe
```

Beside an anchor, in any mode, the observer also records what the anchor carries over
the overlay, as the anchor hands it on, so a userspace machine's traffic, which no capture
sees, is in the inventory as an interface machine's is.

What `anchord` is given is the capture and nothing else: `CAP_NET_RAW` on Linux, read
access to `/dev/bpf*` on macOS, `LOCAL SERVICE` on Windows. FreeBSD and OpenBSD have no
capture, and refuse. [observe.md](observe.md) has the rest.

## DataNode — `conflux datanode`

Runs a dedicated decentralized PQC RAID data node (`anchor/data/1`) attached to an anchor
(userspace by default, or with a TUN interface via `--tun`). Named `datanode` so
`conflux data ...` stays a transparent pass-through for bucket and object commands.
A DataNode may also be co-located on `up`, `proxy`, or `seed` with `--data` (and `--data-*` /
`--s3-*` flags). Works on all supported platforms, including FreeBSD and OpenBSD. Local
single-node storage, local scrub, and host-bound S3 (`127.0.0.1:…` or a host/TUN IP) work on
any valid credential, while multi-node overlay cluster participation, `overlay:<port>` S3
listeners, and DataNode OTLP export require a credential granting `datanode` (public alpha
credentials grant `protect` only).

```console
$ sudo conflux datanode --taint brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf
$ sudo mkdir -p /var/lib/conflux-s3 && sudo chown conflux:conflux /var/lib/conflux-s3 && sudo chmod 700 /var/lib/conflux-s3
$ sudo conflux datanode --s3-listen 127.0.0.1:9000 --s3-credentials-file /var/lib/conflux-s3/s3.ini
```

Key flags:

- `--tun` / `--no-tun` — attach a TUN interface instead of running in userspace.
- `--ipv4 ADDRESS` / `--no-ipv4` — set or clear the overlay IPv4 address without prompting (omitted preserves the saved value; enables dual-stack `overlay:<port>` S3 binding).
- `--yes` — skip interactive confirmation when switching off a configured `up` or `proxy` node.
- `--data-dir DIR` — external storage directory (outside `<root>`; refused with `--ephemeral`).
- `--data-zone ZONE` — failure-domain label propagated cluster-wide for deterministic zone-aware HRW placement (`<= 64` bytes of valid UTF-8 printable non-whitespace characters; leading/trailing whitespace trimmed on the CLI flag).
- `--data-shards K` / `--data-parity-shards M` — Reed-Solomon data and parity shard counts.
- `--data-max-size SIZE` / `--no-data-max-size` — optional storage quota for stored shards (e.g. `10GiB` or `500MB`; `0` or `--no-data-max-size` for unlimited).
- `--data-max-object-size SIZE` / `--no-data-max-object-size` — optional single-object size cap (e.g. `1GiB` or `500MB`; `0` or `--no-data-max-object-size` for unlimited).
- `--data-scrub-interval D` — periodic local shard integrity scrub interval.
- `--s3-listen ADDR` / `--no-s3` — enable or disable the AWS SigV4 S3-compatible HTTP gateway (`127.0.0.1:9000`, `127.0.0.1:0`/`[::1]:0` for ephemeral loopback binding — port `0` is allowed on loopback only — or `overlay:9000` dual-stack across userspace and TUN modes; refused with active `--gateway`; wildcard `0.0.0.0` is refused).
- `--s3-region R` — SigV4 signing region (default `veilnet`).
- `--s3-credentials-file FILE` — write a `0600` AWS INI credentials file (keys are auto-generated and persisted in `<dataDir>/meta/s3.creds` unless static `s3AccessKeyId`/`s3SecretAccessKey` are set in `conflux.json`; use `conflux s3 export FILE` to export or `conflux s3 rotate [--out FILE]` to rotate live without printing the secret).

For non-ephemeral service runs, `--s3-credentials-file` must resolve outside `<root>`, and on Linux
outside `/tmp`, `/var/tmp` (`PrivateTmp=yes`), `/home`, `/root`, and `/run/user`
(`ProtectHome=read-only`); `--ephemeral` runs may still write under `/tmp`.

Default managed storage lives under `<root>/data` when `anchord` drops privileges and
`<root>/data.root` when it runs as root/SYSTEM; conflux never copies multi-GB shards across
a privilege flip (it logs a warning if the sibling directory holds shards). Custom `--data-dir`
directories must be outside `.conflux` (omit `--data-dir` to use conflux's managed data
directory); they are validated for ownership and non-symlinked paths and are never deleted by
`conflux reset` or `conflux uninstall`.

## Why they cannot be combined

A rule of anchor's, and a fact about it:

**A reverse proxy needs userspace.** With a host interface the kernel owns the overlay
address, so binding it is an ordinary `bind` and a proxy would be a second, redundant
path to the same port. anchor refuses the combination rather than pick one.

**And one daemon holds one anchor.** So even setting the rule aside, a machine is in
one mode at a time. The same sentence is why an anchor has one uplink or one socket
and never both, though that is the medium and not the mode.

conflux checks all of this locally, before it starts anything, so the error names the
flag you typed rather than arriving from a child process as a gRPC status.

## Finding the realm, in any mode

No mode changes how an anchor finds its realm, and `--lan-discovery` is available on
`up`, `proxy`, `seed` and `datanode` because of it. Three sources are tried together: the bootstrap
list enrolment supplied (or `--peers`), the addresses that have worked before, and a
link-scoped probe of the networks this host is attached to. The third is the one that
setting names.

It is additive and cannot be anything else. The probe is sealed under the realm's root
public key, which a machine holds only after it has enrolled — so discovery decides who
is worth dialling, never who is let in, and a node with discovery off still finds the
realm through the list it was given. Turning it off is a privacy choice, not a
connectivity one: a probe tells every host on the link that an anchor is here and which
tree it belongs to, and a laptop repeats that on every network it joins. Nothing in it
identifies the anchor.

With `--uplink` it is off — there is no host network to probe and nothing on a cable to
answer — and only an explicit `--lan-discovery yes` is refused there. `auto` is passed to
anchor as `no` on a link, because anchor refuses a yes there and would otherwise take one
from the manifest. A machine configured once and later moved onto a link keeps starting.

## Ephemeral, in any mode

`--ephemeral` on `up`, `proxy`, `seed` or `datanode` is not a mode of its own but a way to run any of
them: in the foreground, from a credential held in memory, with nothing of the machine's
read or written, and nothing left when anchord stops. It does not switch the machine's own
configured mode, which it never touches. See [ephemeral.md](ephemeral.md).

## Switching

Running one replaces another, and conflux says so:

```console
$ sudo conflux proxy 8080=127.0.0.1:3000
conflux: this machine was running in TUN mode.
  Userspace mode replaces that: one daemon holds one anchor, and an anchor with
  a host interface cannot also serve a reverse proxy …
```

The identity does not change. Only the mode does — along with what belonged to the
other one: switching to TUN clears the proxy specs, which only userspace serves.
Everything else is kept — the subnets, exits and gateway mode, which either mode routes
(gateway mode requires `--serve-exit` or `--subnet` and refuses `--ipv4`, `--use-exit` and
reverse proxies), and the IPv4, the taints, which are the credential's, the uplink, the
peers, stream fallback, the port and low latency. `--no-subnet`, `--no-serve-exit`,
`--no-gateway` and `--no-use-exit` are the way back from routing on either verb.

Switching to `conflux seed` keeps the identity too, and asks nothing, since the anchor stays:
it clears the proxy specs and serves none of what it keeps. `up` or `proxy` after it serve
the kept IPv4, subnets, exits and gateway mode again.

Switching to `conflux datanode` keeps the identity and enables the DataNode (userspace by default,
or TUN with `--tun`). It preserves `ipv4` (so dual-stack `overlay:<port>` S3 works), clears the proxy specs,
and keeps subnets, exits and gateway mode unused for the next `up` or `proxy`. Pass `--yes` off a terminal to confirm switching off a
configured `up` or `proxy` node.

Switching an anchor to `conflux observe` stops it, and the machine leaves its realm, so it is
asked first at a terminal and refused off one without `--yes`. It clears the proxy specs,
as `up` does, and keeps everything else, the identity included. Back again, `up`, `proxy`,
`seed` or `datanode` starts an anchor beside the observer, which stays on until `--no-observe`.

## Proxy specs

The grammar is `OVERLAYPORT[/NETWORK]=BACKEND[;allow-peer=ID,...][;allow-realm=REALMID,...][;allow-taint=NAME,...][;proxy-v2[=true|false]]`.

| Spec | Means |
|---|---|
| `8080=127.0.0.1:3000` | TCP on overlay port 8080 → `127.0.0.1:3000` |
| `53/udp=127.0.0.1:53` | UDP on overlay port 53 → `127.0.0.1:53` |
| `5432=[::1]:5432` | an IPv6 backend, bracketed |
| `8080=127.0.0.1:3000;allow-taint=prod;proxy-v2` | restrict callers to taint `prod` and prepend a PROXY protocol v2 header carrying verified identity TLVs |

The network defaults to `tcp` and must be `tcp` or `udp`. The port is 1–65535. The
backend is `host:port`, dialled per connection, so a named port is as good as a number.
Optional `;`-separated allowlists bound callers by `AnchorID` (up to 256), `RealmID` prefix
(up to 64), or taint name (up to 32); `proxy-v2` is TCP-only. Repeat the argument for more
than one; conflux refuses a duplicate overlay port rather than silently keeping the last.

## `--subnet`, and what the host has to be

`conflux up --subnet 192.168.1.0/24` — or the same on `conflux proxy` — offers to
forward that network to the rest of the realm. An entry is an interface name, a prefix,
or `*`. An interface name expands to every private network on it, so `eth1` follows
DHCP, and `*` is every private network on every interface — quote it, `--subnet '*'`,
or the shell expands it. Private networks only — RFC 1918, carrier-grade NAT
`100.64.0.0/10` and unique local IPv6, each wholly inside one of those — because
reaching the public internet through an anchor is what an exit is for. A prefix is the
network, so `192.168.1.7/24` is refused with the `192.168.1.0/24` it meant.

**An entry can be bound to some of this machine's own taints**, as `SPEC@a+b`:
`--subnet 192.168.1.0/24@office` offers that network only to peers whose taints pass the
containment rule in [concepts.md](concepts.md#taints) against `{office}` as well, rather
than to every peer this machine exchanges data with; `eth1@office+lab` binds `eth1` to
`{office, lab}`. A binding must name taints this machine is in, so a machine with no
taints can bind nothing. anchor's limits are checked here first: at most 64 entries,
each at most 255 bytes, and at most 16 distinct compartments bound across the list.

**In userspace there is nothing to set up**: the anchor forwards from its own process.

**With an interface the host forwards, and on Linux anchor sets it up.** As the anchor
starts it turns forwarding on, translates the realm's sources, clamps TCP's MSS and lets
its interface past a firewall that drops forwarded traffic; as it stops it puts each back.
That needs `nft` (on a kernel with NAT in the inet family, 5.2 or later) or `iptables`
and `ip6tables` on nf_tables, and a writable `/proc/sys` — a container cannot write one, so
start it with forwarding already on (`--sysctl net.ipv4.ip_forward=1 --sysctl
net.ipv6.conf.all.forwarding=1`). A host that will not be set up stops the anchor with the
reason, before anything is offered, and conflux gives up on it rather than retrying. On
macOS, the BSDs and Windows anchor sets nothing up and names the commands for that host
as it starts: forwarding, a NAT rule, and on macOS and the BSDs MSS clamping in
`pf.conf`. conflux adds nothing to either.

One thing to know before you type it: an entry that matches no private network the
machine is actually attached to **stops the anchor** rather than being advertised on
faith. conflux checks what it can locally first, so the refusal arrives from conflux
and not as a daemon that will not start.

### The last set wins

conflux starts the anchor with the list in `conflux.json`, as `-serve-subnets`. A member
whose credential grants the `subnets` capability can replace it while it runs, with a
Subnets order (`conflux subnets -peer ID -set …`; see
[commands.md](commands.md#realm-control)). anchor keeps that list in its directory —
`/var/lib/.conflux/anchor/subnets.json` on Linux, as `{"subnets", "by", "at"}` — and serves
it in place of the configured one from every start, a reboot included. Unlike the
configured list, an entry in it that matches nothing on the host is withheld until it
does rather than stopping the anchor.

A plain re-run of `up` or `proxy`, `conflux start` and a reboot all keep the order's
list. An `up` or `proxy` with `--subnet` or `--no-subnet` sets the list again, and so does
every `seed` or `datanode`, which sets it to nothing: conflux removes the order's file before
it restarts the anchor, and says whose order it replaced. While an order's list is served,
`conflux status` and the report after `up` or `proxy` say so (on a seed, `status`, its
line ending `where a seed forwards nothing of its own; conflux seed run again drops it`,
and on a datanode, `where a data node forwards nothing of its own; conflux datanode run again drops it`):

```
  forwarding   10.9.0.0/24@lab — set by an order from anchor… at 2026-10-06T09:00:00Z, in place of conflux.json's; --subnet or --no-subnet sets it again
```
