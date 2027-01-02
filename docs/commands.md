# Commands

conflux keeps a closed set of names for itself. Every other argument vector is handed
to the embedded `anchorctl` unchanged — not parsed, not rewritten, not validated.

## The split

conflux's: `up`, `proxy`, `seed`, `datanode`, `s3`, `observe`, `enrol`, `pair`, `start`, `down`, `install`, `reset`,
`uninstall`, `renew`, `status`, `version`, `update`, `cert`, `help`, plus two hidden
commands: `anchorctl` (the direct escape hatch) and `serve` (the boot service entry point).

anchorctl's, reached by typing them: `peers`, `nodes`, `route`, `routes`, `connect`, `punch`,
`events`, `metrics`, `refusals`, `export`, `inventory`, `telemetry`, `kill-flows`,
`rekey`, `snapshot`, `block`, `unblock`, `blocks`, `policy-rules`, `rate-limits`,
`residency`, `canary`, `active-defense`, `host-defense`, `crypto-gate`, `dns`,
`data`, `data-acl`, `data-freeze`, `forward`, `quarantine`, `unquarantine`, `quarantines`,
`jit`, `revoke-jit`, `jits`, `taints`, `subnets`, `send`, `subscribe`, `keygen`,
`issue`, `delegate`, `renew-link`, `install-link`, `id`, `inspect`, `config`,
`mint-realm`, `mint-anchor`. The two `mint-*` verbs exist only in the lockdown build,
which is the one conflux embeds; `root`, which mints a realm root, is not in that build
at all, and answers as an unknown command.

`export` is worth naming separately now, because there are two ways to set it and they
do not last equally long. `conflux anchorctl export -endpoint …` configures the running
daemon and is discarded at the next restart or SIGHUP; the `export` block in
`conflux.json` is rendered to anchord's config file on every start and is the durable
one. `conflux status` says which the daemon is currently obeying, and, where that is not what
`conflux.json` names, the collector it exports to or that it exports nothing. See
[config.md](config.md#export--where-telemetry-goes).

### Realm control

anchorctl's realm-control, policy, active-defense, incident-response, and data-node
commands pass through unchanged, none of them is a conflux verb, and `conflux help`
names them:

| Command | What it does | Needs the capability |
|---|---|---|
| `block -target ID [-days N] [-reason TEXT]` | shuts another member out of the realm, on every member, until the block ends or is lifted | `block` |
| `unblock -target ID` | lifts a block | `block` |
| `blocks` | lists the blocks in force | none |
| `quarantine -target ID [-reason TEXT]` | soft-quarantines a member while keeping its control plane reachable | `policy` |
| `unquarantine -target ID` | lifts a soft quarantine | `policy` |
| `quarantines` | lists active soft quarantines | none |
| `jit -id ID -target ID -peer ID [-ttl D] [-proto P] [-port N]` | grants time-bounded JIT access on a member | `policy` |
| `revoke-jit -id ID -target ID` | revokes an active JIT grant | `policy` |
| `jits` | lists active JIT grants | none |
| `taints -peer ID [-set A,B] [-timeout D]` | reads another member's compartments, or moves it to others | `taint` |
| `subnets -peer ID [-set A,B \| -clear] [-timeout D]` | reads what another member forwards for the realm, or replaces its list | `subnets` |
| `telemetry -from ID [-timeout D]` | asks another member how it is | `telemetry` or `data` |
| `kill-flows -target ID [-peer ID] [-proto P] [-port N] [-grant ID] [-timeout D]` | terminates active L4 flows on a member | `policy` |
| `rekey -target ID [-peer ID] [-timeout D]` | forces immediate ML-KEM session rotation on a member | `policy` |
| `snapshot -target ID [-cbom] [-max-entries N] [-timeout D]` | pulls a live forensic flow/session/observer snapshot from a member | `telemetry` |
| `policy-rules [-target ID] [-rule S] [-default-deny] [-outbound-only] [-delete]` | lists, publishes, or deletes L3/L4 policy rules | `policy` (write) |
| `rate-limits [-target ID] [-pps N] [-flows N] [-syns N] [-ttl D] [-delete]` | lists, publishes, or deletes per-identity L3 rate limits | `policy` (write) |
| `residency [-target ID] [...]` | lists, publishes, or deletes path-residency policies | `policy` (write) |
| `canary [-target ID] [...]` | lists, publishes, or deletes L3/L4 canary decoys | `defense` (write) |
| `active-defense [-kind K] [...]` | lists, publishes, or deletes TTL-bounded active defenses (`tarpit`, `mirage`, `freeze-egress`, `redirect`) | `defense` (write) |
| `host-defense [-add \| -remove \| -watch]` | manages opt-in host/underlay active-defense decoys | none (local) |
| `crypto-gate [-target ID] [...]` | lists, publishes, or deletes inline cryptographic policy gates | `policy` (write) |
| `dns [-target ID] [...]` | lists, publishes, or deletes split-DNS zones, signed names, and sinkholes | `policy` (write) (canary entries also require `defense`) |
| `data [-start \| -stop \| -create-bucket \| -delete-bucket \| -put \| -get \| -delete \| -list \| -rotate-key \| -rotate-s3-keys \| -scrub \| -watch \| -seed-lures]` | manages the PQC RAID data node (`anchor/data/1`), buckets, objects (unlimited-size streaming via `-file`/`-out`; `data -get -out FILE` prints `degraded=true\|false` from Anchor's `x-veilnet-degraded` trailer), and key rotation | none (local) |
| `data-acl [-publish \| -delete] [...]` | lists, publishes, or deletes `PolicyDataACL` bucket rules | `data` or `policy` (write) |
| `data-freeze [-publish \| -delete] [...]` | lists, publishes, or deletes `PolicyDataFreeze` WORM/decoy-bucket freezes | `data` or `policy` (write) |
| `forward [-add LISTEN=TARGET \| -rm LISTEN]` | manages local-to-overlay TCP port forwards on loopback | none (local) |

Orders that act on **another** member of the same realm need their capability in this
machine's credential. Capabilities are the issuer's to grant, as taints are: an alpha
credential grants none, so on an alpha machine these orders are refused with anchor's
explanation, and a guardian may grant them. They take a full 58-character AnchorID,
`anchor…`, as `conflux status` prints it — not the ten-character short form in the
tables `peers` and `blocks` print. For every private network on the member, use
`subnets -set '*'`.

A block does not stop anything. A blocked anchor keeps running, outside the realm, and
can exchange data with no peer, so its plain `peers` lists none; nothing on the blocked machine needs to be done when the
block is lifted. Stopping the anchor on *this* machine is `conflux down`, which closes it
gracefully and leaves the registration; see [service.md](service.md).

conflux starts every anchor with a directory, so a conflux machine can be the one an
order moves. A Taints order's grant is kept there and reapplied over the credential's
set at every start; conflux still starts from the credential's set, and `conflux status`
shows the credential's taints, since anchor reports no live set locally. A Subnets
order's list is served in place of `conflux.json`'s until `up` or `proxy` sets the list
again, or a `seed` or `datanode` sets it to nothing; see [modes.md](modes.md#the-last-set-wins).

### The five collisions

`start`, `proxy`, `renew`, `status` and `observe` exist on both sides. Each is resolved
explicitly. `TestTheCollisionsAreTheDocumentedOnes` reads the set off the embedded
binary, so a future anchor adding a colliding name fails CI here rather than shadowing
something silently.

**`help`** is conflux's, always, and is not counted among the five. Bare, it prints
conflux's visible commands followed by the curated `Node & Realm Commands` pass-through
list. `conflux help COMMAND` prints that command's own usage instead, whichever binary it
belongs to (except `stop` and `restart`, which are refused as below, and `help` and `status`,
which have no separate flag usage and print the overview). So does `conflux help -h`, which
names no command and asks for help's own usage. A leading `--` names no command either, and
is passed over, as `conflux anchorctl` passes it over: `conflux help --` prints the overview,
and `conflux help -- up` prints `up`'s usage.

**`status`** is resolved by arity. Bare `conflux status` is conflux's, and it prints
`anchorctl status` underneath — additive, so nothing is lost by conflux owning that
spelling. Given any argument it forwards, so `conflux status -watch 5s` and
`conflux status -h` do what an anchor user expects.

**`proxy`** is resolved by shape, and the ambiguous case is refused rather than
guessed. Positional `PORT=BACKEND` specs and the flags `conflux proxy -h` lists —
`--taint`, `--subnet` and the rest — are conflux's, in any order; any other flag is refused
as an unknown flag for `conflux proxy` (exit 2), and bare `conflux proxy` with no spec and
no flag prints `conflux proxy` usage and exits 2. Flags are told
from arguments as Go's flag package tells them by each verb with a flag set of its own — `up`,
`proxy`, `seed`, `datanode`, `observe`, `enrol`, `pair`, `start`, `down`, `renew`, `install`, `reset`, `uninstall`,
`update`, `version` and `serve` — and by `cert`'s commands, and so by the look `proxy`, `start`, `renew`
and `observe` take at their flags before their flag sets parse them. A flag that takes a value
takes the next word for it, whatever it looks like: in `--taint --` the `--` is the taint's,
and ends nothing. A `--` that is no flag's value ends the flags: every word after it is an
argument, whatever it looks like — a spec here, a file or a name for `cert`'s commands, and a
stray one the verbs that take flags alone name — and a verb with none after it is bare,
`conflux proxy --` as `conflux proxy` is. `-` is an argument too. Any other word with a leading
dash that is no flag's spelling, `---h`, is the package's to refuse, as bad syntax, exit 2. A
"leading dash means anchorctl" heuristic was considered and rejected: `--taint` leads with a
dash too, and Go's flag package treats `-x` and `--x` identically, so the double dash carries
no signal.

**`renew`** is resolved by shape, like `proxy`. conflux's takes no arguments at all:
it fetches a fresh credential from the enrolment API and installs it. anchorctl's
takes `-cred FILE` and installs one the caller already holds. Any flag reaching
`conflux renew` other than `-h` is refused as an unknown flag (exit 2); operators who need
anchorctl's own form can invoke the hidden `conflux anchorctl renew` escape hatch directly.

**`start`** is resolved by shape, like `renew`. conflux's takes no arguments at all:
it starts the anchor this machine is already configured for. anchorctl's builds one
from arguments the caller supplies. Any flag reaching `conflux start` other than `-h` is
refused as an unknown flag (exit 2); anchorctl's own form remains reachable via the hidden
`conflux anchorctl start` escape hatch.

**`observe`** is resolved by shape, like `proxy`. conflux's takes its own flags and no
argument, and decides what this machine runs from every boot: the observer, and no anchor.
anchorctl's reports on the observer of the running daemon, and starts or stops it until the
daemon next starts. Any other flag reaching `conflux observe` is refused (exit 2): `-start`
and `-stop` direct the caller to `conflux observe`, `conflux down`, `conflux up --observe`,
and `conflux up --no-observe`, and other unknown flags point to `conflux observe -h`. Bare,
it is conflux's, and since anchorctl's bare form only reports, a bare one on a
machine running an anchor asks before it stops it (`conflux observe`, above). `inventory` is
anchorctl's alone and passes straight through.

**`stop` and `restart`** are anchorctl's and conflux refuses to pass them through (including
via `conflux help stop` and `conflux help restart`). Running them directly would stop an
anchor conflux believes is running, or build one its configuration does not describe, and
the next reboot would silently disagree. The refusal directs the caller to `conflux down`
and `conflux start`.

## `conflux up`

```
conflux up [--taint T]... [--ipv4 ADDRESS | --no-ipv4] [--subnet CIDR... | --no-subnet] [--interface NAME]
           [--uplink DEV | --no-uplink] [--peers [ANCHORID@]HOST:PORT]... [--no-peers] [--api URL]
           [--port N | --no-port] [--low-latency | --no-low-latency] [--lan-discovery yes|no|auto]
           [--serve-exit | --no-serve-exit] [--gateway | --no-gateway] [--use-exit | --no-use-exit]
           [--fallback-peers SPEC]... [--no-fallback-peers] [--fallback-listen ADDR | --no-fallback-listen]
           [--fallback-domain NAME | --no-fallback-domain] [--fallback-cert FILE --fallback-key FILE | --no-fallback-cert]
           [--fallback-path PATH | --no-fallback-path] [--fallback-advertise URL... | --no-fallback-advertise]
           [--fallback-after DURATION | --no-fallback-after]
           [--observe | --no-observe] [--observe-loopback] [--observe-hide-names]
           [--outbound-only | --no-outbound-only] [--cred-renewal-lead D | --no-cred-renewal-lead]
           [--rate-limit-pps N] [--rate-limit-flows N] [--rate-limit-syns N] [--no-rate-limit]
           [--crypto-gate-mode audit|enforce ...] [--no-crypto-gate] [--dns-listen IP:PORT | --no-dns-listen]
           [--data | --no-data] [--data-dir DIR] [--data-zone ZONE] [--data-shards K --data-parity-shards M]
           [--data-max-size SIZE | --no-data-max-size] [--data-max-object-size SIZE | --no-data-max-object-size]
           [--data-scrub-interval D] [--s3-listen ADDR | --no-s3] [--s3-region R] [--s3-credentials-file FILE]
           [--export HOST:PORT [--export-insecure]] [--ephemeral [--manifest FILE|-]]
```

Enrols this machine if it has never been, starts an anchor in TUN mode, writes the
configuration, and registers the boot service.

| Flag | Meaning |
|---|---|
| `--taint T` | the taint to enrol in; repeat for more than one. On a machine with no credential yet it is the enrolment's request: the first machine of a network omits it, and conflux mints one and prints it; every other machine passes that one to join. Once a machine holds a credential its taints are fixed: the same set is accepted, and any other is refused, naming `conflux reset --yes` and then `conflux up --taint`, which is a new identity. See [concepts.md](concepts.md#taints) and [credentials.md](credentials.md#taints-are-the-credentials). |
| `--ipv4 ADDRESS` | this machine's IPv4: an address, or an address and the length of the range routed to peers, `10.128.0.7/24`. Any global unicast IPv4 address; see below. |
| `--no-ipv4` | no IPv4 of its own, without prompting. It still reaches IPv4 peers. |
| `--subnet CIDR` | a network this machine forwards for the realm: an interface, a private network with no host bits set, or `'*'` for every private network on every interface, each optionally bound to some of this machine's taints as `SPEC@a+b`; repeat for more. It replaces a list a member's Subnets order set. See [modes.md](modes.md#--subnet-and-what-the-host-has-to-be). |
| `--no-subnet` | forward nothing for the realm; the way back from `--subnet`, and from a member's Subnets order. |
| `--interface NAME` | the network interface name. Default: the anchor's own, `anchor` and the start of its AnchorID, which `conflux status` shows. Linux and Windows honour it; macOS numbers its own `utunN` and the BSDs their own `tunN`, taking a name of that form as the unit to ask for, and `conflux status` says so rather than naming one that is not there. A name anchor would refuse — on Linux anything but 1 to 15 of letters, digits and `_.+@-` (what a firewall rule can match once the interface routes subnets or an exit, which a member's Subnets order can turn on at any time); on macOS `utun` followed by anything but a number — is refused here, for good, rather than retried. |
| `--uplink DEV` | reach the realm over a link rather than the host's network: `/dev/ttyUSB0`, or `/dev/ttyUSB0:115200` with a line speed. See [uplink.md](uplink.md). |
| `--no-uplink` | go back to the host's network on a machine configured for a link. |
| `--peers HOST:PORT` | a bootstrap entry, where to start looking for the realm, as `HOST:PORT`, or `ANCHORID@HOST:PORT` to name the anchor expected there, as a seed prints it; repeat for more. Enrolment supplies these, so it is an override — see below. |
| `--no-peers` | forget an override and go back to the list enrolment supplies. |
| `--api URL` | the enrolment API base. Default `https://api.veilnet.com.au`. |
| `--port N` | the UDP port to bind, 1–65535, kept for every run after unless `--ephemeral`. With none kept, the credential's `listenPort` applies, where it lists one, else the kernel picks one. |
| `--no-port` | forget the kept port: the credential's `listenPort` again, else the kernel's choice. |
| `--low-latency` | carry frames on QUIC datagrams: no head-of-line blocking between flows to one peer, and a lost frame stays lost rather than holding up the ones behind it. |
| `--no-low-latency` | go back to carrying frames on streams. |
| `--lan-discovery` | `yes`, `no`, or `auto`. Probe the networks this host is attached to for anchors of the same realm tree — a third bootstrap source, tried *with* the configured and remembered ones rather than as a fallback when they are empty. `auto` is the default and passes nothing, which leaves the answer to enrolment's own `lanDiscovery` and, failing that, to anchor, where it is on. Typing `auto` is the way back from a persisted `yes` or `no`. Refused as an explicit `yes` beside `--uplink`: there is no host network to probe and nothing on a cable to answer. It never replaces enrolment — the probe is sealed under the realm's root public key, which a machine only holds once it has enrolled. |
| `--serve-exit` | offer this machine as a way out to the public internet. |
| `--gateway` | run in forward-only gateway mode: still forwards traffic for `--serve-exit` or `--subnet`, but refuses overlay, host-IP, reverse-proxy and application traffic addressed to this machine itself. Requires `--serve-exit` or `--subnet`; refused beside `--ipv4`, `--use-exit` or reverse proxies. Never prompts for an IPv4. |
| `--use-exit` | send this machine's own internet traffic over the overlay. |
| `--no-serve-exit`, `--no-gateway`, `--no-use-exit` | the way back from any of the three. Every pair here takes `--x=false` as `--no-x`, and `--no-x=false` as neither, so a script that templates `--serve-exit=$X` never turns on what `X=false` meant to leave off. |
| `--fallback-peers SPEC` | stream-fallback endpoint as `ANCHORID@tls://HOST:PORT` or `ANCHORID@https://HOST[:PORT][/PATH]`, dialled when UDP cannot reach any peer; repeat for more. Enrolment supplies these, so it is an override — omit to keep the manifest's list across renewals. Refused beside `--uplink`. |
| `--no-fallback-peers` | forget the override and go back to the `fallbackPeers` list enrolment supplies. |
| `--fallback-listen ADDR` | TCP address for the stream-fallback listener, e.g. `:443`. Seeded once from the manifest at `conflux enrol`, and always passed explicitly to anchorctl so `conflux.json` controls whether a listener is opened. Refused beside `--uplink`. |
| `--no-fallback-listen` | disable the stream-fallback listener and clear its domain, certificate, key, path and advertised URLs. |
| `--fallback-domain NAME` | DNS name for automatic ACME outer TLS on the stream-fallback listener (requires `--fallback-listen`, persistent state dir; alternative to `--fallback-cert`/`--fallback-key`). |
| `--no-fallback-domain` | forget the ACME domain for the stream-fallback listener. |
| `--fallback-cert FILE`, `--fallback-key FILE` | PEM certificate chain and private key files for the stream-fallback listener's outer TLS (set together; requires `--fallback-listen`; read inline by anchorctl so root-owned PEM files work when `anchord` drops privileges). |
| `--no-fallback-cert` | forget the PEM certificate and key for the stream-fallback listener. |
| `--fallback-path PATH` | HTTP path for the HTTPS stream-fallback carrier (default `/anchor`; requires `--fallback-listen`). |
| `--no-fallback-path` | forget the custom stream-fallback HTTP path and go back to `/anchor`. |
| `--fallback-advertise URL` | fallback URL to gossip to peers as `tls://HOST:PORT` or `https://HOST[:PORT][/PATH]` (up to 4, repeat for more), or `none` to disable advertising (requires `--fallback-listen`). When omitted, anchor auto-derives advertised endpoints from the listener's domain or discovered public IP. |
| `--no-fallback-advertise` | forget custom stream-fallback advertised URLs and let anchor auto-derive them. |
| `--fallback-after DURATION` | duration without UDP connectivity before dialling configured or gossiped stream-fallback endpoints, e.g. `10s`. Refused beside `--uplink`. |
| `--no-fallback-after` | forget the stream-fallback delay and go back to anchor's default (`10s`). |
| `--outbound-only`, `--no-outbound-only` | enable or disable stateful outbound-only endpoint lockdown (refuses unsolicited inbound overlay traffic). Always passed explicitly so a manifest cannot enable it silently. |
| `--cred-renewal-lead D`, `--no-cred-renewal-lead` | renew this long before credential expiry (e.g. `15m`), or clear back to the default 2/3-window trigger. |
| `--rate-limit-pps N`, `--rate-limit-flows N`, `--rate-limit-syns N`, `--no-rate-limit` | local per-identity L3 rate limits (packets/sec, new flows/sec, TCP SYNs/sec; each <= `10000000`), or clear them. |
| `--crypto-gate-mode M`, `--crypto-gate-deny-plaintext`, `--crypto-gate-min-tls V`, `--crypto-gate-require-pqc`, `--crypto-gate-unknown A`, `--crypto-gate-exempt-dns`, `--crypto-gate-allow-ports LIST`, `--crypto-gate-match-taints LIST`, `--no-crypto-gate` | configure or disable the local inline cryptographic policy gate (`audit` or `enforce`, optional plaintext denial, minimum TLS `none`/`1.2`/`1.3`, PQC requirement, unknown-traffic action `allow`/`deny`, DNS exemption, comma-separated allowed ports and matched taints). |
| `--dns-listen IP:PORT`, `--no-dns-listen` | bind or disable the local DNS stub UDP listener (loopback, RFC 1918, ULA, or CGNAT unicast only). |
| `--observe` | run the observer beside the anchor: an inventory of the cryptography of this host's traffic. See [observe.md](observe.md#beside-an-anchor). Naming it, or either option below, says what the observer is now, and an option not given is off; naming none keeps what is configured. |
| `--observe-loopback`, `--observe-hide-names` | observe the loopback interfaces too; leave the names flows were reached by out of the records. Each implies `--observe`. |
| `--no-observe` | stop observing. |
| `--export HOST:PORT` | send telemetry, each record the observer makes and each circuit the anchor relays, to the OTLP/gRPC collector there: the export on, that endpoint, `flows` and `metrics` on, and everything else `conflux.json`'s `export` block says kept — headers and TLS above all, which no command line takes. See [config.md](config.md#export--where-telemetry-goes). |
| `--export-insecure` | reach that collector without TLS. |
| `--ephemeral` | run in the foreground and keep nothing: the credential is held in memory, nothing is written or registered, and when anchord stops, or on Ctrl-C, everything is gone. Asks nothing; with neither `--ipv4` nor `--no-ipv4`, the IPv4 is the handed credential's or none. See [ephemeral.md](ephemeral.md). |
| `--manifest FILE`, `--manifest -` | with `--ephemeral`, run on this issued credential, read from FILE or stdin and never written, rather than enrolling. Without `--ephemeral` it is refused: a credential to keep is `conflux enrol`'s. |

An anchor listens on **every** interface, so `--port` is a port and not an address:
the host's addresses change underneath it, and pinning one is a promise the host
cannot keep. Name a port to write a firewall rule or a port-forward against; leave it
alone otherwise. It is refused beside `--uplink`, which binds no socket at all.

Neither exit nor gateway mode is ever inherited from the enrolment manifest: conflux
passes all three in whichever direction they were set, because an anchor that became an
internet exit or gateway because a document said so is the worst kind of surprise. They,
and the subnets, are kept when a machine switches to `proxy`, which routes them from the
anchor's own process.

Stream-fallback peer overrides (`--fallback-peers`) follow the same rule as `--peers`:
empty leaves the manifest's `fallbackPeers` in play across renewals. Stream-fallback
listener settings (`--fallback-listen`, `--fallback-domain`, `--fallback-path`) and
`--fallback-after` follow `export` and `ipv4`: `conflux enrol` validates and seeds them
into `conflux.json` once, and conflux passes them explicitly on every start so
`conflux.json` — never the manifest — decides whether a TCP fallback listener opens.

`--uplink` is the medium and the verb is the mode, so the flag means the same thing
on `proxy`, and neither answer constrains the other. A malformed spec, and the `fd:N`
form anchor takes but conflux's supervisor cannot hand over, are both refused here
rather than by a daemon at the next boot.

`--peers` is an override and its default — naming nothing — is a decision rather than
an omission. The enrolment manifest carries its issuer's own bootstrap list, and
anchorctl fills that field from the manifest only when no flag named it, so passing
nothing is what lets the API move a bootstrap node without every machine needing an
edit. Name one to bootstrap from an entry the manifest does not list: a seed of the realm's
own, as the `ANCHORID@HOST:PORT` that [`conflux seed`](#conflux-seed) prints, or a test node.
It persists like every other setting, so a machine brought up against one comes back to it
after a reboot.

With neither `--ipv4` nor `--no-ipv4`, conflux asks — once in the machine's life. The
answer is kept, "none" included, so re-running `up` or `proxy` asks nothing and never
changes the address. With nobody at a terminal to answer and neither flag given, it
exits 1 rather than hang, which is what makes it safe in a script.

The address is anchor's to interpret ([ipv4.md](https://github.com/veil-net/anchor/blob/main/docs/ipv4.md)):
anchor encapsulates IPv4 packets inside IPv6 across the overlay, so any global unicast
address works and two machines may share one. A private one is advertised, and peers reach
this machine at it; a public one is sent from and not advertised. Without one, the
machine still reaches IPv4 peers from anchor's shared default and is reached by its
IPv6 address.

Needs root.

## `conflux proxy`

```
conflux proxy PORT[/NETWORK]=BACKEND ... [--taint T]... [--ipv4 ADDRESS | --no-ipv4]
              [--subnet CIDR... | --no-subnet] [--serve-exit | --no-serve-exit] [--gateway | --no-gateway] [--use-exit | --no-use-exit]
              [--uplink DEV | --no-uplink] [--peers [ANCHORID@]HOST:PORT]... [--no-peers] [--api URL]
              [--port N | --no-port] [--low-latency | --no-low-latency] [--lan-discovery yes|no|auto]
              [--fallback-peers SPEC]... [--no-fallback-peers] [--fallback-listen ADDR | --no-fallback-listen]
              [--fallback-domain NAME | --no-fallback-domain] [--fallback-cert FILE --fallback-key FILE | --no-fallback-cert]
              [--fallback-path PATH | --no-fallback-path] [--fallback-advertise URL... | --no-fallback-advertise]
              [--fallback-after DURATION | --no-fallback-after]
              [--observe | --no-observe] [--observe-loopback] [--observe-hide-names]
              [--outbound-only | --no-outbound-only] [--cred-renewal-lead D | --no-cred-renewal-lead]
              [--rate-limit-pps N] [--rate-limit-flows N] [--rate-limit-syns N] [--no-rate-limit]
              [--crypto-gate-mode audit|enforce ...] [--no-crypto-gate] [--dns-listen IP:PORT | --no-dns-listen]
              [--data | --no-data] [--data-dir DIR] [--data-zone ZONE] [--data-shards K --data-parity-shards M]
              [--data-max-size SIZE | --no-data-max-size] [--data-max-object-size SIZE | --no-data-max-object-size]
              [--data-scrub-interval D] [--s3-listen ADDR | --no-s3] [--s3-region R] [--s3-credentials-file FILE]
              [--export HOST:PORT [--export-insecure]] [--ephemeral [--manifest FILE|-]]
```

Starts in userspace mode serving those backends. Same taint, IPv4, subnet, exit, gateway,
uplink, peers, stream fallback, security, rate-limit, crypto-gate, DNS stub, renewal-lead, API,
`--port`, `--low-latency`, `--lan-discovery`, observer, export and ephemeral flags as `up`, and the
IPv4 is asked the same once (never in `--gateway` mode).
Specs and flags may be written in either order.

With an IPv4 the anchor's own stack holds it, so a peer reaches these ports at it as
well as at the IPv6 address.

`--subnet` and `--serve-exit` make it a userspace router: anchor forwards each
connection from its own process, with nothing on the host set up and no privilege.
With either, the port specs may be left out, and a machine offering none of the three
is refused: an anchor that serves nothing is a seed, `conflux seed`. `--use-exit` here covers
only the anchor's own traffic, since nothing else on the host sees the overlay.

The grammar is `OVERLAYPORT[/NETWORK]=BACKEND[;allow-peer=ID,...][;allow-realm=REALMID,...][;allow-taint=NAME,...][;proxy-v2[=true|false]]`:
the network defaults to `tcp` and must be `tcp` or `udp`, the port is 1–65535, the backend is
`host:port`, `proxy-v2` is TCP-only, and a duplicate overlay port is refused rather than silently
keeping the last. See [modes.md](modes.md) for the spec table, and
`conflux anchorctl proxy` for adding and removing them on an anchor already running.

Needs root, only to register the boot service; `--ephemeral` needs none on Unix (Administrator on Windows).

## `conflux seed`

```
conflux seed [--port N | --no-port] [--uplink DEV | --no-uplink] [--taint T]...
             [--peers [ANCHORID@]HOST:PORT]... [--no-peers] [--api URL] [--low-latency | --no-low-latency]
             [--lan-discovery yes|no|auto] [--fallback-peers SPEC]... [--no-fallback-peers]
             [--fallback-listen ADDR | --no-fallback-listen] [--fallback-domain NAME | --no-fallback-domain]
             [--fallback-cert FILE --fallback-key FILE | --no-fallback-cert]
             [--fallback-path PATH | --no-fallback-path] [--fallback-advertise URL... | --no-fallback-advertise]
             [--fallback-after DURATION | --no-fallback-after]
             [--cred-renewal-lead D | --no-cred-renewal-lead]
             [--rate-limit-pps N] [--rate-limit-flows N] [--rate-limit-syns N] [--no-rate-limit]
             [--data | --no-data] [--data-dir DIR] [--data-zone ZONE] [--data-shards K --data-parity-shards M]
             [--data-max-size SIZE | --no-data-max-size] [--data-max-object-size SIZE | --no-data-max-object-size]
             [--data-scrub-interval D] [--s3-listen ADDR | --no-s3] [--s3-region R] [--s3-credentials-file FILE]
             [--observe | --no-observe] [--observe-loopback] [--observe-hide-names]
             [--export HOST:PORT [--export-insecure]] [--ephemeral [--manifest FILE|-]]
```

Starts an anchor in userspace that serves nothing of this machine's: a bootstrap entry
and relay for the realm, which relays as its credential says, or, where that says nothing, unless it is behind a symmetric NAT. Same taint, uplink,
peers, stream fallback, renewal-lead, rate-limit, API, `--port`, `--low-latency`, `--lan-discovery`, observer, export
and ephemeral flags as `proxy`. It takes no port spec, subnet, exit, gateway, IPv4,
interface, outbound-only, crypto-gate or DNS stub flags, each refused as a usage mistake (exit 2) naming the verb that takes it:
`--interface` is `up`'s, the IPv4, subnet, exit, gateway, outbound-only, crypto-gate and DNS stub flags `up`'s and `proxy`'s, and
a port spec `proxy`'s. What `up` and `proxy` were given of those is kept for them, and its
proxy specs are dropped.

A seed needs a port that outlives a restart, since it is half of the entry others name. The
first seed needs `--port`, kept for every run after, unless the credential it holds or is
handed lists a `listenPort`, which anchor binds where `conflux.json` names none, or it rides an
`--uplink`, which binds no socket; without any of them it is refused as a usage mistake naming
`--port`, before anything is minted or saved. A seed that kept a port moves onto a link with
`--uplink DEV --no-port`, since a port and an uplink are refused together. Once it is up it
prints the entry other machines put in their `--peers`, `ANCHORID@HOST:PORT`, with this
machine's AnchorID and port; on a link there is no port, and it says the link instead.

A seed sets the served list to nothing, so it drops a member's Subnets order, as `--no-subnet`
does; an order given to it while it runs makes it forward that list, which `conflux status`
shows, until the next `conflux seed`.

Needs root, only to register the boot service; `--ephemeral` needs none, as `proxy`'s.
See [modes.md](modes.md#seed--conflux-seed).

## `conflux datanode`

```
conflux datanode [--tun | --no-tun] [--ipv4 ADDRESS | --no-ipv4] [--yes] [--taint T]... [--port N | --no-port]
                 [--uplink DEV | --no-uplink] [--peers [ANCHORID@]HOST:PORT]... [--no-peers]
                 [--api URL] [--low-latency | --no-low-latency] [--lan-discovery yes|no|auto]
                 [--fallback-peers SPEC]... [--no-fallback-peers] [--fallback-listen ADDR | --no-fallback-listen]
                 [--fallback-domain NAME | --no-fallback-domain] [--fallback-cert FILE --fallback-key FILE | --no-fallback-cert]
                 [--fallback-path PATH | --no-fallback-path] [--fallback-advertise URL... | --no-fallback-advertise]
                 [--fallback-after DURATION | --no-fallback-after]
                 [--cred-renewal-lead D | --no-cred-renewal-lead]
                 [--rate-limit-pps N] [--rate-limit-flows N] [--rate-limit-syns N] [--no-rate-limit]
                 [--data-dir DIR] [--data-zone ZONE] [--data-shards K --data-parity-shards M]
                 [--data-max-size SIZE | --no-data-max-size] [--data-max-object-size SIZE | --no-data-max-object-size]
                 [--data-scrub-interval D] [--s3-listen ADDR | --no-s3] [--s3-region R]
                 [--s3-credentials-file FILE]
                 [--observe | --no-observe] [--observe-loopback] [--observe-hide-names]
                 [--export HOST:PORT [--export-insecure]] [--ephemeral [--manifest FILE|-]]
```

Runs a dedicated decentralized PQC RAID data node (`anchor/data/1`) attached to an anchor
(userspace by default, or with a TUN interface via `--tun`). Named `datanode` so
`conflux data ...` continues to pass through transparently to manage buckets, objects, and
key rotation.

| Flag | Description |
|---|---|
| `--tun`, `--no-tun` | Attach a TUN interface instead of running in userspace (default: userspace). |
| `--ipv4 ADDRESS`, `--no-ipv4` | Overlay IPv4 address or CIDR prefix (used for dual-stack `overlay:<port>` S3 binding), or clear it. Never prompts; omitting preserves the saved address. |
| `--yes` | Skip interactive confirmation when switching off a configured `up` or `proxy` node. |
| `--data-dir DIR` | Custom storage directory outside `<root>`; refused with `--ephemeral`. |
| `--data-zone ZONE` | Optional failure-domain label propagated cluster-wide for deterministic zone-aware HRW shard placement (`<= 64` bytes of valid UTF-8 printable non-whitespace characters; leading/trailing whitespace trimmed on the CLI flag). |
| `--data-shards K`, `--data-parity-shards M` | Reed-Solomon data and parity shard counts (`0` = auto). |
| `--data-max-size SIZE`, `--no-data-max-size` | Optional storage quota for stored shards (e.g. `10GiB`, `500MB`; `0` or `--no-data-max-size` for unlimited). |
| `--data-max-object-size SIZE`, `--no-data-max-object-size` | Optional single-object size cap (e.g. `1GiB`, `500MB`; `0` or `--no-data-max-object-size` for unlimited). |
| `--data-scrub-interval D` | Periodic local shard integrity scrub interval. |
| `--s3-listen ADDR`, `--no-s3` | Enable (`127.0.0.1:9000`, `127.0.0.1:0`/`[::1]:0` for ephemeral loopback binding — port `0` is allowed on loopback only — or `overlay:9000` dual-stack across userspace and TUN modes; refused with active `--gateway`; wildcard `0.0.0.0` refused) or disable the AWS SigV4 S3-compatible HTTP gateway. |
| `--s3-region R` | SigV4 signing region (default `veilnet`). |
| `--s3-credentials-file FILE` | Absolute path to write a `0600` AWS INI credentials file (outside `<root>`; on Linux outside `/tmp`, `/var/tmp`, `/home`, `/root`, and `/run/user` on service runs). |

`--data`, `--no-data`, and the `--data-*` / `--s3-*` flags above are also available on
`conflux up`, `conflux proxy`, and `conflux seed` to co-locate a DataNode alongside an anchor.
`--s3-secret-key` is intentionally omitted from the CLI; auto-generated SigV4 credentials persist
across restarts in `<dataDir>/meta/s3.creds` and can be exported with `conflux s3 export FILE`,
rotated live with `conflux s3 rotate [--out FILE]`, or written on start with
`--s3-credentials-file FILE`. Static `s3AccessKeyId`/`s3SecretAccessKey` in `conflux.json` are
passed to `anchorctl data -start` via `ANCHOR_S3_SECRET_KEY` rather than argv.

`--data-dir` is refused with `--ephemeral`, and any custom `--data-dir` must be outside `<root>`
(omit `--data-dir` to use conflux's managed data directory). For non-ephemeral service runs,
`--s3-credentials-file` must also be outside `<root>`, and on Linux outside `/tmp`, `/var/tmp`
(`PrivateTmp=yes`), `/home`, `/root`, and `/run/user` (`ProtectHome=read-only`); `--ephemeral`
runs may still write under `/tmp` (on Windows, `--ephemeral` requires Administrator).

`conflux reset` and `conflux uninstall` scan `<root>/data`, `<root>/data.root`, and (defensively,
if a hand-edited `conflux.json` names one) any custom `--data-dir` located inside `<root>` for
local shards, warn with shard count and total bytes, and require confirmation (or `--yes`) even
when `manifest.b64` is absent. External custom `--data-dir` paths outside `<root>` are left
untouched.

## `conflux s3`

```
conflux s3 export [--out] FILE
conflux s3 rotate [--out FILE]
```

Exports or rotates the managed DataNode S3 gateway's SigV4 credentials without printing the
secret access key to stdout or stderr.

- `conflux s3 export [--out] FILE` reads `<dataDir>/meta/s3.creds` safely (rejecting symlinks,
  hardlinks, and traversal) — refusing to export stale credentials that disagree with static keys
  or a live daemon — and writes a `0600` AWS INI file atomically.
- `conflux s3 rotate [--out FILE]` validates `--out` before calling `anchorctl data -rotate-s3-keys`,
  rotates the live listener's SigV4 keys without restarting, clears any static
  `s3AccessKeyId`/`s3SecretAccessKey` in `conflux.json` (on non-ephemeral nodes) so restarts keep
  the rotated credentials, and writes the new `0600` AWS INI file when `--out` is passed.

## `conflux observe`

```
conflux observe [--taint T]... [--api URL] [--loopback] [--hide-names] [--export HOST:PORT [--export-insecure]] [--yes]
```

Runs the daemon's observer and no anchor, writes the configuration, and registers the boot
service: from now and from every boot, until it is stopped. The host copies the start of every
flow to the daemon, which records each flow's cryptography. The observer runs under the
machine's credential, as an identity its realm admits: a machine with none is enrolled as `up`
enrols one, and the credential is renewed for the life of the identity. See
[observe.md](observe.md).

| Flag | Meaning |
|---|---|
| `--taint T` | the taint to enrol in, as on `up`: the request on a machine with no credential yet, minted when omitted, and checked against the credential's once one is held. |
| `--api URL` | the enrolment API, as on `up`. |
| `--loopback` | observe the loopback interfaces too. Windows' capture never sees them. |
| `--hide-names` | leave every name a flow was reached by out of the records and the inventory, the server's address in its place. |
| `--export HOST:PORT` | send each record, as it is made, and the daemon's telemetry to that collector, as on `up`. Without an export with `flows`, the records stay in the daemon's inventory, and conflux says so. |
| `--export-insecure` | reach it without TLS. |
| `--yes` | stop the anchor this machine runs without asking. |

The options say what the observer is now, as anchorctl's `observe -start` does: one not given
is off.

On a machine that runs an anchor, this stops it and the machine leaves its realm, with its
identity and every setting kept for the next `up`, `proxy`, `seed` or `datanode` — the proxy specs aside, which it
clears as `up` does. So it asks first at a terminal, and off one is refused without `--yes`:
anchorctl's bare `observe` only reports, and a script that meant that one must not stop an
anchor. `conflux up --observe` observes beside the anchor instead.

FreeBSD and OpenBSD have no capture, and are refused with exit 2 before anything is asked or
written.

Needs root, only to register the boot service. What the observer has seen is anchorctl's
`inventory`, which passes straight through: `conflux inventory`, or `conflux inventory -cbom` for a
CycloneDX CBOM.

## `conflux start`

```
conflux start
```

Starts the anchor now, from the configuration already on disk, in whichever mode it
names. Takes no arguments: it decides nothing, enrols nothing, and invents no
configuration.

The counterpart to `down`, and the reason it exists. `down` deliberately leaves the
boot registration and the configuration in place, so there has to be a word for
"bring that back now": on Linux, macOS and Windows the only one, since a machine `down` stopped
stays stopped through a reboot, and on the BSDs one that is not a reboot. Where there is a
configuration to start, it withdraws the down, as `install`, `up`, `proxy`, `seed`, `datanode` and `observe`
do.

It is mode-agnostic on purpose. `up` would do for a TUN machine, but `up` is not a
resume: it re-decides the configuration, and on a userspace machine it changes the
mode and drops the proxies. A machine serving eight ports cannot be brought back by
retyping eight specs correctly from memory.

| Situation | |
|---|---|
| not installed | exit 69, naming `install`, `up`, `proxy`, `seed`, `datanode` and `observe` — there is no service to start |
| installed, no configuration | exit 78, naming `up`, `proxy`, `seed`, `datanode` and `observe` — there is nothing to start; a member's start says the same |
| already running | restarts it. A `start` that refused would be answering a question nobody asked |

Needs root, or on Linux, macOS and Windows a member of the control group, whose start the
supervisor makes over the [control channel](control.md#confluxs-own-cli), without restarting
the service, and which says, as root's does, the configuration it starts from and prints
`conflux status`'s report once the anchor is up.

## `conflux down`

Stops the anchor now. The boot service stays registered and the configuration and
identity stay on disk. On Linux, macOS and Windows the anchor stays stopped: `down` records so
in the root (`down`) and restarts the service, whose supervisor comes back serving the
[control channel](control.md) and starts no anchor, through a restart and a reboot alike, until
`conflux start` (or `install`, `up`, `proxy`, `seed`, `datanode` or `observe`) withdraws the record. It puts
the service's copy of conflux and its registration in place first, as `start` does, and a
restart that fails exits 1 with the restart's error and takes back the record this `down` wrote
(saying so where it will not go), so that a `down` that failed leaves nothing behind it to keep
the machine down; a record an earlier `down` wrote stays. On the
BSDs, which serve no channel, the service is stopped, so the next reboot brings the machine back
exactly as it was, and `conflux start` brings it back before then. Refuses with exit 69 if
conflux is not installed, because there would be nothing to bring back and the word would be a
lie.

Needs root, or on Linux, macOS and Windows a member of the control group, whose down the
supervisor makes over the [control channel](control.md#confluxs-own-cli), stopping the anchor
without restarting the service.

## `conflux install`

Registers the boot service. If a configuration exists it is also started; if not, it
registers the service, says plainly that there is nothing to start, and exits 0. No
configuration is invented. On Linux, macOS and Windows it starts the service even then: its
supervisor serves the [control channel](control.md) with nothing to start, and starts the anchor
when a configuration is there and a `start` asks. On the BSDs it starts nothing.

First it makes the control group, `conflux-control` (`Conflux Control` on Windows), whose
members may use the supervisor's [control channel](control.md); a group of that name already
there is taken as conflux's. conflux adds nobody to it: whoever installs the app that uses the
channel adds its user. The BSDs serve no channel and get no group.

`up`, `proxy`, `seed`, `datanode` and `observe` call it internally after writing their configuration, so
there is one path for "register and run" and one for "configure, persist, then register and
run".

Registration is the point here. To start a machine that is already registered, that is
`conflux start` — the two share the starting, so neither can drift into starting a
different anchor from the other.

## `conflux enrol`

```
conflux enrol --manifest FILE [--api URL] [--ipv4 ADDRESS]
```

Installs a credential this machine was **given** rather than one it drew.

The public alpha realm hands out identities to anyone who asks and records none of
them, which is why `up` can enrol by itself. A self-hosted guardian does the opposite:
it serves no enrolment route at all, commissions each machine in advance, and hands its
operator one file per machine. This is how that file gets in, and on a guardian
deployment it is the only way a node is provisioned.

`--manifest -` reads the document from stdin, so it need never land on disk at whatever
mode the shell's umask chose. anchorctl spells the same thing the same way.

**The file is enough on its own, and the two flags are overrides.** A guardian
document carries an absolute `renewalUrl`, the overlay address the guardian allocated
out of its realm's range, and the taints it granted the machine — because a guardian
knows all three and the operator would only be retyping them. That is the difference
between this and the public alpha realm, whose document carries an identity, the taints
its enrolment asked for, and little else.

| | overrides | when you would |
|---|---|---|
| `--api URL` | the API base read out of `renewalUrl` | the guardian is reached at a different name from here — a split-horizon DNS, a bastion |
| `--ipv4 ADDRESS` | the address the issuer allocated | you are rebuilding a machine onto an address something else already hardcodes |

`--api` is optional, and acts as an assertion when given: the document must renew against
the same host, and a mismatch is refused naming both rather than discovered at the first
renewal weeks later. Requiring it would add no boundary — the same document carries the
identity seed and the renewal bearer, so anybody able to rewrite its `renewalUrl` already
holds everything a redirect would steal.

**Taints are the credential's, and are validated rather than copied through.** The
credential commits to the set its issuer granted, anchor starts the identity under no
other, and a renewal restates it — so there is no flag to overrule it, and `conflux.json`
is written with the manifest's set, which every start then checks it against. An issued
credential granting none — a guardian's, or a node's in one of VeilNet's own ghost realms —
is taken as it is, and puts the machine in its issuer realm's default compartment. An
alpha manifest granting none is refused: that is the public realm's shared compartment,
which conflux never puts a machine in. A label conflux cannot carry — a comma, an `@` or
a `+`, a space of any kind or a character that does not print, bytes that are not UTF-8,
over 64 bytes, more than 32 of them — is refused here rather than at the next start,
where the complaint would come from anchor instead of from the document that caused it.

**It refuses to replace an existing manifest.** `up` enrols only when there is none,
because a second enrolment is a second AnchorID and a second overlay address with every
peer orphaned and nothing said; a verb that writes manifests must not be the way around
that rule. `conflux reset` first, which deletes the credential and keeps conflux, if
replacing the identity is genuinely what you mean.

Everything is checked before a byte is written — the format version, the `kind` (a
`realm` manifest mints anchors and does not start one), the `renewalAuth`, the renewal
host, the API and the renewal URL against the rule every start holds `apiBaseUrl` to, the
address, the export block and any stream-fallback fields (`fallbackPeers`,
`fallbackListen`, `fallbackDomain`, `fallbackPath`, `fallbackAfter`). A refused import
leaves the machine exactly as it found it.

**A document with no renewal fields at all is fixed-term, not broken.** That is what
traveller hands out for a node in one of VeilNet's own ghost realms or an official genesis
host (community genesis nodes use 30-day renewable `node-secret` credentials): a
century-long credential and no renewal route. It installs with no `--api`, prints
`renewal: none`, and is refused only if it has already expired, because nothing will ever
bring it back. A document that names a `renewalAuth` but no `renewalUrl` is still refused:
it says how to authenticate a renewal but not where to send it. The closing `Next:` hint
matches the node shape: `conflux up --serve-exit --gateway` for a gateway exit,
`conflux up --serve-exit` for a plain exit, `conflux up --gateway --subnet SUBNET` for a
subnet gateway, `conflux seed` for a fixed-term non-exit, non-gateway node with a
`listenPort`, and `conflux up` otherwise; when `outboundOnly` or `dataNode` is set in the manifest, the hint also notes `--outbound-only`, `conflux datanode`, or `--data`. conflux still serves an exit, gateway, outbound-only, or DataNode mode
only when told to. See [credentials.md](credentials.md#a-credential-that-does-not-renew).

Three groups of fields are copied out of the document **once** and into `conflux.json`,
where `conflux status` shows them and you can change them: `ipv4`, the overlay address the
issuer allocated; `export`, where it suggests telemetry goes; and the stream-fallback
listener fields (`fallbackListen`, `fallbackDomain`, `fallbackPath`) plus `fallbackAfter`.
None of them is re-read on a later start, and `fallbackPeers` stays in `manifest.b64` like
`bootstrap` so renewals keep it current. That is the difference from the exit and gateway
flags, which conflux refuses to inherit at all — an exit or gateway flag would go on
deciding what this machine forwards for other people, while these are a suggestion made
once at commissioning time. `--ipv4` overrides the document.

Then `sudo conflux up`, which finds the manifest and starts from it without enrolling.

Needs root.

## `conflux renew`

```
conflux renew
```

Fetches a fresh credential from the enrolment API and installs it on the anchor that
is already running, and on the observer, which holds its credential apart from the anchor's.
Takes no arguments. A machine that only observes renews the same way, the observer alone.

The swap is hot — `anchorctl renew`, which calls `SetRealmCred`, and `anchorctl observe -cred`,
which calls `SetObserverCred` — so the identity does not change and not one session is dropped. It is not a restart and does not need to be
treated as one. The request restates the taints the manifest names, which a renewal
cannot change. The fresh chain is written into the stored manifest, and so are the
bootstrap and `fallbackPeers` lists the answer carries, when usable; `anchorctl renew`
installs only the chain, so the lists are the next start's.

Renewal is automatic in two places already: once at every start, before the anchor is
built, and again on a timer at two thirds of the credential's life. So this command is
not part of normal operation. It is for the machine whose renewals have been failing —
`conflux status` prints `renewal: failing since ...` — where the alternative was
restarting the service and paying every session for a swap that needs none of them.

It does not enrol. A machine with no manifest has nothing to renew, and drawing an
identity here would replace the one a reboot expects; it says so and exits 69. A machine
that only observes is renewed as one running an anchor is: the observer runs under the same
credential. It also exits 69 when nothing is running, because a credential is installed
*into* a running anchor or observer, and a machine that is meant to be down renews on its next start anyway. And it
exits 69 on a [fixed-term credential](credentials.md#a-credential-that-does-not-renew),
which names nowhere to renew it, and on one the app that installed it renews
([control.md](control.md#install-credential)), which conflux never asks its issuer for.

Needs root.

## `conflux pair`

```
conflux pair [--url URL] [--raw | --ascii]
```

Displays a QR code for a future mobile app to pair with this machine's realm. It is strictly
read-only: it reads `conflux.json` and the held credential manifest, writes no files, starts no
daemon, and makes no HTTP requests.

### Pairing URI contract

The QR code encodes a canonical `veilnet://pair` URI (format version `1`):

- **Alpha realm:** `veilnet://pair?v=1&mode=alpha&api=<escaped-api>&taint=<t1>&taint=<t2>...`
  - Parameter order is fixed: `v`, `mode`, `api`, then one `taint` parameter per granted taint.
  - Taints are deduplicated and sorted lexicographically.
  - Any trailing slash is stripped from `api`.
- **Guardian realm:** `veilnet://pair?v=1&mode=guardian&url=<escaped-guardian-url>`
  - Parameter order is fixed: `v`, `mode`, `url`.
  - Any trailing slash is stripped from `url`.

The `renewalUrl` fallback strips to the origin (`scheme://host[:port]`), while `--url` and
`apiBaseUrl` preserve subpaths. URLs with userinfo, query strings, fragments, empty ports, or
whitespace in the host are refused; scheme and host are lowercased.

All parameter values are URL query-escaped. The URI never embeds or prints `identity`,
`chain`, `renewalSecret`, or any other secret material from the manifest.

Without `--raw`, the rendered QR code uses ISO/IEC 18004 Byte-mode EC level M (up to version
14-M, 362 bytes). A pairing URI exceeding 362 bytes is refused with exit `1`, suggesting
`--raw`.

### Flags

- `--url URL` — guardian login URL override (required for fixed-term credentials; refused for
  alpha credentials; validated as an HTTPS URL unless `CONFLUX_ALLOW_INSECURE_API=1`).
- `--raw` — print only the pairing URI, with no QR code or summary fields.
- `--ascii` — render the QR code using plain ASCII (`##` and spaces) instead of Unicode
  half-blocks (`▀`, `▄`, `█`, and spaces).

`--raw` and `--ascii` are mutually exclusive (exit 2). The command takes no positional
arguments; any stray argument is refused (exit 2).

### Behaviour by credential kind

- **Alpha:** refuses `--url` (exit 2), an untainted alpha credential (exit 69), and a taint
  mismatch between `conflux.json` and the manifest (exit 69). Uses `apiBaseUrl` from
  `conflux.json`, else the origin of `renewalUrl`.
- **Guardian (`renewalAuth: "node-secret"` with `renewalUrl`):** uses `--url`, else
  `apiBaseUrl` from `conflux.json`, else the origin of `renewalUrl`. It never defaults to the
  public API. Because `pair` never uses `renewalSecret`, a guardian manifest carrying
  `renewalAuth: "node-secret"` and `renewalUrl` with an empty `renewalSecret` still prints the
  guardian login URI.
- **Fixed-term (no `renewalUrl`, no `renewalAuth`, and no `renewalSecret`):** requires `--url`
  (exit 69 if omitted) and emits `mode=guardian` with that URL.
- **Unknown or incomplete `renewalAuth`** (including `renewalAuth` or `renewalSecret` without
  `renewalUrl`): refused (exit 69).

Needs root (reads `conflux.json` and `manifest.b64`).

Exits `0` on success, `1` if the pairing URI exceeds the 362-byte QR code capacity limit
(suggesting `--raw`), `2` on usage mistakes (stray argument, `--raw` with `--ascii`, `--url`
on an alpha credential, or invalid `--url` including userinfo, query, fragment, empty port, or
host whitespace), `13` when not root or when `conflux.json` or `manifest.b64` is unreadable,
`69` when un-enrolled or refused for the credential/config (fixed-term without `--url`,
untainted alpha, taint mismatch, invalid `apiBaseUrl`, invalid `renewalUrl`, invalid taint
names, or unsupported `renewalAuth`), and `78` when this machine has never been configured.

## `conflux uninstall`

Removes everything conflux put on the machine, and leaves no trace of it:

- the boot service and its definition — systemd's unit and the unit's four drop-in directories
  in `/etc` and `/run`, the launchd plist, the rc script and its `rc.conf` line
  (`rc.conf.local`'s on OpenBSD, with the login class `/etc/login.conf.d/conflux`), or the
  SCM's entry and the event source;
- the whole root — the configuration, the identity and everything else conflux keeps;
- the root a killed ephemeral run of the account running `uninstall` left (root's, under the
  system's runtime directory, or on Windows that Administrator's, in their `%TEMP%`), and the
  `anchord` it left running. Another account's run keeps its root under its own, which that
  account's next run clears, or a reboot;
- the accounts `anchord` ran as, once nothing runs as them, when conflux made them; an account
  of that name that conflux did not make is left alone;
- the control group, `conflux-control` (`Conflux Control` on Windows), with whoever was in it,
  but where it is some account's primary group, which would leave the account without its group
  (on Linux `groupdel` refuses it too): once the rest is removed, that is said, naming the account;
- on Linux, the `/run/anchor-router` runtime directory when empty; on macOS the BPF devices' grant, and on Windows the Wintun driver, whether the installation's
  interface or a killed ephemeral run's installed it, which Windows keeps only while no adapter
  uses it, so another program's survives;
- the installed executable: `/usr/local/bin/conflux` and the `/usr/bin/conflux` link
  `install.sh` made to it, or `%ProgramFiles%\conflux` and its entry on the machine's `Path`.
  A conflux running from anywhere else is not removed. On Windows the directory goes a few
  seconds after `uninstall` exits, since a running program cannot delete itself. It goes last,
  and only when every step before it succeeded: one that fails is named, exit 1, and conflux is
  kept, so that `conflux uninstall` can be run again to finish once it is put right.

What the service wrote to the journal, syslog or event log stays, as the system's. Refused
while an ephemeral run is live, whose account goes too. Asks first, because there is no other
copy of the credential anywhere; `--yes` skips the question, and a non-interactive run without
`--yes` refuses rather than destroy an identity silently.

## `conflux reset`

```
conflux reset [--yes]
```

Leaves the machine as the install script left it, as if conflux had never been started:
everything `uninstall` removes but the installed executable — the boot service, the whole
root with the configuration and the credential, the root a killed ephemeral run of the
account running it left, the accounts conflux made, the control group (but one some account
lives in), an empty `/run/anchor-router` on Linux, the BPF grant and the Wintun driver —
while `/usr/local/bin/conflux` and its `/usr/bin` link where the installer made one (or
`%ProgramFiles%\conflux` and its `Path` entry) stay. One list of what is removed serves both
verbs, so the two cannot drift. What the service wrote to the journal, syslog or event log
stays, as the system's, as with `uninstall`. A step that fails is named, exit 1, and
`conflux reset` can be run again to finish.

It is the way to a new identity, or to a credential an issuer gave a machine that holds
one — `enrol` refuses a second — without installing conflux again. Afterwards
`conflux up`, `proxy`, `seed`, `datanode` or `observe` draws a new identity, and `conflux enrol
--manifest FILE` installs an issuer's credential.

Nothing is sent anywhere: the credential it deleted stays valid at its issuer, and the
closing note says what of it reset cannot undo, read from the credential before it went. It
names the credential by the AnchorID that ran under it, where one did, and says it is still
valid at its issuer until its expiry, and that nothing here can withdraw it: an alpha
credential cannot be revoked, one an issuer renews it can refuse to renew, so revoke it
there, and a [fixed-term](credentials.md#a-credential-that-does-not-renew) one no issuer is
asked to renew, so none can refuse it sooner. Where the credential can no longer be read,
the expiry is the one `state.json` mirrored from it. One that has already expired is said to
have, and nothing honours it any more. The note is printed also when a step failed, once the
credential is gone.

Asks first, as `uninstall` does, and is refused while an ephemeral run is live, whose
account goes too. On a machine holding no credential it asks nothing and exits 0.

## `conflux status`

conflux's state — service, mode, exit or gateway, taint, stream fallback (`fallback`,
`fallback peers`, `fallback after`), local security settings (`outbound`, `renew lead`,
`rate limit`, `crypto gate`, `dns stub`), DataNode / S3 rows when enabled (including `erasure`, `s3 url` endpoints, `quota`, `max object` when capped, and `disk` free/total), `telemetry` (export),
`renewal` / `renewed` state, AnchorID, credential expiry, API, the
uplink reopen tally if there is one, and while it runs, who `anchord` runs as and with
what — and then `anchorctl status` beneath it. Exits 78 when the machine has no
configuration and no ephemeral run is live; with one live, it reports the run and exits 0. The
configuration is root's to read, so another account is refused, exit 13, with the command to run
again (`sudo conflux status`) — but a member of the control group, on Linux, macOS and Windows,
whose status prints what root's prints, asked of the supervisor over the
[control channel](control.md#confluxs-own-cli), as its `start` and `down` are.

The `anchord` line says what it keeps and why: `conflux, with no privilege` in userspace,
`conflux, with CAP_NET_ADMIN for its interface` for a TUN on Linux, `conflux, with CAP_NET_RAW
to copy what the host's interfaces carry, for the observer` observing on Linux, or root and the
reason the host needs it. See [security.md](security.md#what-anchord-runs-as).

Where the observer runs, an `observer` line is its row from `anchorctl status` — `af_packet, 12
flows held, 3480 packets taken; credential valid until 2026-12-24T05:17:38Z`, or `not observing`
and why a capture that was running ended — with its options, and a `records` line says where its
records go: to the collector the export names, as each is made, or nowhere but the daemon's
inventory. Observing alone, the mode line
says so, and the anchor's settings — its taint, peers, address, served subnets and proxies — are
left out: they are kept for the next `up`, `proxy`, `seed` or `datanode`, and describe nothing that runs. The
credential lines stay, since the observer runs under the machine's credential and renews it.
A seed's mode line gives the `--peers` entry machines bootstrap from it with,
`ANCHORID@HOST:PORT`, and its address, configured subnets and exits are left out the same way:
kept for `up` and `proxy`, unused. A list a member's Subnets order set is shown, since the seed
forwards it, ending `where a seed forwards nothing of its own; conflux seed run again drops it`
(and similarly for `datanode`, which also serves no subnets of its own and drops the order on re-run, keeping it on `conflux start` or reboot).

The `taint` line is the set `conflux.json` names, which after enrolment mirrors the one
the credential grants — `none: the realm's default compartment` for an issued
credential granting none. A member's Taints order may have moved the running anchor
since, and that does not show here: anchor reports no live set locally.

The `exit` line appears only when this machine is an exit one way or the other (noting
gateway mode when `--gateway` is also set), and a `gateway` line (`forward-only`) appears
for a subnet-only gateway. conflux goes to some trouble not to become an exit by accident,
so a machine that *is* one should not need a config file read to find out. Where stream
fallback is configured, `fallback` names the listener address and certificate source,
`fallback peers` appears when overriding the enrolled list, and `fallback after` shows the
dial timeout.

A `refused` line appears when the machine is configured for taints its credential does
not grant, which every start refuses for good. It names the set granted and the set
configured, and the way out: `conflux reset --yes`, then `conflux up --taint` (or, for an issued credential, `conflux enrol` with
one granted in the taints wanted) — a new
identity, since a credential's taints never change. The usual cause is an alpha machine
enrolled before the realm granted taints, whose credential grants none; nothing
re-enrols it automatically. See
[credentials.md](credentials.md#taints-are-the-credentials).

The `forwarding` lines are the networks this machine forwards for the realm. When a
member's Subnets order replaced `conflux.json`'s list there is one line, saying whose:

```
  forwarding   10.9.0.0/24@lab — set by an order from anchor… at 2026-10-06T09:00:00Z, in place of conflux.json's; --subnet or --no-subnet sets it again
```

## `conflux version`

conflux's version and commit, whether it runs in FIPS 140-3 mode and against which Go
Cryptographic Module, and the SHA-256 of both embedded anchor binaries. Put this in a bug
report; it names the exact anchor build without running it. Takes no arguments.

```console
$ conflux version
conflux 1.0.0 (1fea995613e4326c6a70a1a87f57dc120f6b98c9) linux/amd64
fips140 on, Go Cryptographic Module v1.26.0
anchor set 1c647d7e06874286
  anchord    be6edb0db7ae…
  anchorctl  dfe2e7a147fd…
```

A conflux built against the module refuses every command, `version` included, when GODEBUG
switches FIPS 140-3 mode off; see [security.md](security.md#fips-140-3-and-cmvp).

## `conflux update`

```
conflux update
conflux update --dev [--yes]
conflux update [--dev] --check
```

Replaces the installed conflux — `/usr/local/bin/conflux`, or
`%ProgramFiles%\conflux\conflux.exe` on Windows, whichever conflux runs the update — with the
newest release for this platform, the `latest` release of
[veil-net/conflux](https://github.com/veil-net/conflux/releases/latest), whatever build runs
the update, and moves the boot service onto it. It says what is installed: what the installed
file says it is when run for its `version`, or that nothing is, or that it does not run. Only
when typed: nothing checks on a schedule, so a machine changes version when somebody decides it
should.

`--dev` takes the newest dev build instead: the pre-release `dev-latest`, built from a conflux
branch, asked for, with anchor's dev build inside it. Its anchor is pinned to the dev tree,
so a credential from the production tree, which a release
enrols in, does not work with it ([testing.md](testing.md#the-genesis-node)). So `--dev` asks
first: at a terminal it says what a dev build is and asks `Install the dev build? [y/N]`, where
only `y` or `yes` goes on, and anything else, the end of input included, changes nothing and
exits 2; with no terminal to ask at it is refused, exit 1, and the refusal names `--yes`. It asks
once there is a dev build to install, named above the question, after the check for root and
before anything is downloaded. `--yes` answers it, for scripts and CI: `conflux update --dev
--yes` takes the dev build without asking, at a terminal or off one, and reads nothing from
stdin.

A plain update asks too where the installed conflux is a dev build: where its `version` says so,
in its `dev build:` line, or, where it is the conflux running the update, where that one is. The
release's anchor is pinned to the production tree, so a credential the machine holds from the
dev tree does not work with it: the anchor will not start on it. At a terminal it says so and
asks `Install the release? [y/N]`, in the same place as `--dev`'s question: a no changes nothing
and exits 2, and with no terminal to ask at it is refused, exit 1. No flag gets past it: `--yes`
answers `--dev`'s question alone, and given without `--dev` it is a usage mistake, exit 2, before
anything is read. Nothing installed, an installed release, and a file that does not run, which
cannot say what it is, are not asked about. `--dev` asks its own question alone, so a dev build
updated with it is asked once, and with `--yes` not at all.

Neither question moves the machine's identity: the credential stays the one tree's, and the
other tree's anchor refuses it at every start, which the supervisor gives up on after three
([troubleshooting.md](troubleshooting.md)). Moving a machine between a dev build and the release
is a new identity in the other tree, with a new AnchorID and a new overlay address:
`sudo conflux reset --yes`, then `sudo conflux update --dev` (or `sudo conflux update`, for the
release), and `sudo conflux up --taint T`, `T` the network's taint in that tree (without it conflux mints a network of its own).

"Up to date" is a digest rather than a version string. The installed file is the release's
binary, byte for byte, or it is not, so a rebuild of the same version (when a release is
republished without moving `VERSION`) is an update too. `--check` says which, names
the release, or with `--dev` the dev build, and the commit it was built from, and changes
nothing, so it asks nothing.

An update is held to the SHA-256 the release document lists for the asset, which the
API answers directly; the binary comes through GitHub's redirect to its storage and is
compared before it is put anywhere it could run from. Then the new conflux is run once,
for its `version`, and only a conflux that answers replaces the installed one. It is renamed
over that file, or put there when there is none, so whatever is running keeps the file it
has; on Windows the running image is moved aside to `conflux.exe.old` first, and the next
update removes it. Put there where there was none, it is found by name as the installers have
it found: on Windows its directory goes on the machine's `Path`, as `install.ps1` puts it, and
elsewhere, where the conflux the update's own PATH — root's, `secure_path` under `sudo` on
Fedora and RHEL — finds is not that file, `/usr/local/bin` left out or another conflux found
first, `/usr/bin/conflux` is linked to it, as `install.sh` links it, and kept only where that
PATH, asked again, finds the file through it: where it finds another conflux instead, the link
goes again, as one made before does, and the other is named, with the way out that PATH holds
now. Where it holds `/usr/local/bin`, before `/usr/bin` or after it, that is the other conflux
removed; where it holds `/usr/bin` alone, the other removed and then the link made by hand,
with the line the update says (`sudo ln -s /usr/local/bin/conflux /usr/bin/conflux`); either way,
or conflux typed by its full path under `sudo`, which is all it says where that PATH holds
neither. An update, finding conflux installed, makes no link, and `install.sh` run again would
fetch the `latest` release, in place of a dev build `--dev` put there. A `/usr/bin/conflux` that
is not that link is left alone, and said, with the same ways out: where that PATH finds it in
conflux's place, it is to be removed, alone where that PATH holds `/usr/local/bin` too, and
otherwise before the link is made the same way; where that PATH finds another conflux first and holds
`/usr/local/bin`, that one is to be removed; where that PATH finds no conflux at all, the file
being none it can run, a link to nothing say, and holds `/usr/bin`, it is to be removed before
the link is made the same way; and otherwise conflux is to be typed by its full path alone.
No token is needed or sent: the repository is public.

| Situation | |
|---|---|
| the installed conflux is the newest release, or with `--dev` the newest dev build | says so, exit 0, nothing changed, nothing asked |
| `--dev`, or a plain update of an installed dev build, declined at the terminal | says so, exit 2, nothing changed |
| `--dev` without `--yes`, or a plain update of an installed dev build, with no terminal to ask at | refused, exit 1, nothing changed |
| `--dev --yes` | nothing asked, at a terminal or off one |
| `--yes` without `--dev` | a usage mistake, said with the usage beneath it, exit 2, nothing read or changed |
| the anchor is running | the new conflux's `start` restarts it on the new version, and its exit code is `update`'s |
| installed, not running | left stopped, as `down` left it; the boot service's copy is refreshed, so it starts on the new version next time, and on Linux, macOS and Windows the service, which runs serving the control channel, is restarted onto it |
| no boot service | the installed conflux is replaced, and that is all |
| the release has no build for this platform, lists no digest, or is still uploading | refused, nothing changed |

Needs root, except `--check`.

## `conflux cert`

```
conflux cert genkey | req | selfsign | sign | verify | show | convert | match | fingerprint | crl | ca | p12 | probe | serve  ...
```

Keys, certificate signing requests, certificates and revocation lists, made and checked with the
Go Cryptographic Module in FIPS 140-3 mode: ML-DSA-87 by default, with ECDSA, RSA and Ed25519
beside it; a certificate authority kept in a directory (`ca init`, `issue`, `revoke`, `list`, `crl`);
PKCS#12 bundles in the one profile FIPS 140-3 approves throughout (`p12 export`, `import`);
and a FIPS 140-3 mode TLS client and server (`probe`, `serve`) that say what a handshake
negotiated, post-quantum or not. It needs no root, no configuration and no anchor. A conflux that
does not run in FIPS 140-3 mode (OpenBSD's) refuses every `cert` command, with exit 70. `verify`,
`match` and `probe` exit 3 when the check does not hold. [cert.md](cert.md) has every command and flag.

It is not anchorctl's `keygen` or `issue`, which make an anchor's identity and its
credentials; `cert` makes X.509, for TLS and anything else that takes a certificate.

## `conflux anchorctl ARGS...`

Runs the embedded `anchorctl` with those arguments and no interpretation. This is how
to reach a shadowed command, or one conflux refuses to pass through. A leading `--` is
accepted and ignored.

## Pass-through

Anything else is handed to `anchorctl` verbatim. On Unix conflux replaces its own
process with it, so the stdio, the exit code and the signals are the child's with no
translation.

conflux supplies the connection details through the environment (`ANCHOR_SOCKET`,
`ANCHORD_TOKEN`) rather than injecting flags, and only where they are not already set.
anchorctl resolves the socket as `firstNonEmpty(-socket, global -socket,
ANCHOR_SOCKET)`, so a flag you typed still wins and conflux never rewrites an argv.

A command to a daemon you named yourself (`-socket`, or `ANCHOR_SOCKET` set), and a request for
usage, need nothing of conflux's installation, and make nothing of it. They run the extracted
anchorctl where a whole one is readable, else one in memory where the platform allows it, in
place of conflux as every pass-through does; else a temporary copy, as a child of conflux, which
passes it the `SIGTERM` conflux is sent and removes the copy once it has exited. A Ctrl-C reaches
the copy from the terminal, as it reaches conflux, which waits for the copy to end on it.

A command that makes the daemon itself open a path you name — `keygen -out`, which writes "on
the daemon's filesystem", or export certificates given by path — opens it with `anchord`'s
rights, which are an account of its own's wherever its mode allows. A path that account cannot reach is refused by `anchord`, naming it: choose one it
can, or leave out `-out` and the key comes back to your terminal.

One case is intercepted: when no daemon is running, conflux says so and names `start`,
`up`, `proxy`, `seed`, `datanode` and `observe`. anchorctl's own answer at that point asks whether anchord is running on
that socket, which is true and no help to somebody holding conflux, who never started
anchord. Everything else — including anchorctl's genuinely good explanations of every
other refusal — passes through untouched.

## Environment

| Variable | Effect |
|---|---|
| `CONFLUX_DEBUG=1` | pass `-v` to anchord. |
| `CONFLUX_EPHEMERAL=1` | send pass-through and `conflux s3 export`/`rotate` to the ephemeral anchor while an installed one runs too, which they otherwise reach first. See [ephemeral.md](ephemeral.md#reaching-it-from-another-terminal). |
| `CONFLUX_ALLOW_INSECURE_API=1` | permit a plain-http API base. For tests only. |
| `ANCHOR_SOCKET`, `ANCHORD_TOKEN` | if already set, conflux leaves them alone and pass-through uses yours. conflux's own calls — `up`, `status`, `renew`, an ephemeral run's start — always use conflux's daemon, whatever these say. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | failure |
| 2 | usage: a flag that does not parse, a command given too few or too many arguments (`cert`'s commands, `enrol` given no `--manifest`, and `update` given `--yes` without `--dev`; and a stray argument, named on a line of its own, given to `up`, `seed`, `datanode`, `install`, `down`, `reset`, `uninstall`, `serve`, `start`, `renew`, `pair`, `update`, `observe`, `version` or `enrol`, which take flags and nothing else, `seed`'s naming a port spec as `proxy`'s), a `seed` given what it does not serve — `--interface`, an IPv4, a subnet, an exit or gateway mode — naming the verb that serves it, and `cert`, `cert ca` or `cert p12` given no command, said on stderr with the usage, or the list, beneath it. And a refusal of what was typed, said on stderr in a line of its own: an option conflux does not have, a `cert` command that does not exist, anchorctl's `stop` or `restart`, a flag `start`, `renew`, `observe` or `proxy` does not have, `proxy` with nothing to serve, a `seed` given no port that outlives a restart, `observe` where there is no capture, `pair` given `--raw` with `--ascii`, `--url` on an alpha credential or an invalid `--url`, `reset` or `uninstall` beside a live ephemeral run, or what asks to be confirmed and was not — `reset`, `uninstall`, `observe` or `datanode` in an anchor's place, at a terminal or, without `--yes`, off one, or at a terminal `update --dev` or `update` of an installed dev build, which off one are refused, exit 1. `-h` is a request, answered on stdout with the usage and flags, and exits 0 |
| 3 | `conflux cert verify`, `match` or `probe`: the check ran and did not hold |
| 13 | needs root or Administrator, or a `status` or `pair` that cannot read the configuration (or `pair`'s manifest), or a pass-through that cannot read the daemon's token |
| 69 | nothing here to act on: nothing running, no credential to renew or pair, or `pair` refused for a fixed-term credential without `--url`, an untainted alpha credential, a taint mismatch, invalid `apiBaseUrl`, invalid `renewalUrl`, invalid taint names, or an unsupported `renewalAuth` |
| 70 | a configuration conflux or anchor refuses for good, or a conflux built for FIPS 140-3 mode run with it switched off, or `conflux cert` where it does not run in that mode; the systemd unit does not restart on it |
| 78 | no configuration (including `conflux status` and `conflux pair`) — the code the systemd unit keys `RestartPreventExitStatus` on |
| other | for pass-through, anchorctl's own code, verbatim |
