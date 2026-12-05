# The generic uplink

Layer 1 binds a UDP socket, so an anchor needs a host IP network under it. An uplink
is what replaces that: a file descriptor becomes the medium, and no socket is bound at
all.

```console
$ sudo conflux up --uplink /dev/ttyUSB0:115200
```

Everything above the medium is unchanged. An anchor on the far end of a serial cable
is admitted by the same realm gate, proves the same identity, opens the same session
and speaks the same wire format as one on the internet. conflux adds nothing here
either — it passes `-uplink` to the anchor and keeps the answer in
[the configuration](config.md), so a reboot brings the link back. anchor's own
[docs/uplink.md](https://github.com/veil-net/anchor/blob/main/docs/uplink.md) is what
describes the framing, the addressing and the reasoning.

## The medium is not the mode

Two independent questions, and conflux keeps them independent:

| | decides | exclusive? |
|---|---|---|
| `up` / `proxy` / `seed` | what this machine gets out of the realm | yes — one daemon holds one anchor |
| `--uplink` / nothing | what the anchor reaches the realm over | yes — one uplink or one socket, never both |

So `--uplink` goes on any of those verbs, and means the same thing on each:

```console
$ sudo conflux up --uplink /dev/ttyUSB0:115200                 # a cable, and a host interface
$ sudo conflux proxy 8080=127.0.0.1:3000 --uplink /dev/ttyS1   # a cable, and no host interface
$ sudo conflux seed --uplink /dev/ttyS1 --no-port              # a cable, a seed's kept port forgotten
$ sudo conflux up --no-uplink                                  # back to the host's network
```

A seed on a link binds no socket, so it needs no `--port`; one that kept a port moves onto
the link with `--no-port`, since a port and an uplink are refused together.

`--no-uplink` is there because the answer is persisted. A second `conflux up` with no
flag keeps the link the configuration names — the same rule the overlay address
follows, and for the same reason: moving a machine onto a different network because
somebody re-ran a command is not something conflux will do.

## What conflux accepts

| Spec | Means |
|---|---|
| `/dev/ttyUSB0` | open the device and leave the line as it is |
| `/dev/ttyUSB0:115200` | open it and set the line speed |
| `fd:3` | **refused** — see below |

A trailing `:digits` is a line speed, split from the right, so a device whose own path
holds a colon still parses. Anything else is a device path.

`anchord` opens the device itself, as conflux's own account where its mode allows, and
the supervisor adds that account to the group the device is opened through — `dialout`
on Debian, `uucp` on Arch. The group opens every device it owns, not only this one. A
device only root may open keeps `anchord` root, and `conflux status` says so; one that is
not there yet is decided again when it appears. See
[security.md](security.md#what-anchord-runs-as).

**`fd:N` is anchor's and not conflux's.** It adopts a descriptor the daemon was handed
by whatever started it, and what starts `anchord` here is conflux's supervisor, which
passes it none. Rather than let that arrive as a "bad file descriptor" from a child
process, conflux refuses the form and names the two things that do work:

```console
$ sudo conflux up --uplink fd:3
conflux: fd:3 adopts a descriptor from whatever started the daemon, and conflux's
  supervisor starts anchord with none to adopt. Name the device instead, which
  conflux's anchor opens itself:

    conflux up --uplink /dev/ttyUSB0:115200

  To drive an anchor you hand a descriptor to yourself, that is anchorctl's own start:

    conflux anchorctl start -uplink fd:3
```

**Unix only.** anchor has no way to open a link on Windows, so conflux refuses
`--uplink` there rather than letting a service fail at boot on a flag nobody can see.

## Enrol before the cable is the only thing plugged in

Enrolment is an HTTPS call to the realm's API, and the link cannot carry it: the
credential is what admits this machine to the realm, so it has to exist before the
realm is reachable at all. There is no way around this ordering and conflux does not
pretend otherwise.

```console
$ # while it still has the internet, and then move the machine:
$ sudo conflux up --uplink /dev/ttyUSB0:115200 --taint brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf
```

The taint is decided here too: it is what the enrolment asks for, and the credential
keeps it for the life of the identity. A second `conflux up` re-uses the identity and
enrols nothing, so the machine may be brought up again on the cable as often as you
like.

**Renewal has the same requirement.** The credential lasts thirty days and the renewer
needs the same API. A machine that is permanently on a cable and never sees the
internet again is therefore a thirty-day deployment, not an indefinite one — the anchor
stops being admitted when the credential lapses. See [credentials.md](credentials.md).

## What the line has to be able to do

A realm handshake is a full TLS 1.3 exchange with ML-DSA certificates in both
directions, plus the post-handshake proof and the credential chain — twenty to thirty
kilobytes.

| Line speed | Handshake | |
|---|---|---|
| 115200 baud | ~2 s | comfortable |
| 57600 baud | ~4 s | fine |
| 19200 baud | ~12 s | usable |
| 9600 baud | ~25 s | marginal against a 60-second idle timeout |
| LoRa, and the other duty-cycled radios | hours | no |

conflux prints a warning when the speed you give is under 19200, and does not refuse
one: the number is a rate rather than a limit, and a slow link that completes is a
working link.

**The floor is the identity model's, not the transport's.** A lighter transport would
still leave the credential exchange, which alone is hours of duty-cycled airtime at
LoRa rates. Reaching those media means changing what is exchanged, not what carries
it.

## What is refused beside it

anchor refuses these rather than ignoring them, because a setting quietly dropped
leaves a deployment behaving unlike its own configuration file:

| Setting | Refused because |
|---|---|
| a port | the link is the medium and no socket is bound, so a port names nothing: `conflux up --uplink … --port 4711` is refused here, naming both flags, rather than by a daemon at the next boot |
| `--lan-discovery yes` | there is no host network to probe and nothing on a cable to answer: refused here, naming both flags, like the port |
| stream fallback (`--fallback-*`) | there is no host network socket to bind or dial over TCP/HTTPS on a cable: refused here, naming the clearing flags (`--no-fallback-listen`, `--no-fallback-peers`, `--no-fallback-after`) |
| port mapping | there is no gateway on a cable and no port to forward |
| hole punching | a point-to-point link has no translator to punch through |

conflux does not ask for port mapping or hole punching, which is exactly what lets `conflux up --uplink /dev/ttyUSB0` work
without also passing two flags to turn off. `--port`, `--lan-discovery` and `--fallback-*` are the ones
of these that *are* conflux flags, so they are the ones that can collide — and conflux
refuses any pair itself, naming the flags, rather than letting anchor refuse it at
the next boot.

A manifest can carry a port, a `lanDiscovery` and stream-fallback fields too, and anchorctl
takes any of them for a flag nobody typed. So beside an uplink conflux always types `-port 0`,
`-lan-discovery=no` (unless `--lan-discovery` was given), `-fallback-peers=`,
`-fallback-listen=`, `-fallback-domain=`, `-fallback-path=` and `-fallback-after=0s`: a
manifest's port, `lanDiscovery` and `fallbackPeers` are suppressed automatically on a cable.
Because `conflux enrol` (on a machine not already on an uplink) and `--ephemeral --manifest`
seed `fallbackListen`/`fallbackDomain`/`fallbackPath`/`fallbackAfter` into the configuration,
moving such a machine onto `--uplink` also clears them with `--no-fallback-listen` and
`--no-fallback-after`, just as a kept port is cleared with `--no-port`.

Everything conflux *does* offer works over a link, including `--subnet` and both
modes: the uplink is beneath all of it.

## The two limits it still has

**One link carries one peer.** The framing carries no address, so a link is
point-to-point. Two machines on a cable are a realm of their own.

**An anchor has one uplink or one socket, never both.** So a machine on a cable cannot
also bridge that cable into an IP-reachable realm — the wider realm learns an uplink
anchor's record through gossip, since a record with no addresses still travels, but
nothing in that realm can reach it.

**A link that ends, ends — but conflux notices.** anchor does not reopen a device, so
an unplugged adapter leaves the anchor holding a medium that carries nothing. Nothing
else here would spot it: the supervisor watches the anchord *process*, and anchord
does not exit — the daemon is fine, and only the anchor inside it is stranded. So a
machine on a desk waits for somebody to type something, and an unattended one waits
forever.

On a machine configured for a link, conflux therefore watches it and rebuilds the
anchor when it has ended:

| Signal | |
|---|---|
| the device is gone from the filesystem | immediate — an unplugged adapter is not ambiguous |
| `anchor_connections` has been zero for 90 seconds | the general case, and the one that catches a device still present whose line has died |

A link is point-to-point and carries exactly one peer, which is what makes a
connection count of zero mean something here and nothing on the host's network. The
recovery is `anchorctl stop` and the same bring-up every boot performs, so the daemon
is untouched, the identity is unchanged, nothing re-enrols, and the credential is
renewed on the way through if it was due. Repeated failures back off from one second
to thirty.

The 90 seconds is not arbitrary: an anchor holding no connection redials its uplink at
once, then starts a dial at most every five seconds plus up to a second of jitter, timed
from the start of the one before — so a dial that never answers, which takes its whole
45-second timeout, is followed at once by the next — and a realm handshake on the
slowest line conflux accepts takes about 25. A shorter grace would restart anchors that
were about to come up on their own.

`conflux status` reports the count, because the anchor's own uptime cannot — it resets
on every reopen, so a machine losing its cable hourly otherwise looks like one that
has been up for fifty minutes:

```console
$ sudo conflux status
  uplink       3 reopens, last 2026-09-08T11:04:12Z
```

**The one case it gets wrong:** an idle link whose far end is legitimately switched
off looks exactly like a dead one, and gets restarted. That is harmless — the restart
re-dials, and a far end that comes back is found either way — but it is a restart
nobody asked for, which is what the grace period and the backoff are there to keep
rare. Distinguishing the two would need anchor to report the link's own state, and it
does not.

This is Unix-only, like `--uplink` itself.
