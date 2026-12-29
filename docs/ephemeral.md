# Ephemeral: an anchor that keeps nothing

`--ephemeral` on `conflux up`, `conflux proxy`, `conflux seed` or `conflux datanode` runs one anchor in the
foreground from a credential held in memory and nowhere else. Nothing of the machine's is read or written:
no `conflux.json`, no `manifest.b64`, no `state.json`, no boot service. The credential goes
from conflux's memory to anchorctl's stdin and from there inline to anchord, which keeps
it in memory too. When anchord stops — on Ctrl-C, on SIGTERM, because it crashed, or
because conflux was killed — everything is gone: the identity, the credential, the overlay
address, and the directory the run kept its socket in; and on Windows the Wintun driver its
interface installed, unless an adapter is still using it.

```console
$ sudo conflux up --ephemeral --taint brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf --ipv4 10.128.0.9/24
Starting an ephemeral anchor: nothing is saved, and when it stops nothing of it remains.
  anchord: … anchord listening …
  enrolling, into memory alone

  anchor       anchor6btpa3gn6w4stipba4hekzho7caw6srfyy5puvbz7mfanaiept5a
  overlay      fd80:c4b9:99ae:4411:c531:fd4f:754f:f08a/48
  ipv4         10.128.0.9/24
  interface    anchor6btpa3gn6
  taint        brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf
  credential   valid until 2026-12-01T07:54:04Z (29d 23h)
  anchord      conflux-ephemeral, with CAP_NET_ADMIN for its interface
  ephemeral    in memory alone, anchord too; /run/conflux-ephemeral holds the socket, and goes with the run

Running in the foreground. Ctrl-C stops it and removes what it made; conflux status, from another terminal, reports it.
^C
Stopped. Nothing of the run remains: no credential, no configuration, no state.
```

It is for a machine that should be on the overlay for as long as something runs and not
a moment longer: a CI job, a container, a laptop joining for one session, a host whose
disk is not trusted with a key.

## Where the credential comes from

- **Enrolled in memory**, as `up`, `proxy`, `seed` and `datanode` enrol: an anonymous alpha enrolment in the
  taint given with `--taint`, or one minted for a network's first machine. The response is
  the only copy of the identity, as it always is, and this run means it to be lost with it.
- **Handed in**, with `--manifest FILE`, or `--manifest -` to read it from stdin: an issued
  credential, a guardian's for instance, as `conflux enrol` takes one, except that it is
  never written. Its taints are the run's, its API is the one it renews against (`--api`, if
  given, must name the same host), and its IPv4 allocation is the run's unless `--ipv4` or
  `--no-ipv4` says otherwise, or the run is a seed or `--gateway` node, which has none. Its
  stream-fallback listener fields (`fallbackListen`, `fallbackDomain`, `fallbackPath`) and
  `fallbackAfter` are likewise seeded unless overridden (`--no-fallback-listen`,
  `--no-fallback-domain`). The issuer's export block is not applied: its headers are
  credentials, and nothing here may put them on a command line or in a file.

```console
$ fetch-credential | conflux proxy --ephemeral --manifest - 8080=127.0.0.1:3000
```

`--manifest` without `--ephemeral` is refused: a credential to keep is `conflux enrol`'s.

## What it does while it runs

- **It never asks.** An ephemeral run is as often started by a script as by a person, so the
  IPv4 is `--ipv4`, else `--no-ipv4`, else the handed credential's own, else none.
- **It renews in memory**, at two thirds of the credential's window, by the same body every
  renewal goes through, with the renewed chain handed to anchorctl on its stdin
  (`anchorctl renew -cred -`, and `observe -cred -` where the observer runs). A failed renewal is tried again every minute until the
  credential runs out, and then the run ends. A credential that names nowhere to renew it
  runs to its expiry, and the run with it.
- **It never brings anything back.** anchord ending ends the run; so does the anchor
  leaving anchord, which the watcher looks for every 30 seconds (every 10 on an uplink).
  There is no restart and no rebuild.
- **`--observe` and `--export HOST:PORT` work**, both set in anchord over its socket, so
  nothing is written for them and both end with it. The inventory lasts as long as the
  run. Observing needs root, as it does anywhere.

### What the anchor cannot keep

anchord is given no `-dir`, so the anchor writes nothing at all. What that costs, beside
nothing a restart would have needed since there is none: a realm member's Taints order is
refused (`RefusedNoDir`), and so is a Subnets order that replaces the list this run started
with; ACME outer TLS (`--fallback-domain`) is refused because ACME requires a persistent
cache directory (pass `--no-fallback-domain` and optionally `--fallback-cert`/`--fallback-key`,
or run without `--ephemeral`); the realm's policy store — its blocks, taint records and rules — is held
in memory, and anchor says so as it starts. `--data-dir` is refused with `--ephemeral`;
an ephemeral DataNode stores its temporary shards inside the run's ephemeral root so they
are removed when the run ends.

## Who runs it, and as what

| Started as | `up --ephemeral` (TUN) | `proxy --ephemeral` (userspace) | `seed --ephemeral` (userspace, serving nothing) | `datanode --ephemeral` (userspace; TUN with `--tun`) |
|---|---|---|---|---|
| root | anchord as `conflux-ephemeral`, with what an installed node's would hold: on Linux `CAP_NET_ADMIN` alone, root where `decide` keeps an installed one root; root on macOS and the BSDs | anchord as `conflux-ephemeral`, with no capability and `no_new_privs` on Linux | as `proxy --ephemeral` | as `proxy --ephemeral` (as `up --ephemeral` with `--tun`) |
| an ordinary user | refused: a TUN needs root | anchord as that user, with nothing; no root needed at all | as `proxy --ephemeral` | as `proxy --ephemeral` (refused with `--tun`) |
| Administrator on Windows | anchord as that Administrator | the same | the same | the same |

`conflux-ephemeral` (`_conflux-ephemeral` on macOS and OpenBSD) is an account of its own,
made the first time a root ephemeral run needs it and kept, as the installation's `conflux`
is, until `conflux reset` or `conflux uninstall` removes both. It is not the installation's: the installed
supervisor ends every process of its own account each time it starts anchord, and an
ephemeral anchord running as that account would go with them. On macOS an ephemeral observer
runs as root, since the BPF devices are the installation's to grant.

## Where it keeps its socket, and its binaries

On Linux, `anchord` and `anchorctl` run from memory: each is a sealed memory file, made from
the conflux that runs them, and no file of either is ever on disk. Where the kernel will not
run one — `vm.memfd_noexec=2`, or a policy such as SELinux's — the run says so and extracts the
pair into its root instead, which then has to allow execution. Elsewhere the pair is extracted
into the root.

The root is one fixed directory per user, made when the run starts and removed when it ends,
somewhere a reboot empties, so a run that could not clean up leaves nothing past the next boot:

| Started as | Root |
|---|---|
| root on Linux | `/run/conflux-ephemeral`, in memory |
| root on macOS and the BSDs | `/var/run/conflux-ephemeral`, which the system empties at boot |
| an ordinary user on Linux, macOS or the BSDs | `$XDG_RUNTIME_DIR/conflux-ephemeral` where the session sets that (in memory on Linux), and elsewhere `$TMPDIR/conflux-ephemeral-UID` (`/tmp` where that is unset) |
| Windows | `conflux-ephemeral` in the account's `%TEMP%` |

`$TMPDIR` is the one that may outlive a boot: FreeBSD keeps `/tmp` across a reboot unless
`clear_tmp_enable="YES"` is set in `rc.conf`, so there the root of a run an ordinary user
with no `$XDG_RUNTIME_DIR` had killed waits for that user's next run to clear it.

It holds the lock that makes it the only ephemeral run for that user, the bearer token and
the socket, the record of the anchord it started and what that runs as, and, where the pair
cannot run from memory, the extracted pair, with `wintun.dll` beside it for a TUN on Windows:
never a credential, a configuration or a state. On Windows a run that ends removes the Wintun
driver through that library before the root goes. Wintun keeps the driver while any adapter
is in use, so an installed conflux's interface, or another program's, keeps it. A root that another account owns is
refused. A run is not refused because an installed conflux is running: that one is never
read, written, stopped or re-registered. Two anchors with a TUN on one host do contend for
the overlay's routes, so `conflux down` first where that matters.

## Reaching it from another terminal

`conflux status` reports an ephemeral run before the machine's own anchor, from its lock,
and says what a killed one left behind. Until the run's anchor is up it says the run is
starting, and asks it nothing: the run may still be clearing what a killed one left, and
another conflux reaching into its root then would get in its way. A killed run's word that
it was up is not taken for the next run's: it counts only while the conflux that wrote it
runs. Neither `status` nor
pass-through ever writes into a run's root; on Linux they run their own `anchorctl` from
memory, as the run does. Pass-through — `conflux peers`,
`conflux blocks`, every anchorctl command — reaches the ephemeral anchor when it is the
only one running, once it is up.
With an installed anchor running too, pass-through and `conflux s3 export`/`rotate` reach that one unless `CONFLUX_EPHEMERAL=1` is
set, so a command never switches anchors because one was started beside it. `conflux renew`
says the run renews itself.

## When conflux itself is killed

| Platform | conflux killed with SIGKILL |
|---|---|
| Linux | anchord is started with a parent-death signal, and gets SIGTERM: it closes its anchor and takes its interface down |
| Windows | anchord is in conflux's job object, which kills it however conflux ends |
| macOS, the BSDs | nothing can ask at the start, so anchord goes on until the next ephemeral run stops it, a reboot ends it, or it is killed. `conflux status` says a root was left behind |

The next run clears whatever a killed one left: its anchord, by the record of it, and every
process of the ephemeral account; on Windows the Wintun driver a killed TUN run installed,
through the library still in its root, while no adapter uses it; then the rest of its root. So
do `conflux reset` and `conflux uninstall`, for the root of the account running them, and
each removes the account that anchord runs as.

## What "nothing written" covers

What conflux and anchor write: no file holds the identity, the credential or the chain at
any point. And core dumps: the run sets `RLIMIT_CORE` to 0 before it starts anchord, which
inherits it, and on Linux marks conflux itself not dumpable, so the kernel writes no core
for it even to a `core_pattern` pipe.

Not swap, which is the operating system's to encrypt; not Windows Error Reporting, which
writes dumps by the machine's settings; and not root on a live machine, which can read any
process's memory. An ephemeral run keeps the credential off disk; it does not keep it from
the host's administrator.
