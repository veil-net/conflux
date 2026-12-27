# The control channel

The supervisor, `conflux serve`, answers a short list of requests from the members of one
group, so that an app run by a signed-in user — the KyberSpace desktop app — can run the
machine's VPN without root. This page is the channel's contract.

Only the service's supervisor serves it, on Linux, macOS and Windows, from the moment it holds
the root's `serve.lock`, and it stays up serving it whatever runs under it: with nothing
configured, with a configuration it refuses, or once the watcher has given an anchor up, it starts
nothing and waits for a `start` ([service.md](service.md#where-it-serves-the-control-channel)).
A channel it cannot serve costs no anchor: the supervisor says why in the log and tries it
again until it is served, an anchor running or not. A supervisor run with `--foreground`, and the BSDs', serve none.

## Who may use it

The members of the control group: `conflux-control` on Linux and macOS, the local group
`Conflux Control` on Windows. `conflux install` makes it (or takes one of that name that is
there already) and adds nobody to it; whoever installs the app adds its user, for example
`usermod -aG conflux-control alice`, `dseditgroup -o edit -a alice -t user conflux-control`
or `net localgroup "Conflux Control" alice /add`. `conflux reset` and `conflux uninstall`
remove the group, with whoever was in it.

On Linux conflux reads groups from `/etc/group` alone, since it is built without cgo, so a
`conflux-control` that only a directory (LDAP, SSSD) knows is not seen: `install` does not find
it, fails making one of that name, and the socket could not be given it anyway. Keep the group a local one.
`reset` and `uninstall` leave a `conflux-control` that is some account's primary group, which
would leave the account without its group (on Linux `groupdel` refuses it too), and say so.

The BSDs serve no channel, and have no group.

Who is at the other end is read from the kernel, never from anything the client says: on
Linux the uid, group and supplementary groups it connected with (`SO_PEERCRED`,
`SO_PEERGROUPS`; on a kernel without `SO_PEERGROUPS`, the group alone); on macOS its uid and
groups (`LOCAL_PEERCRED`, whose list holds the effective group and the first fifteen
supplementary ones, and where that list is full and does not hold the control group, the
directory service is asked whether the uid's account is in it); on Windows its token, read by
impersonating it once it has written its request. Root, and on Windows SYSTEM and an elevated
Administrator, are always served; a member is served by its primary or a supplementary group;
anybody else is answered `refused-not-member`, and nothing it asked is done. A process carries
the groups it was started with, so a user added to the group is a member in a session started
afterwards (on macOS, past a full list of sixteen, the directory service's answer of the moment
counts instead, as it does for the kernel's own check of the socket's mode).

## Where it is

| platform | channel |
|---|---|
| Linux | the socket `/run/conflux/control.sock` |
| macOS | the socket `/var/run/conflux/control.sock` |
| Windows | the named pipe `\\.\pipe\conflux-control` |

Never in `.conflux`, which stays root's alone. The socket is root's, group `conflux-control`,
mode `0660`, so the kernel lets only root and the group's members connect, in a directory
root owns and nobody else can write, made `0755` and given back that owner and mode at every
start. One a supervisor left is replaced when the next starts, and it goes when the
supervisor stops. conflux's own CLI asks only a socket root serves, read from the kernel as
the supervisor reads its client, and a client should do the same.

The pipe's protected DACL grants SYSTEM and Administrators, and `Conflux Control` read and
write, and nobody else anything; it takes local clients alone. Its first instance is made
with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a pipe of that name somebody made first is never
shared: the channel is not served, the log says why, and the supervisor tries again while the
anchor runs. One instance always waits while it serves. Read and
write is what a client's ordinary open asks for (`GENERIC_READ | GENERIC_WRITE`, as Node's
`net.connect` and Go make it), and it also lets a member make an instance of the pipe of
their own beside the supervisor's, which a client must not talk to. So a client checks that
the pipe is owned by the Administrators or SYSTEM (`GetSecurityInfo`), as the supervisor makes it
and only they can, and that the process at the other end (`GetNamedPipeServerProcessId`) is
the `conflux` service's own, the process id the service manager gives for it
(`QueryServiceStatusEx`); conflux's own CLI does, and asks no other pipe. Every instance of a
pipe carries its first instance's owner, so an instance a member made of the service's pipe, and
held across a restart of the service, is told apart by the process id alone: the one way left
for a member to answer another member, should the restarted service be given the process id of
the instance's maker. The service manager
answers that to an interactive or service session, and to the administrators, so a member signed
in otherwise — over SSH, in a scheduled batch job — is not answered. It also opens the pipe for
identification alone (`SECURITY_IDENTIFICATION`), so the server can read who it is and act as
it in nothing.

## conflux's own CLI

Run by an account that is not root (on Windows, not elevated), where the channel is served,
`conflux status`, `start` and `down` ask the supervisor over it:

- `status` asks for the report, and prints what root's `conflux status` prints, exiting as it
  does. Where the channel does not answer — nothing serves it, or the account is not in the
  group — it reads the machine as it always did, which another account may not: refused, exit
  13, with the command to run again.
- `start` says, as root's does, that it starts from the configuration in the root, waits for the
  anchor, and prints the report once it is up. With nothing configured it says so, and how to
  configure the machine, exit 78; a start the supervisor refuses is said, exit 1.
- `down` says what root's says.

Where nothing serves the channel, `start` and `down` say that conflux is not installed, exit
69, or, where its service is registered and not running, that root is needed to start it,
exit 13; an account the channel is not for is refused, exit 13, naming the control group.

## A request and its answer

One request per connection: one JSON object, at most 64 KiB, naming an operation in `op` and
nothing that operation does not take. The answer is one JSON object, after which the
supervisor closes the connection. What follows the request's object is not read.

The supervisor holds at most sixteen connections at once and acts on four requests at a time —
a `start`, a `down`, a `peers`, a status with its report — the rest waiting their turn; a plain `status`
waits behind none of them. Each request is read within ten seconds; once the supervisor is
stopping, a request still being read is answered `refused-malformed` and one waiting its turn
`failed`, each within a second. Answers read by `control.Ask` are bounded to 8 MiB (`MaxAnswer`).

The request is read strictly. An operation the channel does not serve, or a field the
operation does not take, however it is spelled, is refused as `refused-unknown`; anything
that is not one object with a string `op`, a key named twice, a value of the wrong type, or
an object that has not ended within 64 KiB, as `refused-malformed`. Nothing refused is acted
on.

| operation | fields | what it does |
|---|---|---|
| `status` | `report` | what the machine's anchor is doing |
| `start` | `report` | starts the configured anchor, and keeps it started across restarts; answers once it is up, with `status`, or why it is not, as `not-configured` or `failed` |
| `down` | | stops the anchor and keeps it stopped, through restarts and reboots, until a `start`; answers once it has stopped, with `status`; the supervisor goes on serving |
| `exit` | `on` | sets whether the machine sends its internet traffic over the overlay (`--use-exit`), in the app's configuration, everything else kept, and starts the anchor again on it; answers once it is up, with `status`. A machine kept down stays down, the setting kept for its next start. `not-configured` with nothing configured, `refused-admin-owned` on an administrator's configuration |
| `install-credential` | `manifest`, `useExit`, `ipv4`, `appRenewed` | replaces the identity the machine runs with the one in `manifest`, and starts it; answers once it is up, with `status`, or why it is not ([below](#install-credential)) |
| `push-renewal` | `renewal` | installs a renewal of the credential the app renews on the running anchor, with no session dropped, and writes it for the next start; answers with `status`, or why not ([below](#push-renewal)) |
| `peers` | | lists peers eligible for data exchange (`anchorctl peers -wide -ids`, `CanExchangeData` only, including disconnected `known` peers), as non-secret `peers` entries (`id` and `connected` always present; `overlayIpv6`, `overlayIpv4`, `offersRelay`, `carrier`, `reachability` [`public`, `nat-cone`, `nat-symmetric`, `unknown`, `unreported`], and `rtt` omitted when empty/`false`); `peers` is omitted when none or no anchor is running |

`report`, `true` or `false`, asks for the report root's `conflux status` prints beside the
fields: it is what a member's `conflux status` prints, and an app has no use for it. The answer
carries it in `report`, and the status that `conflux status` exits with in `reportExit`.

## install-credential

`manifest` is an anchor manifest, base64, as its issuer answered it: an alpha credential, a
guardian's, or one of VeilNet's own ghost realms'. It is checked as `conflux enrol --manifest`
checks one, before anything is stopped or written, and a manifest refused is answered with its
reason, the machine left as it was:

- `refused-manifest`: none, or not an anchor manifest this conflux starts (not base64, not
  JSON, a realm manifest, another format version, no identity, genesis or chain, a field
  spelled otherwise than anchor spells it, in case or by Unicode folding, which anchor would read and conflux would not), one
  that has expired, or one whose own `ipv4` or stream-fallback fields conflux refuses; and,
  unlike `enrol`, one that sets the machine beyond its identity, an overlay `ipv4` free of reserved
  range overlap, and valid telemetry export without local TLS file paths: a
  stream-fallback listener (`fallbackListen`, `fallbackDomain`, `fallbackPath`), `outboundOnly`, a
  `listenPort` below 1024, an `ipv4` CIDR prefix overlapping a reserved range (`0.0.0.0/8`,
  `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`), or an `export` block whose
  `caCert`, `clientCert`, or `clientKey` names a local file `path` (even when `enabled` is `false`,
  since the root supervisor reads secret paths from disk whenever `export` is present). Those are
  root's to install, with `conflux enrol`. An invalid `export` block is also refused as
  `refused-manifest`. The detail names the field. What a manifest still decides is the peers the
  anchor dials (`bootstrap`, `fallbackPeers`, `fallbackAfter`), a `listenPort` of 1024 or above,
  an overlay `ipv4` address or CIDR prefix not overlapping those reserved ranges, whether the
  anchor relays for others (`relay`) and announces itself on the LAN (`lanDiscovery`), and a valid
  `export` block without local TLS file paths (seeded into `conflux.json`);
- `refused-taints`: taints conflux will not put the machine in, an alpha credential granting
  none, the realm's shared compartment, among them;
- `refused-tree`: one that renews somewhere, or by a scheme, conflux cannot renew it: a
  `renewalAuth` this build does not implement, a `renewalAuth` with no `renewalUrl`, or a
  `renewalUrl` that is not `https`. Not asked of one `appRenewed`. It does not tell whether the
  credential is of the tree this build's anchor is pinned to, which conflux cannot read before
  anchor starts: one of another tree is installed, in place of the one there, and anchor's
  refusal of it at the start is answered `failed`.

`appRenewed`, `true`, says the credential is the app's to renew, never conflux's: one renewed
by something conflux never holds, as a Kyber Veil credential is by the account's sign-in. It is
recorded in `conflux.json`, `"renewedBy": "app"`. conflux never calls its renewal URL — not
before a start, on its timer, or for `conflux renew`, which says so — and `status` answers
`renewal` `app-pushed`; one that has expired is not started, and waits for a renewal the app
pushes. Without it, conflux renews the credential itself, as it renews any other.

Then the supervisor stops the anchor running, and the new identity is written under the
root's lock, as `enrol` writes one (note: `datanode` mode is replaced with TUN mode here): `conflux.json` in TUN mode, with the taints the credential
grants, the API its `renewalUrl` names, and the request's `useExit` (`--use-exit`, `false`
where it is left out), `ipv4` (`--ipv4`, the manifest's where it is left out), and any valid
`export` block without local TLS file paths — nothing of
the configuration before is kept; the state forgetting the identity before; and the manifest,
in place of the one there, which is not kept. What the old anchor kept in its directories goes
with it, unless the identity installed is the one there, in the same realm and tree, sent again. One identity never runs while another is on disk. A down is withdrawn, and the new
anchor started; the answer is `status` once it is up, or `failed` with why it is not. An
`ipv4` of the request's that is not a valid overlay IPv4 address or CIDR prefix free of reserved
range overlap is `failed`, before anything is stopped.

Only a configuration `install-credential` wrote is changed. It is marked so in
`conflux.json`, `"installedBy": "app"`, which nothing else writes. The machine is then the
app's until it is reset: root's `up`, `proxy`, `seed`, `datanode`, `observe` and `enrol` refuse it, naming
`conflux reset`, which leaves the machine as the install script left it (the credential, the
boot service and the control group gone), so the app's identity and what it set are never kept
under an administrator's configuration; root's `start`, `down`, `status`
and `renew` (which says the app renews it, where it does) are served as on any. Their write
asks again under the lock, so a configuration root read before the app installed one is not
written over it. On a machine with an administrator's configuration, `install-credential` and `exit` are refused
`refused-admin-owned`, and on one with a credential and no configuration `install-credential`
is (an `exit` there is `not-configured`), before anything is stopped. `install-credential` is
asked again under the lock the write holds: refused there, by root's configuring that came
meanwhile, nothing is written, and the anchor it stopped is started again. A write that fails
partway puts back the configuration and the state it found. `start` and `down` are served on
either.

Root's `conflux enrol` still refuses to replace a credential, and, as above, refuses a machine
the app installed.

## push-renewal

`push-renewal` takes a renewal of a credential `install-credential` installed with `appRenewed`:
one renewed by something conflux never holds, such as a Kyber Veil account's sign-in, which the
app renews against the credential's renewal route itself. `renewal` is that route's answer as
the app had it, one JSON object:

```json
{"op": "push-renewal", "renewal": {"chain": "…", "notAfter": "2027-01-12T00:00:00Z", "bootstrap": ["…"], "fallbackPeers": ["…"]}}
```

`chain` is the renewed chain, base64, and `notAfter` when it expires, RFC 3339; `bootstrap` and
`fallbackPeers`, where they are there and anchor would dial every entry, replace the
credential's own lists, as a renewal conflux fetches does. A field the route adds is passed
over, so an app passes the answer through as it is. A `renewal` that is not an object is
`refused-malformed`. conflux cannot read a chain's expiry itself, so where anchor reads it --
`anchorctl renew`'s `works until` hot, or the started anchor's status at every start of a
credential the app renews -- that is what is recorded, in the state's window and the stored
manifest, over the `notAfter` stated; a renewal written for a start that has not come waits at
its word for the start that takes it.

With the anchor running, the chain is installed on it hot, by `anchorctl renew -cred -` on its
stdin (the observer's too, where one runs): the identity does not change and no session drops.
Then the state records its window, and it is written into the stored manifest, with its expiry
and the lists, so the next start runs on it. The state's window is the chain anchor last took;
a write that fails after the anchor took it says so, the state's window recorded first where it
can be. With no anchor running, as with a credential that expired waiting for this, the renewal
is written and the anchor started on it, the start recording its window once anchor takes it
(root's `conflux status` names a renewal waiting for that start); a machine kept down is left
down, the renewal kept for its next start. All of it is under
the root's lock, so it never meets a renewal or a bring-up halfway. The answer is `status`.

A credential conflux renews itself is never overwritten from outside. Each refusal below leaves
the machine as it was, with nothing asked of the anchor or the supervisor:

- nothing configured: `not-configured`;
- an administrator's configuration, or a credential with no configuration beside it:
  `refused-admin-owned`;
- a credential `install-credential` installed without `appRenewed`, which conflux renews from
  its issuer: `refused-not-app-renewed`;
- a `renewal` that is not the route's answer (no `chain`, a chain that is not base64, an expiry
  that has passed or is not RFC 3339): `refused-chain`, `detail` saying which;
- a renewal expiring before the chain anchor last took (the state's window, which records the
  chain it is of; with the anchor running, a stored manifest holding another chain is one anchor
  took whose window could not be written, and is held to as well where it is later), replayed or
  arriving after a later one: `refused-chain`, whether the anchor runs or not. It is judged by
  the `notAfter` it states, since anchor reads a chain only once it takes it, so a route answers
  its chain's own expiry there. The chain the stored manifest holds, pushed again, an app's
  retry, is taken where it is the chain anchor took, held to the window recorded when anchor
  took it (anchor's reading where it gave one) whatever it states, or where the manifest is no
  older than it, the expiry it states never moving the manifest's back (anchor's reading of the
  chain, hot or at a start, is recorded as anchor reads it); and so is one expiring before a chain written for a
  start that has not come, as on a machine kept down. These rest on conflux's own writes of
  `state.json` and `manifest.b64`: after one fails (the push answered `failed`, a start warning
  of it), until the next that succeeds, a push is judged against what was written, which may
  take the chain before one anchor took, running or not.

A chain anchor will not run this anchor on is `refused-chain` too, `detail` in anchor's own
words saying why. With the anchor running it refuses the chain hot, before anything is
written: one for another AnchorID, or that does not verify; one for another place in the realm
tree; one granting other taints; one from another tree. With none running (or an anchor that
has just gone, which anchord reports holding none) the chain is written and the anchor started
on it, and anchor refuses that start for all of these but another place in the tree, which
anchor starts on as on any chain that verifies: conflux cannot read a chain itself. The
supervisor gives such a start up after three tries in a row, a few seconds, since only the
app's next push changes a credential the app renews (one not valid yet by the host's clock is
tried on until the clock is set, so the push answers `failed` and keeps the renewal, where hot
anchor refuses it `refused-chain`), and the credential it replaced is put back and the anchor started
again on it, as before the push. A start refused for anything
else, the host's TUN say, or that is not up in time, keeps the renewal and answers `failed`. A
credential written since the push, by another, is never put back over.

One push is taken at a time, to the end of the start it asked for: one that meets another under
way is answered `refused-busy` at once, the machine as it was, and is pushed again once the
other is answered. Where the anchor took the chain and the observer beside it refused it, the renewal is
written, since the anchor runs on it, and the answer is `failed`, naming the observer.

## What status answers

`status` answers, in `status`, what the machine's anchor is doing. `installed`, `running` and
`exit` are always there; a field that describes a configuration, a credential or a platform is
left out where there is none.

| field | value |
|---|---|
| `installed` | `true` where the boot service is registered |
| `running` | `true` while what the configuration runs is up: the anchor, or observing alone the observer |
| `mode` | the configuration's: `tun`, `proxy`, `seed`, `datanode` or `observe` |
| `exit` | `true` where this machine sends its internet traffic over the overlay (`--use-exit`) |
| `anchorId` | the anchor's, once one has started under the credential held |
| `taint` | the configuration's taints, comma-joined |
| `credentialExpiry` | when the credential held expires, RFC 3339 |
| `renewal` | `ok`; `failing`, with `renewalFailingSince`, the last try, RFC 3339; `fixed-term`, a credential nothing renews; or `app-pushed`, one the app that installed it renews |
| `renewalDue` | `true` (omitted otherwise) when an `app-pushed` credential has received anchor's `cred-renewal-due` event and has not yet been replaced by `push-renewal` or `install-credential` |
| `installedBy` | who installed the configuration: `app`, `install-credential`, or `admin`, anybody else |
| `wintun` | Windows alone: `ready` or `missing`, whether the Wintun driver a TUN anchor needs is in place |

Every answer carries `ok`, `true` or `false`. One that is `false` carries `reason`, a fixed
code an app turns into its own words, and may carry `detail`, conflux's own sentence for a
person at a terminal, which an app never shows:

| reason | meaning |
|---|---|
| `refused-not-member` | the caller is not root (on Windows SYSTEM or an elevated Administrator) and not in the control group |
| `not-configured` | a `start`, an `exit` or a `push-renewal` on a machine with no configuration; nothing was started or written |
| `refused-unknown` | an operation the channel does not serve, or a field it does not take |
| `refused-malformed` | not one JSON object with a string `op`, of at most 64 KiB, with the fields its operation needs (`exit`'s `on`, `push-renewal`'s `renewal`, an object) |
| `refused-admin-owned` | an `install-credential`, an `exit` or a `push-renewal` on a machine an administrator configured: the machine is a conflux node already; nothing was written, and an anchor stopped for it is started again |
| `refused-not-app-renewed` | a `push-renewal` for a credential conflux renews itself; nothing was asked or written |
| `refused-busy` | a `push-renewal` that met another still under way, its start included; nothing was asked or written, and it is pushed again once the other is answered |
| `refused-chain` | a `push-renewal` whose `renewal` is not the renew route's answer, expires before the chain anchor last took, or whose chain anchor will not run this anchor on, `detail` saying why, [above](#push-renewal); the pushed chain is not kept |
| `refused-manifest`, `refused-taints`, `refused-tree` | an `install-credential` whose manifest is refused, [above](#install-credential); nothing was stopped or written |
| `failed` | a request the channel took that did not succeed; `detail` says why |
