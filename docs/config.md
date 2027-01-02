# Configuration and on-disk layout

Three files, three lifetimes, deliberately not one — plus one the supervisor renders
for the daemon and nothing reads back.

## Where

conflux is system-scoped: one configuration per machine, root-owned, with **no home
directory anywhere in it**. The boot service runs as root or LocalSystem, so a path
under `$HOME` is a path the service cannot read — and a `~/.config` layout also breaks
under a systemd unit with `User=` or `ProtectHome=`, or for an `anchord` running as an
account of its own.

| Linux | macOS | Windows | FreeBSD / OpenBSD |
|---|---|---|---|
| `/var/lib/.conflux/` | `/Library/Application Support/.conflux/` | `%ProgramData%\.conflux\` | `/var/db/.conflux/` |

Everything conflux keeps on the machine is in that one directory, the root, and nothing a
person sets moves it:

| | |
|---|---|
| `conflux.json`, `manifest.b64`, `state.json`, `anchord.json` | the files below |
| `anchord.priv` | who the last `anchord` ran as, with what, and which anchor directory it was given |
| `down` | the record `conflux down` writes, keeping the machine down through restarts and reboots until a start removes it; see [service.md](service.md) |
| `conflux.lock`, `serve.lock` | the lock every rewrite of `conflux.json`, the manifest or the state takes, and the one the serving supervisor holds |
| `conflux` (`conflux.exe` on Windows) | the copy of conflux the boot service runs; see [service.md](service.md) |
| `bin/<setID>/` | the extracted anchor pair |
| `anchor/`, `anchor.root/` | `anchord`'s `-dir`: the first for an `anchord` running as its own account, the second for one running as root |
| `data/`, `data.root/` | managed DataNode PQC RAID shard directories: the first for a dropped `anchord`, the second for one running as root/SYSTEM |
| `run/` | `token`, `ready`, `refused`, `anchord.pid`, and `anchord/sock`, anchord's own control socket (not the [control channel](control.md)'s, which is outside the root) — what lasts as long as one supervisor, which empties it as it starts |
| `rc.pid` | on FreeBSD, the supervisor's pid as `daemon(8)` records it for `rc.subr` |

The service's log is not here: it is the system's (journald, syslog, the unified log, the
Application event log); see [service.md](service.md).

The root holds that and nothing else. At every start the supervisor empties `run/` and removes
from the root whatever conflux or anchor did not put there, leaving only a temporary file young
enough to be another conflux command's write in progress. Before every start of `anchord` it
removes from both anchor directories, which `anchord`'s account writes in while it runs,
everything but anchor's `bootstrap.json`, `realmlinks`, `policy/`, `subnets.json` and `fallback/`. `bin/`
it keeps to the live set the same way.

Every directory is `0700` — one found wider is narrowed, and one another account owns is refused —
and every file conflux writes there is `0600`, apart from the programs it runs (the extracted pair
and the service's own copy of conflux, `0700`); the supervisor gives the root's own files back to
root and those modes at every start, and on Windows back to SYSTEM and the Administrators, taking
back whatever was granted on one since ([windows.md](windows.md)). The service definitions live
where the service manager reads them, at the modes it expects.

Where `anchord` runs as its own account, the supervisor lets that account through to what it
needs and nothing else: the root, `bin/`, the live set's directory and `run/` become `0710`,
root's, with the account's group — it may pass through them, and list or create nothing —
and `anchord` itself `0750` in the same way. `anchor/`, anchord's `-dir`, and `run/anchord/`,
which holds its socket, are the account's own; a root anchord is given `anchor.root/` and a
`run/anchord/` of root's instead. The layout, and why, is in
[security.md](security.md#what-anchord-runs-as).

## `conflux.json` — what you asked for

```json
{
  "version": 1,
  "mode": "tun",
  "taints": ["brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf"],
  "ipv4": "10.128.0.1/24",
  "subnets": ["192.168.1.0/24"],
  "peers": ["genesis.veilnet.com.au:4700"],
  "port": 4711,
  "lanDiscovery": false,
  "apiBaseUrl": "https://api.veilnet.com.au",
  "createdAt": "2026-09-06T06:35:41Z",
  "updatedAt": "2026-09-06T06:35:41Z"
}
```

| Field | Meaning |
|---|---|
| `mode` | `tun`, `proxy`, `seed`, `datanode` (a dedicated PQC RAID data node; userspace by default or TUN when `data.tun` is `true`, preserving `ipv4` while keeping other served fields unused as `seed` does), or `observe`, which runs the observer and no anchor. Under `datanode`, `subnets`, exits, `gateway`, `outboundOnly`, `cryptoGate` and `dnsListen` are kept, unused, for the next `up` or `proxy`; under `seed`, `ipv4` is kept unused as well; under `observe`, all its fields below are kept unused for the next `up`, `proxy`, `seed` or `datanode`. `proxies` is refused under any of those. See [modes.md](modes.md). |
| `data` | managed PQC RAID DataNode (`anchor/data/1`) configuration: `enabled`, `tun` (used under `mode: "datanode"`; kept, unused, in other modes), `dir` (optional custom absolute path, which must be outside `<root>` — omit `--data-dir` to use conflux's managed data directory — and is refused with `--ephemeral`), `zone` (propagated cluster-wide for deterministic zone-aware HRW placement; `<= 64` bytes of valid UTF-8 printable non-whitespace characters, with leading/trailing whitespace trimmed on the `--data-zone` CLI flag), `dataShards` & `parityShards` (both `0` or both `1..16`), `maxBytes` (optional stored-shard quota in bytes; `0` = unlimited, set with `--data-max-size SIZE` / cleared with `--no-data-max-size`), `maxObjectBytes` (optional single-object size cap in bytes; `0` = unlimited, set with `--data-max-object-size SIZE` / cleared with `--no-data-max-object-size`), `scrubInterval` (Go duration >= 0), `s3Listen` (`overlay:<port>` dual-stack on overlay IPv6 and configured IPv4 across both userspace and TUN modes — refused with active `--gateway` — or explicit non-wildcard `<ip>:<port>`, with port `0` allowed on loopback addresses only such as `127.0.0.1:0` or `[::1]:0` for ephemeral-port binding), `s3Region` (`[a-z0-9-]`, <= 64, default `veilnet`), `s3AccessKeyId` & `s3SecretAccessKey` (both set or both omitted; omitting auto-generates and persists credentials in `<dataDir>/meta/s3.creds`, exportable via `conflux s3 export FILE` and rotatable live via `conflux s3 rotate`; static secret is redacted when formatted, never accepted as a CLI flag, and passed to `anchorctl data -start` via `ANCHOR_S3_SECRET_KEY` rather than argv), `s3CredentialsFile` (absolute path for `0600` AWS INI file; for non-ephemeral service runs it must resolve outside `<root>`, and on Linux outside `/tmp`, `/var/tmp`, `/home`, `/root`, and `/run/user` because the systemd unit sets `PrivateTmp=yes` and `ProtectHome=read-only`). Default storage uses `<root>/data` (unprivileged account) or `<root>/data.root` (root/SYSTEM). |
| `observer` | `{}`, with `loopback` and `hideNames` each `true` where asked for: the daemon's observer runs, beside an anchor or, with `mode` `observe`, alone. Absent is off. Refused on FreeBSD and OpenBSD, which have no capture. Its records go out with the export's `flows`. See [observe.md](observe.md). |
| `taints` | the compartments this machine's credential grants. Before enrolment they are the request: the one `--taint` named or `up`, `proxy`, `seed`, `datanode` or `observe` minted, which the enrolment asks for exactly. After it they mirror the grant, and every start checks them against the manifest, refusing for good when the two disagree: a credential's taints never change. One emptied by hand asks for nothing, so the start takes the grant and writes it back here. Empty only for an issued credential that grants none, which is its issuer realm's default compartment. Never written from the running anchor, which a member's Taints order may have moved. See [credentials.md](credentials.md#taints-are-the-credentials). |
| `ipv4` | this machine's IPv4, an address or `address/length`. `tun`, `proxy`, or `datanode` (for dual-stack overlay S3 and host reachability); kept, unused, under `seed` and `observe`. `""` records that the operator declined one, and absent that nobody has been asked yet — the difference is what keeps the question to once. |
| `subnets` | interface names, private prefixes, or `*` for every private network on every interface, each optionally bound to some of this machine's taints as `SPEC@a+b`; at most 64 entries. `tun` or `proxy` — with an interface the host forwards, in userspace the anchor does from its own process — and kept, unused, under `seed`, `datanode` and `observe`. The list the anchor starts with: a member's Subnets order replaces it, kept by anchor in `anchor/subnets.json` under the root, until an `up` or `proxy` with `--subnet` or `--no-subnet`, a `seed`, or a `datanode` sets it again. See [modes.md](modes.md#the-last-set-wins). |
| `proxies` | `OVERLAYPORT[/NETWORK]=BACKEND[;allow-peer=ID,...][;allow-realm=REALMID,...][;allow-taint=NAME,...][;proxy-v2[=true|false]]` specs (`proxy-v2` TCP-only). `proxy` only. |
| `uplink` | a device, with an optional line speed. Absent means the host's IP network, which is the usual case. Any mode but `observe`. See [uplink.md](uplink.md). |
| `peers` | bootstrap entries, `HOST:PORT`, or `ANCHORID@HOST:PORT` to name the anchor expected there, as a seed prints it. **Absent is the usual case and not a missing setting:** anchorctl takes the list from the manifest, which a renewal refreshes, for exactly the fields no flag named, so an empty `peers` is what keeps the issuer's own nodes in play. Present, it overrides them. |
| `port` | the UDP port to bind on every interface. Absent means the credential's `listenPort`, where it lists one, else one the kernel picks, which is the usual case, except for a `seed`, which needs one that outlives a restart: `conflux seed` refuses one with none here, no `listenPort` in its credential and no `uplink`, and a start refuses it for good, as a file edited by hand. A port and not an address: an anchor listens everywhere, and the host's addresses change under it. Refused beside `uplink`, which binds no socket. |
| `lowLatency` | carry layer-2 frames on QUIC datagrams instead of streams. Absent is false. Any mode but `observe`. |
| `lanDiscovery` | probe the host's own networks for anchors of this realm tree. Any mode but `observe`. The one field here where **absent is not false**: it is `auto`, and it passes no flag at all, which is what leaves enrolment's own `lanDiscovery` in play. `false` and absent are different documents and `--lan-discovery no` writes the first of them. |
| `serveExit`, `useExit` | route the public internet out of and into the overlay. Absent is false. `tun` or `proxy`, as `subnets`; anchor refuses the two together. |
| `gateway` | forward-only gateway mode: forwards `serveExit` or `subnets` for peers and refuses overlay, host-IP, reverse-proxy and application traffic addressed to this machine itself. Absent is false. Requires `serveExit` or `subnets`; refused beside `proxies`, `useExit` or `ipv4`. Kept, unused, under `seed`, `datanode` and `observe`. |
| `outboundOnly` | stateful outbound-only lockdown: refuses unsolicited inbound overlay traffic while allowing return traffic for outbound flows. Always passed explicitly (`-outbound-only=true|false`) so a manifest cannot turn it on silently. Kept, unused, under `seed`, `datanode` and `observe`. |
| `credRenewalLead` | non-negative Go duration (e.g. `"15m"`) before expiry at which anchor emits `cred-renewal-due` and conflux wakes renewal. Absent uses the default 2/3-window trigger. |
| `rateLimit` | local per-identity L3 rate limits: `packetsPerSec`, `newFlowsPerSec`, `synsPerSec` (at least one > 0, each <= `10000000`). |
| `cryptoGate` | local inline cryptographic policy gate: `mode` (`audit` or `enforce`), `denyPlaintext`, `minTlsVersion` (`none`, `1.2`, or `1.3`), `requirePqc`, `unknownAction` (`allow` or `deny`), `exemptDns`, `allowPorts` (up to 32, unique 1..65535), `matchTaints` (up to 16, unique). Kept, unused, under `seed`, `datanode` and `observe`. |
| `dnsListen` | local DNS stub UDP listener address (`ip:port` on loopback, RFC 1918, ULA, or CGNAT unicast; never wildcard or multicast). Kept, unused, under `seed`, `datanode` and `observe`. |
| `fallbackPeers` | stream-fallback peer override list (`ANCHORID@tls://HOST:PORT` or `ANCHORID@https://HOST[:PORT][/PATH]`). **Absent is the usual case**, like `peers`: anchorctl takes `fallbackPeers` from `manifest.b64`, refreshed at every renewal. Refused beside `uplink`. |
| `fallbackListen` | TCP listen address for the stream-fallback listener, e.g. `:443`. Seeded once from the manifest at `conflux enrol`, and always passed explicitly to anchorctl so `conflux.json` controls whether a listener is opened. Refused beside `uplink`. |
| `fallbackDomain` | DNS name for automatic ACME outer TLS on the stream-fallback listener (requires `fallbackListen`; alternative to `fallbackCert`/`fallbackKey`; cached under `anchor/fallback/`). Refused beside `uplink` and `--ephemeral`. |
| `fallbackCert`, `fallbackKey` | paths to PEM certificate chain and private key files for the stream-fallback listener's outer TLS (set together; require `fallbackListen`; read inline by anchorctl). Refused beside `uplink`. |
| `fallbackPath` | HTTP path for the HTTPS stream-fallback carrier (default `/anchor`; requires `fallbackListen`). Refused beside `uplink`. |
| `fallbackAdvertise` | fallback URLs to gossip to peers (`tls://HOST:PORT` or `https://HOST[:PORT][/PATH]`, up to 4), or `["none"]` to disable advertising (requires `fallbackListen`). Absent lets anchor auto-derive advertised endpoints from `fallbackDomain` or the node's observed public IP. Refused beside `uplink`. |
| `fallbackAfter` | non-negative Go duration (e.g. `"10s"`) without UDP connectivity before dialling configured or gossiped stream-fallback endpoints. Absent uses anchor's default (`10s`). Refused beside `uplink`. |
| `tunName` | the interface name `--interface` asked for. `tun` only. Absent is the usual case: the anchor then names the interface after itself, `anchor` and the start of its AnchorID, on Linux and Windows, and macOS and the BSDs number their own. `conflux status` names the one it holds. |
| `apiBaseUrl` | where enrolment and renewal are asked, as `--api` gave it: an absolute `https` URL. Absent means the default, `https://api.veilnet.com.au`. One that is not absolute, has no host name (a port alone is none), or is not `https` is refused at every start, and by `conflux enrol` before it installs one. |
| `installedBy` | `"app"` where the [control channel](control.md#install-credential)'s `install-credential` wrote the file, for an app, which may then change it over the channel; nothing else writes it. Absent is an administrator's, which the channel will not change. Root's `up`, `proxy`, `seed`, `datanode`, `observe` and `enrol` refuse a configuration marked so, until `conflux reset`: a machine the app installed is the app's. |
| `renewedBy` | `"app"` where `install-credential` was told the credential is the app's to renew (`appRenewed`): conflux never calls its renewal URL, and one that has expired is not started and waits for a renewal the app pushes. Absent, conflux renews it. See [control.md](control.md#install-credential). |

This file is the whole of what a reboot needs. Every `up`, `proxy`, `seed`, `datanode` and `observe`
rewrites it, so it is always the current desired state.

Editing it by hand is supported; `conflux start` restarts from whatever it says, and
anything anchor would refuse on the file's face is refused by conflux first, naming the
field, before anchord is started on it — and not retried, since no retry changes a file.
What depends on the host is anchor's to find at start: a subnet whose interface is not up
yet, which is retried, and TLS material under `export` that will not load. `taints` is the
one field an edit cannot change once the machine has enrolled: a set the credential does
not grant is refused at every start.

Each start's canonical rewrite reads the file once, under the machine's lock, and writes it
back in conflux's own form, and `state.json` with it: an edit that is valid takes effect, and
a key conflux does not know, or a layout of the editor's own, does not outlast the next
start. A file already in that form is not rewritten, and one the start refuses — one that
does not parse, that a newer conflux wrote, or that is refused on its face — is left exactly
as it is. Every command that writes it holds the machine's lock, as the start does, so
neither undoes the other.

### `export` — where telemetry goes

```json
{
  "export": {
    "enabled": true,
    "endpoint": "guardian.example.gov:4317",
    "metrics": true,
    "logs": true,
    "headers": { "authorization": "Basic bm9kZS0xMjM6c2VjcmV0" },
    "metricIntervalNanos": 60000000000,
    "resourceAttributes": { "site": "field-2" }
  }
}
```

Absent is the normal case: an anchor exports nothing until its operator says where.

**The field names are anchor's, not conflux's** — this block is
`anchor.v1.ExportConfig`, field for field, including `metricIntervalNanos` and the other
nanosecond durations that nobody would choose for a file people edit. That is deliberate.
conflux renders this straight into anchord's own `-config` file, anchord parses it as
protojson, and **an unknown field there is an error** — so any friendlier spelling
conflux invented would be a second schema able to drift from the one anchord enforces,
and it would present as a daemon refusing to start over a field name you never typed.
One set of names means anchor's own documentation describes what you are looking at, and
that a block can be moved between the two files unchanged: conflux reads it as protojson
does, so either spelling of a name (`metricIntervalNanos` or `metric_interval_nanos`), an
int64 as a number or a string (`"60000000000"`, as protojson writes one), and bytes in
either base64 alphabet are all taken, and an unknown or repeated field is refused naming
it rather than dropped. What conflux writes back is the camelCase form with numbers.

The full field list is `enabled`, `endpoint` (host:port, not a URL — the scheme follows
`insecure`), `insecure`, `headers`, `metrics`, `traces`, `logs`, `flows`,
`metricIntervalNanos`, `traceSampleRatio`, `serviceName`, `resourceAttributes`,
`exportTimeoutNanos`, `shutdownTimeoutNanos`, `caCert`, `clientCert`, `clientKey`,
`logLevel` and `cardinalityLimit`. `flows` exports a log record per interval of each IP flow the observer records, from the host's
interfaces and, beside an anchor, from the overlay, as an `anchor.observed_flow` event as it is
made, of each circuit the anchor relays, as an `anchor.circuit` event, and of per-minute refusal
roll-ups, as `anchor.refused` events (also shown by `conflux refusals`). Without the observer it
sends circuits and refusal roll-ups: the anchor counts no IP flow of its own
([observe.md](observe.md#beside-an-anchor)). The three TLS fields take
`{"path": "…"}` or `{"inline": "<base64 PEM>"}`.

**`headers` are credentials.** Anything in them authenticates this machine to a
collector, which is why this file is `0600` and why the rendered
`anchord.json` beside the manifest is too.

Enabled with no `endpoint` is refused rather than written: it would start cleanly and
export nothing, and the symptom arrives weeks later as an absence on a dashboard.
Enabled with none of `metrics`, `traces`, `logs` and `flows` on is refused too, naming
them, rather than as a daemon that will not start: anchord refuses it at startup.

#### Which surface wins

Three things can configure export and they disagree by design:

| | Lasts |
|---|---|
| this block, rendered to `anchord.json` on every spawn — which `--export HOST:PORT` on `up`, `proxy`, `seed`, `datanode` or `observe` writes, keeping the rest of it | until you change it |
| `conflux anchorctl export -endpoint …` | until the next restart or SIGHUP |
| a SIGHUP | re-reads the file, discarding the call above |

conflux writes the rendered file on **every** start, with no export block in it at all
when there is none here, which anchord reads as export nothing. So a restart always
lands on what this file says, in both directions: a machine configured to export comes
back exporting, and a machine configured not to comes back quiet even if somebody
turned it on by hand an hour ago.

`conflux status` prints the endpoint this file names and, beneath it, which surface the
daemon is actually obeying — so an override is visible rather than inferred.

## `manifest.b64` — the identity

One base64 line: the anchor manifest the issuing API returned, holding the identity
seed, the realm root, the credential chain, the taints it grants, the bootstrap list,
any stream-fallback peer list, the expiry and the renewal endpoint. A guardian-issued or
commissioned one may also carry a renewal bearer, an `ipv4`, an `export` block and
stream-fallback listener fields that `conflux enrol` copies into `conflux.json` once. See
[credentials.md](credentials.md).

**Store it exactly as it arrived.** Do not decompose it. It is the identity, the chain,
the bootstrap list and any `fallbackPeers` list together, conflux hands it to anchorctl
whole, and a renewal rewrites the chain, the bootstrap list and `fallbackPeers` inside it: a seed copied out into a file of
its own is one more copy of the key to keep at `0600`, and one the next renewal does
not update.

conflux never writes it to a second file and never puts it in an argv. It goes to
`anchorctl start -manifest -` on stdin, becomes an inline secret on the wire, and is
never named as a path in the request at all.

**This file is the machine.** On the alpha realm there is no other copy in existence:
enrolment stores nothing on the server, and the response was the only one.

A guardian-issued one is the single exception: the guardian that minted it holds the
same material sealed, and an operator with an admin role can download it again for a
machine they are rebuilding. That is a real difference and the only one — it is still
the identity, anyone holding it still *is* that anchor, and a copy that leaves the
machine has left. See
[credentials.md](credentials.md) and [security.md](security.md).

## `state.json` — what conflux worked out

```json
{
  "version": 1,
  "anchorId": "anchor6btpa3gn6w4stipba4hekzho7caw6srfyy5puvbz7mfanaiept5a",
  "issuedAt": "2026-09-06T06:35:43.5Z",
  "notAfter": "2026-10-06T06:35:43.871Z",
  "clockSkew": 412000000,
  "binSetId": "998ece52739a7c74",
  "linkReopens": 2,
  "lastLinkReopen": "2026-09-08T11:04:12Z"
}
```

`issuedAt` and `notAfter` mirror the manifest's: `issuedAt` is when the chain now
held was received, so the renewal timer divides the credential's own window. For a credential
the app renews they are the window of the chain anchor last took, its expiry as anchor reads it,
and `chainTaken` (not in the example) is that chain's SHA-256, in hex, so a `push-renewal` can tell
it from a chain written for a start to come ([control.md](control.md#push-renewal)).
`clockSkew` is how far the clock was from the API's at the last call, in nanoseconds.
It, `linkReopens` and `lastLinkReopen` are here rather than in memory because the
supervisor that measures them and the `conflux status` that reports them are different
processes. See [credentials.md](credentials.md#clock-skew) and [uplink.md](uplink.md).

Everything here is derived, and most of it is re-learned by the next start: the window
from the manifest, the AnchorID from what `anchorctl start` reports. Not on a machine
whose credential has expired: a renewal names the anchor by its AnchorID, anchor will not
start on an expired credential to report one, so with `state.json` gone that machine is
refused for good and needs a new identity. For the same reason a `state.json` that does not
parse, or that a newer conflux wrote, is never replaced with an empty one: every start and
`conflux renew` refuse it for good, naming it, and leave it as it is for a person to put
right; `conflux status` reports what it can without it. A new identity — an enrolment, or
`conflux enrol`, which takes the place of one it cannot read — clears everything here that
described the old one. The manifest, recoverable from nowhere, is a file of its own.

It is separate from `conflux.json` for a second reason: the renewal timer rewrites
`notAfter` at every renewal from the supervisor while `up`, `proxy`, `seed`, `datanode` or `observe` may be
rewriting `conflux.json` from a terminal, and one file would make that a lost update.

## `anchord.json` — rendered, not edited

The daemon's own configuration, written beside the manifest on **every** start from
whatever `conflux.json` says. `anchor.v1.DaemonConfig`: one field, `export`, and
nothing about the anchor — an anchor's configuration arrives with the `Start` call,
which is what lets conflux own the lifecycle.

Editing it does nothing lasting: the next start overwrites it. `conflux.json` is the
file with your intent in it, and this is derived from it. It is `0600`, because it
carries the export headers, which are credentials, and it belongs to whoever `anchord` runs
as. TLS material `conflux.json` names by path is read by the supervisor and written into it
whole, so a key only root can read still reaches an `anchord` that is not root.

## `bin/<setID>/` — the extracted anchor pair

`anchord` and `anchorctl`, extracted from the conflux binary, in a directory named for
their contents: a hash of the two SHA-256s `conflux version` prints, and the platform.
`make build` and `make dist` stamp those digests into the binary from the very files it
embeds, so a released conflux knows its set without reading fifty-odd megabytes at every
invocation; a plain `go build` stamps nothing and computes them once per process instead.

Content-addressed rather than a fixed path, and that one decision removes four
problems at once. An upgraded conflux writes a *new* directory instead of over the file
a running anchord has open, so there is no `ETXTBSY` on Unix and no sharing violation
on Windows. Two conflux processes racing agree on the path. A stale set is
identifiable and sweepable. And "is it already extracted" is three stats rather than a
read of fifty-odd megabytes.

The supervisor keeps `bin/` to what conflux put there once it has started on its own set:
that set, with nothing in it but the pair, its markers and, on Windows, `wintun.dll`, and a
temporary file young enough to be a write in progress there (the driver being placed), as in
the root; the extraction lock; and a set or a staging directory made in the last hour, which a
newer conflux running a command beside it may be using until the service restarts onto it.
Everything else goes — an older set, a crash's staging, anything conflux did not write.
No other conflux command removes anything there. `conflux reset` and `conflux uninstall` remove the tree.

Emphatically **not** `/tmp`: systemd's `PrivateTmp=` would give the service a
different `/tmp` than your shell, `/tmp` is `noexec` on hardened hosts,
`systemd-tmpfiles` deletes it under a running daemon, and a LocalSystem service's
`%TEMP%` is `C:\Windows\Temp`.

On Windows this directory also holds `wintun.dll` — see [windows.md](windows.md).

## Atomic writes, and modes

Every write goes to a sibling temporary file, is fsynced, renamed over the target, and
the directory fsynced. A crash or a full disk leaves the previous content and never a
truncated file — which for `manifest.b64` is the difference between an inconvenience
and a destroyed identity. The extracted pair's record of itself in `bin/` is written in place
instead: it is only ever compared whole with the pair's files, so one a crash tore matches
nothing, and costs the next start a read of the pair.

The mode is set on the file descriptor *before* any content reaches it. Writing and
then chmod'ing leaves a window at the umask's mode, and on a shared machine that
window is the whole vulnerability.

**On Windows, `0600` is a no-op.** A Go program that calls `Chmod(0600)` there has
changed only the read-only bit, and `%ProgramData%` lets `Users` read and create beneath
it. So conflux gives `%ProgramData%\.conflux` to SYSTEM and Administrators — owner and a
protected DACL, inherited below — and does the same to each secret file before writing
into it. See [windows.md](windows.md#file-permissions).

## What survives what

| | `conflux down` | `conflux start` | `conflux install` | `conflux reset` | `conflux uninstall` |
|---|---|---|---|---|---|
| running anchor | stopped, and kept stopped through reboots but on the BSDs | (re)started | (re)started | stopped | stopped |
| boot service | kept, and running but on the BSDs | kept | registered | removed | removed |
| `conflux.json` | kept | kept | kept | deleted | deleted |
| `manifest.b64` | kept | kept | kept | **deleted, permanently** | **deleted, permanently** |
| `state.json` | kept | kept | kept | deleted | deleted |
| `anchord.json` | kept | rewritten | rewritten | deleted | deleted |
| `data/`, `data.root/` | kept | kept | kept | deleted (warns with shard count & bytes first) | deleted (warns with shard count & bytes first) |
| external `--data-dir` | kept | kept | kept | left untouched | left untouched |
| extracted binaries | kept | kept | kept | deleted | deleted |
| the installed `conflux` | kept | kept | kept | kept | deleted |
| the control group | kept | kept | made, or adopted | removed, but where it is some account's primary group | removed, but where it is some account's primary group |

An ephemeral run is outside this table: it reads and writes none of these files, and keeps
its socket in a root of its own that goes when the run does, with its binaries in memory on
Linux and in that root elsewhere. The
one thing of it that outlives a run is the `conflux-ephemeral` account, which `reset` and
`uninstall` remove with the installation's. See [ephemeral.md](ephemeral.md).
