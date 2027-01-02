# conflux

conflux connects hosts to a **secure VeilNet overlay network** with a single command. It handles automatic enrolment and credential renewal without manual account or key setup, isolates each network behind an unguessable taint, manages host configuration, registers a system boot service, updates itself via `conflux update`, and provides a FIPS 140-3 certificate toolkit under `conflux cert`.

It also includes decentralized post-quantum erasure-coded storage with an opt-in S3-compatible gateway (`conflux datanode`), host and in-overlay active defense (`conflux host-defense`, `conflux active-defense`, `conflux canary`), and host-only cryptographic observation (`conflux observe`), which inventories the services reached by host traffic and reports whether each key exchange is post-quantum.

For self-hosted deployments running a private guardian control plane, machines are commissioned in advance: install the issued credential with `conflux enrol --manifest FILE [--api URL]`, then start the service with `conflux up`. See [credentials.md](docs/credentials.md).

## Quick start

### 1. Install

Linux, macOS, FreeBSD, and OpenBSD:

```console
$ curl -fsSL https://raw.githubusercontent.com/veil-net/conflux/HEAD/install.sh | sh
```

Windows (64-bit PowerShell as Administrator):

```powershell
irm https://raw.githubusercontent.com/veil-net/conflux/HEAD/install.ps1 | iex
```

The installer downloads the matching binary from the `latest` release, verifies its digest against `SHA256SUMS`, and installs it to `/usr/local/bin/conflux` (or `C:\Program Files\conflux\conflux.exe` on Windows). It does not enrol the host or start a service. For version pinning, manual downloads, and platform notes, see [install.md](docs/install.md).

For container environments, `ghcr.io/veil-net/conflux` runs as an ephemeral node with no persistent state. See [container.md](docs/container.md).

The boot service executes a root-owned copy managed inside the conflux data directory (`/var/lib/.conflux/conflux` on Linux), kept current by `up`, `proxy`, `seed`, `datanode`, `observe`, `install`, `start`, and `update`.

### 2. Start the first host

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

**The taint controls the network boundary.** On the first host, `conflux up` automatically mints a ~128-bit unguessable taint and binds this host's credential to it for the life of its identity. Only hosts enrolled with a matching taint (compared by containment) can discover addresses for and exchange traffic with one another; hosts with a different taint cannot reach this network. `conflux up` then writes the configuration, starts the node, and registers the boot service.

### 3. Add additional hosts

Share the minted taint from step 2 and assign a unique IPv4 address to each additional host so it joins the same network boundary and nothing else:

```console
$ sudo conflux up --taint brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf --ipv4 10.128.0.2/24
```

Supplying `--taint` and `--ipv4` skips interactive prompts for scripted provisioning. Taints are fixed at enrolment time; subsequent `conflux up` invocations can repeat the enrolled taints but cannot change them.

### 4. Verify

```console
$ ping 10.128.0.1
$ sudo conflux status
$ sudo conflux peers
```

`conflux status` prints the configured mode, taint, overlay address, credential expiry, service state, and live daemon status. `conflux peers` lists connected peers that can exchange traffic with this host.

After setup, the service restarts automatically on reboot and renews its credential before expiry. Use `conflux down` to stop the node while keeping the configuration and service installed, `conflux start` to resume it, `conflux reset` to clear the service, configuration, and identity while keeping the binary, and `conflux uninstall` to remove conflux completely.

## Building from source

Prerequisite: **Go 1.27.5 or newer** (and nothing else).

```console
$ git clone https://github.com/veil-net/conflux && cd conflux
$ make build
```

`make build` **automatically fetches** the host platform's pinned, garbled `anchord` and lockdown `anchorctl` binaries from the public [`veil-net/anchor-public-releases`](https://github.com/veil-net/anchor-public-releases) repository and verifies their SHA-256 digests — **no manual download, no anchor checkout, and no GitHub token required**.

For cross-compilation across all seven targets, run `make anchor-bins` followed by `make dist`. For offline formatting, linting, and unit tests without network access, run `make anchor-bins FETCH=0` to write two-line placeholder text files. See [build.md](docs/build.md).

## S3-compatible storage

`conflux datanode` runs a decentralized post-quantum erasure-coded (PQC RAID) storage node inside your taint boundary with an opt-in AWS SigV4 (`AWS4-HMAC-SHA256`) S3-compatible HTTP gateway. You can also pass `--data` to co-locate it on `up`, `proxy`, or `seed`.

First start the node (on Linux this also creates the `conflux` service account), create an external directory for the generated credentials file, then enable the S3 gateway:

```console
$ sudo conflux datanode --taint brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf
$ sudo mkdir -p /var/lib/conflux-s3 && sudo chown conflux:conflux /var/lib/conflux-s3 && sudo chmod 700 /var/lib/conflux-s3
$ sudo conflux datanode --s3-listen 127.0.0.1:9000 --s3-credentials-file /var/lib/conflux-s3/s3.ini
```

To add S3 storage to an existing `conflux up` node instead:

```console
$ sudo conflux up --data --s3-listen 127.0.0.1:9000 --s3-credentials-file /var/lib/conflux-s3/s3.ini
```

For quick foreground testing without root or systemd:

```console
$ conflux datanode --ephemeral --taint brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf \
    --s3-listen 127.0.0.1:9000 --s3-credentials-file /tmp/s3.ini
```

Listen addresses and credentials:

- **`127.0.0.1:9000` vs `overlay:9000`.** Bind to `127.0.0.1:9000` (or `127.0.0.1:0` / `[::1]:0` for ephemeral-port binding; port `0` is allowed on loopback addresses only) to serve only the local host, or `overlay:9000` (requires `datanode`) in either userspace or TUN mode to serve peers in the same taint over the encrypted overlay (dual-stack on overlay IPv6 and `--ipv4` when configured; refused with active `--gateway`). Wildcard binds such as `0.0.0.0` are refused.
- **Credentials file.** `--s3-credentials-file` writes a `0600` AWS INI file (`[default]` profile, default region `veilnet`) with auto-generated `crypto/rand` keys. Auto-generated keys persist across restarts in `<dataDir>/meta/s3.creds` (exportable with `conflux s3 export FILE` and rotatable live with `conflux s3 rotate [--out FILE]`) unless static `s3AccessKeyId` and `s3SecretAccessKey` are set in `conflux.json`. On Linux service runs, keep the path outside `/var/lib/.conflux`, `/tmp`, `/var/tmp`, `/home`, `/root`, and `/run/user` (systemd runs the service with `PrivateTmp=yes` and `ProtectHome=read-only`).

### Using the S3 gateway with `aws` CLI

Point any SigV4-capable client (`aws`, `rclone`, `restic`, `boto3`, etc.) at the gateway using a user-owned `0600` copy of the generated credentials:

```console
$ sudo install -m 0600 -o "$USER" /var/lib/conflux-s3/s3.ini ~/.aws-conflux.ini
$ export AWS_SHARED_CREDENTIALS_FILE=~/.aws-conflux.ini
$ export AWS_DEFAULT_REGION=veilnet
$ aws --endpoint-url http://127.0.0.1:9000 s3 mb s3://backups
$ aws --endpoint-url http://127.0.0.1:9000 s3 cp archive.tar.zst s3://backups/archive.tar.zst
$ aws --endpoint-url http://127.0.0.1:9000 s3 ls s3://backups/
$ aws --endpoint-url http://127.0.0.1:9000 s3 cp s3://backups/archive.tar.zst ./restored.tar.zst
```

### Direct CLI access without an S3 client

You can also store and retrieve objects directly over the local control channel with `conflux data`:

```console
$ sudo conflux data -create-bucket backups
$ sudo conflux data -put -bucket backups -key hello.txt -data "hello veilnet"
$ sudo conflux data -list -bucket backups
$ sudo conflux data -get -bucket backups -key hello.txt
```

When streaming to a file with `conflux data -get -out FILE`, the command prints `degraded=true|false` from Anchor's `x-veilnet-degraded` trailer so callers can tell when an object was reconstructed from parity shards.

For multi-node erasure coding across failure domains (requires `datanode`), pass `--data-zone <ZONE>` (propagated cluster-wide for deterministic zone-aware HRW placement; `<= 64` bytes of valid UTF-8 printable non-whitespace characters, with leading/trailing whitespace trimmed on the CLI flag), `--data-shards <K>`, and `--data-parity-shards <M>` when starting the data node. See [modes.md](docs/modes.md#datanode--conflux-datanode).

## Active defense

conflux exposes both host-local decoys and realm-wide active-defense policies:

### Host / underlay decoys (`conflux host-defense`)

Works on any running `conflux` host without requiring realm `defense` capability. Decoy listeners are strictly isolated from anchor's own ports:

```console
# Slow-trickle TCP tarpit
$ sudo conflux host-defense -add -id ssh-tarpit -kind tarpit \
    -listen 127.0.0.1:2222 -banner 'SSH-2.0-OpenSSH_9.6\r\n' \
    -trickle-interval 2s -trickle-bytes 1 -tiny-window

# Host canary listener (blackhole on touch)
$ sudo conflux host-defense -add -id db-canary -kind canary \
    -listen 127.0.0.1:5433 -action blackhole

# Other mechanisms:
#   rotating mirage:   -kind mirage -banners "A|B" -rotate-interval 1h
#   honeypot redirect (dials a unicast IPv4 or IPv6 address over overlay or host): -kind redirect -target <HONEYPOT_IP> -target-port 2222

# Inspect, stream live alerts, and remove bindings
$ sudo conflux host-defense
$ sudo conflux host-defense -watch
$ sudo conflux host-defense -remove ssh-tarpit
```

### In-overlay active defense (`conflux active-defense` & `conflux canary`)

Publishes TTL-bounded (≤ 7d) active-defense policies (`tarpit`, `mirage`, `freeze-egress`, `redirect`) against a suspect peer across the overlay, and L3/L4 deception canaries via `conflux canary`. These require a realm credential with the `defense` capability (DNS canary rules under `conflux dns` additionally require `policy`):

```console
# Tarpit a suspect peer hitting port 22 for 1 hour
$ sudo conflux active-defense -kind tarpit -suspect <ANCHORID> \
    -port 22 -window 16 -banner "SSH-2.0-OpenSSH\r\n" -trickle 2s -ttl 1h

# Freeze egress for a suspect peer for 2 hours
$ sudo conflux active-defense -kind freeze-egress -suspect <ANCHORID> \
    -reason "incident-42" -send-icmp -ttl 2h

# List and delete live policies
$ sudo conflux active-defense
$ sudo conflux active-defense -delete -kind tarpit -suspect <ANCHORID>
```

## Reverse proxy

On hosts without `CAP_NET_ADMIN` (containers, restricted VMs, CI runners), publish local TCP or UDP backends onto the overlay without creating a TUN interface:

```console
$ sudo conflux proxy 8080=127.0.0.1:3000 53/udp=127.0.0.1:53
```

Peers connecting to overlay port `8080` are forwarded to `127.0.0.1:3000`. Enrolment, `--taint`, and boot-service registration behave the same as `conflux up`, while the runtime daemon drops to a dedicated unprivileged account with no network capabilities.

Each proxy specification uses the form `OVERLAYPORT[/NETWORK]=BACKEND`:

| Spec | Behavior |
|---|---|
| `8080=127.0.0.1:3000` | Forward overlay TCP port 8080 to `127.0.0.1:3000` |
| `53/udp=127.0.0.1:53` | Forward overlay UDP port 53 to `127.0.0.1:53` |
| `5432=[::1]:5432` | Forward overlay TCP port 5432 to an IPv6 backend |

The network defaults to `tcp`. Backends are dialled per connection rather than resolved at startup.

## Generic uplink

By default, a node binds a host UDP socket. Passing `--uplink` replaces the UDP transport with a point-to-point device or serial link so two hosts can join a realm without an underlying IP network:

```console
$ sudo conflux up --uplink /dev/ttyUSB0:115200 --taint brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf --no-ipv4
  anchor       anchor6btpa3gn6w4stipba4hekzho7caw6srfyy5puvbz7mfanaiept5a
  uplink       /dev/ttyUSB0:115200 — no socket bound, no address advertised
  interface    anchor6btpa3gn6
  taint        brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf
  service      active (systemd: conflux.service, enabled at boot)
```

`--uplink` sets the transport medium independently of the operating mode and works with `up`, `proxy`, `seed`, and `datanode`:

```console
$ sudo conflux up --uplink /dev/ttyUSB0:115200
$ sudo conflux proxy 8080=127.0.0.1:3000 --uplink /dev/ttyS1
$ sudo conflux up --no-uplink
```

Operational notes for uplinks:

- **Enrolment requires HTTPS access.** Enrol the host while it has network access to the realm API; subsequent starts over the uplink reuse the stored credential. Credentials expire after 30 days without renewal connectivity.
- **Minimum link speed.** A realm handshake performs mutual TLS 1.3 authentication with ML-DSA certificates (~20–30 KB). 115200 baud is recommended, 19200 baud is usable, and speeds below 19200 baud trigger a warning.

See [uplink.md](docs/uplink.md) for supported device forms and constraints.

## Cryptographic observer

To audit which connections made, served, or forwarded by a host use post-quantum key exchange without joining the overlay:

```console
$ sudo conflux observe --export collector.example:4317
  observer     af_packet, 0 flows held, 0 packets taken; credential valid until 2026-12-24T05:17:38Z
  records      each sent to collector.example:4317 as it is made, and kept in the inventory
  service      active (systemd: conflux.service, enabled at boot)

$ sudo conflux inventory
SERVICE        PORT     PROTOCOL  KEY EXCHANGE  GROUP           LAGGING  ROLE    SOURCE      PROCESS  FLOWS
a.example      443/tcp  tls       hybrid        X25519MLKEM768  -        client  interfaces  curl     3
```

The observer passively inspects handshake starts copied by the host without sitting inline on traffic. It runs under the host's realm credential (enrolling automatically if none exists) and persists across reboots. Passing `--export` streams records to an OpenTelemetry collector (requires `discovery`, not included on auto-enrolled alpha credentials); otherwise records stay in the local inventory queried by `conflux inventory` (or `conflux inventory -cbom` for CycloneDX CBOM output). Capture uses `CAP_NET_RAW` on Linux, read access to `/dev/bpf*` on macOS, and Windows packet capture; FreeBSD and OpenBSD do not support host capture.

Adding `--observe` to `up`, `proxy`, `seed`, or `datanode` runs the observer alongside the overlay node, covering both host interfaces and overlay traffic. Switching an active overlay node to `conflux observe` stops the node and prompts for confirmation unless `--yes` is passed. See [observe.md](docs/observe.md).

## Operational notes

- **One-time IPv4 prompt.** IPv6 overlay addresses are derived from the host identity. IPv4 addresses are optional (leave blank for IPv6-only) and remembered once set; re-running `conflux up` preserves existing configuration. On kernels without IPv6 support, an IPv4 address is required via `--ipv4` ([modes.md](docs/modes.md#tun--conflux-up)).
- **Taint isolation.** Hosts without taints join the realm's default compartment. Hosts with the same taint set can communicate; hosts with disjoint taints cannot address each other. With multiple taints, access requires containment (one taint set must be a subset of the other), not merely overlap; see [concepts.md](docs/concepts.md).
- **Fixed taints per identity.** Taints are bound into the issued credential and preserved across renewals. Changing taints requires resetting the identity (`conflux reset --yes`, then `conflux up --taint ...`). See [credentials.md](docs/credentials.md#taints-are-the-credentials).
- **Exclusive modes.** `up`, `proxy`, `seed`, `datanode`, and `observe` are mutually exclusive per host. Running one replaces the previous mode and reports the change.

## Operating modes

| Property | `conflux up` | `conflux proxy` | `conflux seed` | `conflux datanode` | `conflux observe` |
|---|---|---|---|---|---|
| Host effect | Creates a TUN interface | None | None | None by default (`--tun` creates TUN) | Records host traffic cryptography |
| Overlay role | Reachable host at overlay IP | Publishes local backends on overlay ports | Bootstrap and relay node on a fixed port | Decentralized PQC RAID data node (`anchor/data/1`) | None (no overlay node) |
| CLI privilege | Root / Administrator (boot service) | Root / Administrator (boot service) | Root / Administrator (boot service) | Root / Administrator (boot service) | Root / Administrator (boot service) |
| Daemon privilege | Dedicated account + `CAP_NET_ADMIN` (Linux); root (macOS/BSD); SYSTEM (Windows) | Dedicated unprivileged account (`LOCAL SERVICE` on Windows) | Dedicated unprivileged account (`LOCAL SERVICE` on Windows) | Dedicated unprivileged account (+ `CAP_NET_ADMIN` with `--tun`, `CAP_NET_BIND_SERVICE` for low host S3 port) | Dedicated account + capture (`CAP_NET_RAW` on Linux, `/dev/bpf*` on macOS, `LOCAL SERVICE` on Windows) |
| Credential | Required (enrolled or installed) | Required (enrolled or installed) | Required (enrolled or installed) | Required (enrolled or installed) | Required (enrolled or installed) |
| Windows `wintun.dll` | Required | Not required | Not required | Only with `--tun` | Not required |
| Subnets / exit | Host forwarding and exit | Userspace forwarding and exit | No subnets or exit (member subnet orders cleared on next `conflux seed`) | None served (kept unused) | Not supported |
| Uplink (`--uplink`) | Supported | Supported | Supported | Supported | Not supported |
| Boot service | Yes | Yes | Yes | Yes | Yes |

Adding `--observe` to `up`, `proxy`, `seed`, or `datanode` grants capture privileges in addition to the mode's own privileges. Adding `--data` (or `--data-*` / `--s3-*`) to `up`, `proxy`, or `seed` co-locates a DataNode.

- **Ephemeral runs (`--ephemeral`).** Available on `up`, `proxy`, `seed`, and `datanode`. Runs in the foreground with the credential held only in memory (enrolled automatically or read via `--manifest -`), writes no persistent state, and registers no service. `proxy --ephemeral`, `seed --ephemeral`, and userspace `datanode --ephemeral` run without root (`--data-dir` is refused with `--ephemeral`). See [ephemeral.md](docs/ephemeral.md).
- **Post-quantum certificates (`conflux cert`).** Generates and verifies ML-DSA (default ML-DSA-87), ECDSA, RSA, and Ed25519 keys, CSRs, certificates, CRLs, PKCS#12 bundles, managed CAs, and TLS probes/servers using Go's FIPS 140-3 cryptographic module. Output is interoperable with OpenSSL 3.5. See [cert.md](docs/cert.md).

## Commands

| Command | Description |
|---|---|
| `conflux up [flags]` | Enrol if needed, start in TUN mode, and register the boot service |
| `conflux proxy SPEC... [flags]` | Enrol if needed, start in userspace reverse-proxy mode, and register the boot service |
| `conflux seed [flags]` | Enrol if needed, start as a bootstrap/relay seed, and register the boot service |
| `conflux datanode [flags]` | Enrol if needed, start as a dedicated PQC RAID data node, and register the boot service |
| `conflux s3 <export\|rotate>` | Export or live-rotate DataNode S3 gateway SigV4 credentials without printing secrets |
| `conflux observe [flags]` | Run the cryptographic observer without an overlay node |
| `conflux enrol --manifest FILE [--api URL] [--ipv4 ADDRESS]` | Install a pre-issued credential manifest |
| `conflux down` | Stop the running node and keep it stopped across restarts until `conflux start` |
| `conflux start` | Start the node from the saved configuration |
| `conflux renew` | Fetch a renewed credential and apply it without restarting |
| `conflux pair [--url URL] [--raw \| --ascii]` | Display a QR code to pair a mobile device with this machine's realm |
| `conflux status` | Show conflux configuration, service state, and live daemon status |
| `conflux install` | Register the boot service (starts immediately where the control channel is supported, or when configured) |
| `conflux reset [--yes]` | Remove the boot service, configuration, and identity; keep the binary |
| `conflux uninstall [--yes]` | Remove the boot service, configuration, identity, and binary |
| `conflux version` | Show the conflux version and embedded build metadata |
| `conflux update [--dev [--yes]] [--check]` | Check for or install the latest verified release (`latest` or `dev-latest`) |
| `conflux cert <subcommand>` | Certificate toolkit (`genkey`, `req`, `selfsign`, `sign`, `verify`, `show`, `convert`, `match`, `fingerprint`, `crl`, `ca`, `p12`, `probe`, `serve`) |
| `conflux peers`, `routes`, `events`, `metrics`, `inventory`, `send`, `inspect`, `keygen`, `data`, `host-defense` | Node inspection, storage, host active defense, and diagnostics |
| `conflux block`, `unblock`, `blocks`, `taints`, `subnets`, `telemetry`, `active-defense`, `canary` | Realm administration and in-overlay active-defense commands (`telemetry` accepts `telemetry` or `data` capability) |

Run `conflux help` or `conflux help <command>` for full flag references.

## Data directory

| Linux | macOS | FreeBSD, OpenBSD | Windows |
|---|---|---|---|
| `/var/lib/.conflux/` | `/Library/Application Support/.conflux/` | `/var/db/.conflux/` | `%ProgramData%\.conflux\` |

All state — configuration, credentials, extracted runtime files, the service binary copy, and the runtime socket and token under `run/` — is stored in a single fixed, root-owned directory per host rather than under `$HOME`. Where supported, the runtime daemon drops to a dedicated unprivileged account restricted to its own subdirectories. See [config.md](docs/config.md) and [security.md](docs/security.md).

## Documentation

| Document | Contents |
|---|---|
| [install.md](docs/install.md) | Installation, checksum verification, and platform notes |
| [concepts.md](docs/concepts.md) | Realms, AnchorIDs, overlay addressing, and taint rules |
| [modes.md](docs/modes.md) | TUN, proxy, seed, datanode, and observe modes; subnets and exits |
| [observe.md](docs/observe.md) | Cryptographic observer, CBOM/OTLP export, and per-OS capture privileges |
| [cert.md](docs/cert.md) | `conflux cert` FIPS 140-3 PKI, managed CA, and OpenSSL 3.5 interoperability |
| [ephemeral.md](docs/ephemeral.md) | Foreground ephemeral runs with in-memory credentials |
| [container.md](docs/container.md) | `ghcr.io/veil-net/conflux` container image and runtime requirements |
| [uplink.md](docs/uplink.md) | Serial and point-to-point uplinks, device syntax, and speed limits |
| [commands.md](docs/commands.md) | Complete CLI command, flag, and exit code reference |
| [config.md](docs/config.md) | Configuration file schema, manifest format, file modes, and directory layout |
| [service.md](docs/service.md) | Boot service integration (systemd, launchd, rc, Windows SCM) |
| [control.md](docs/control.md) | Local control channel, control group permissions, and protocol |
| [credentials.md](docs/credentials.md) | Hosted enrolment vs. self-hosted guardian, manifests, and renewal |
| [windows.md](docs/windows.md) | `wintun.dll` handling, pinned digest, and Windows Defender notes |
| [security.md](docs/security.md) | Threat model, privilege separation, and FIPS 140-3 scope |
| [troubleshooting.md](docs/troubleshooting.md) | Common failure modes and remediation steps |
| [build.md](docs/build.md) | Building from source and cross-compilation |
| [testing.md](docs/testing.md) | Test suites, coverage split, and verification gates |

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, local verification checks, and pull request guidelines, [SECURITY.md](SECURITY.md) for private vulnerability reporting, and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community standards.

## License

[CC BY-NC-SA 4.0](LICENSE) — free to share and adapt with attribution for non-commercial purposes, provided derivative works carry the same license.
