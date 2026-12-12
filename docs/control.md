# The control channel

The supervisor, `conflux serve`, answers a short list of requests from the members of one
group, so that an app run by a signed-in user — the KyberSpace desktop app — can run the
machine's VPN without root. This page is the channel's contract.

Only the service's supervisor serves it, on Linux, macOS and Windows, from the moment it holds
the root's `serve.lock`, and it stays up serving it whatever runs under it: with nothing
configured, with a configuration it refuses, or once the watcher has given an anchor up, it starts
nothing and waits for a `start` ([service.md](service.md#where-it-serves-the-control-channel)).
A supervisor run with `--foreground`, and the BSDs', serve none.

## Who may use it

The members of the control group: `conflux-control` on Linux and macOS, the local group
`Conflux Control` on Windows. `conflux install` makes it (or takes one of that name that is
there already) and adds nobody to it; whoever installs the app adds its user, for example
`usermod -aG conflux-control alice`, `dseditgroup -o edit -a alice -t user conflux-control`
or `net localgroup "Conflux Control" alice /add`. `conflux reset` and `conflux uninstall`
remove the group, with whoever was in it.

The BSDs serve no channel, and have no group.

Who is at the other end is read from the kernel, never from anything the client says: on
Linux the uid, group and supplementary groups it connected with (`SO_PEERCRED`,
`SO_PEERGROUPS`); on macOS its uid and groups (`LOCAL_PEERCRED`, whose list holds the
effective group and the first fifteen supplementary ones); on Windows its token, read by
impersonating it once it has written its request. Root, and on Windows SYSTEM and an elevated
Administrator, are always served; a member is served by its primary or a supplementary group;
anybody else is answered `refused-not-member`, and nothing it asked is done. A process carries
the groups it was started with, so a user added to the group is a member in a session started
afterwards.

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
supervisor stops.

The pipe's protected DACL grants SYSTEM and Administrators, and `Conflux Control` read and
write, and nobody else anything; it takes local clients alone. Its first instance is made
with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a pipe of that name somebody made first stops the
supervisor rather than being shared, and one instance always waits while it serves. Read and
write is what a client's ordinary open asks for (`GENERIC_READ | GENERIC_WRITE`, as Node's
`net.connect` and Go make it), and it also lets a member make an instance of the pipe of
their own beside the supervisor's, which a client should not talk to: one that checks that
the process at the other end runs as SYSTEM (`GetNamedPipeServerProcessId`) is never
answered by anybody else, and conflux's own CLI checks.

## A request and its answer

One request per connection: one JSON object, at most 64 KiB, naming an operation in `op` and
nothing that operation does not take. The answer is one JSON object, after which the
supervisor closes the connection. What follows the request's object is not read.

The request is read strictly. An operation the channel does not serve, or a field the
operation does not take, however it is spelled, is refused as `refused-unknown`; anything
that is not one object with a string `op`, a key named twice, a value of the wrong type, or
an object that has not ended within 64 KiB, as `refused-malformed`. Nothing refused is acted
on.

| operation | fields | what it does |
|---|---|---|
| `status` | `report` | what the machine's anchor is doing |
| `start` | `report` | starts the configured anchor, and keeps it started across restarts; answers once it is up, or why it is not, with `status` |
| `down` | | stops the anchor and keeps it stopped, through restarts and reboots, until a `start`; answers once it has stopped, with `status`; the supervisor goes on serving |

`report`, `true` or `false`, asks for the report root's `conflux status` prints beside the
fields: it is what a member's `conflux status` prints, and an app has no use for it. The answer
carries it in `report`, and the status that `conflux status` exits with in `reportExit`.

## What status answers

`status` answers, in `status`, what the machine's anchor is doing. A field that describes a
configuration, a credential or a platform is left out where there is none.

| field | value |
|---|---|
| `installed` | `true` where the boot service is registered |
| `running` | `true` while what the configuration runs is up: the anchor, or observing alone the observer |
| `mode` | the configuration's: `tun`, `proxy`, `seed` or `observe` |
| `exit` | `true` where this machine sends its internet traffic over the overlay (`--use-exit`) |
| `anchorId` | the anchor's, once one has started under the credential held |
| `taint` | the configuration's taints, comma-joined |
| `credentialExpiry` | when the credential held expires, RFC 3339 |
| `renewal` | `ok`; `failing`, with `renewalFailingSince`, the last try, RFC 3339; or `fixed-term`, a credential nothing renews |
| `installedBy` | who installed the configuration: `admin` |
| `wintun` | Windows alone: `ready` or `missing`, whether the Wintun driver a TUN anchor needs is in place |

Every answer carries `ok`, `true` or `false`. One that is `false` carries `reason`, a fixed
code an app turns into its own words, and may carry `detail`, conflux's own sentence for a
person at a terminal, which an app never shows:

| reason | meaning |
|---|---|
| `refused-not-member` | the caller is not root (SYSTEM on Windows) and not in the control group |
| `refused-unknown` | an operation the channel does not serve, or a field it does not take |
| `refused-malformed` | not one JSON object with a string `op`, of at most 64 KiB |
| `failed` | a request the channel took that did not succeed; `detail` says why |
