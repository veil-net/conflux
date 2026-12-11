# The control channel

The supervisor, `conflux serve`, answers a short list of requests from the members of one
group, so that an app run by a signed-in user — the KyberSpace desktop app — can run the
machine's VPN without root. This page is the channel's contract.

## Who may use it

The members of the control group: `conflux-control` on Linux and macOS, the local group
`Conflux Control` on Windows. `conflux install` makes it (or takes one of that name that is
there already) and adds nobody to it; whoever installs the app adds its user, for example
`usermod -aG conflux-control alice`, `dseditgroup -o edit -a alice -t user conflux-control`
or `net localgroup "Conflux Control" alice /add`. `conflux reset` and `conflux uninstall`
remove the group, with whoever was in it.

The BSDs serve no channel, and have no group.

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
| `start` | `report` | starts the configured anchor, and keeps it started across restarts |
| `down` | | stops the anchor and keeps it stopped; the supervisor goes on serving |

`report`, `true` or `false`, asks for the report root's `conflux status` prints beside the
fields: it is what a member's `conflux status` prints, and an app has no use for it.

Every answer carries `ok`, `true` or `false`. One that is `false` carries `reason`, a fixed
code an app turns into its own words, and may carry `detail`, conflux's own sentence for a
person at a terminal, which an app never shows:

| reason | meaning |
|---|---|
| `refused-not-member` | the caller is not root (SYSTEM on Windows) and not in the control group |
| `refused-unknown` | an operation the channel does not serve, or a field it does not take |
| `refused-malformed` | not one JSON object with a string `op`, of at most 64 KiB |
| `failed` | a request the channel took that did not succeed; `detail` says why |
