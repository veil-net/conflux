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
