# Windows

## `wintun.dll` is downloaded, never embedded

A TUN interface on Windows needs Wintun, and conflux does not ship it. Two reasons,
either of which would be enough, and both are anchor's:

**It is GPLv2.** Embedding a copy would be redistribution and would bring those terms
with it.

**A driver extracted at runtime from a program's own resources is the shape of a DLL
hijack.** It is exactly what a dropper does, and building it into a program that runs
as LocalSystem is a bad habit to normalise even when the bytes are the right ones.

So conflux fetches it when a TUN machine needs it — on `conflux up`, and again at any
start that finds it missing — verifies it, and places it beside the extracted
`anchord.exe`, which is the first path anchor's loader searches, before the
*safe* system search (`LOAD_LIBRARY_SEARCH_SYSTEM32` and friends, never the legacy
order that includes the working directory).

`conflux proxy`, `conflux seed`, userspace `conflux datanode`, and `conflux observe` need none of this. They create no TUN interface, so there is no
driver to load.

## The pinned version and what is checked

The version and the archive's SHA-256 are constants in `internal/wintun/pinned.go`, and
they are the only thing standing between a user and an arbitrary DLL loaded next to a
LocalSystem process. conflux:

1. checks whether the DLL is already in place, and does nothing if it is;
2. downloads over HTTPS with a 90-second timeout and a 10 MiB cap, refusing any
   redirect that changes host;
3. verifies the **archive** digest against the pin, and aborts printing both digests if
   it disagrees;
4. extracts `wintun/bin/<arch>/wintun.dll` and only then writes it, atomically, into
   the set directory, which only SYSTEM and Administrators may write.

The same constant is read by CI, rather than typed a second time — a workflow that
pinned a different version from the product code would be a test of nothing.

Because the DLL lands in the content-addressed set directory, upgrading conflux to a
build with a different anchor pair needs it again in the new directory, and the
supervisor fetches it there for every start of the anchor and every rebuild — a reboot after
an upgrade needs nothing typed. That is correct: the driver belongs beside the executable that
loads it. The fetch comes before the start takes `conflux.lock`, so a download that hangs, up
to its 90-second timeout, holds up neither `conflux renew` nor `up`'s save of the
configuration, which wait for that lock, and a stop that comes during it ends the start there,
without taking the lock; one that comes while the start waits for the lock ends it as soon as it
has it, before anything the lock guards. A driver that could not be fetched is an anchor that
has not come up, like one whose start fails: on its own it is started again with the
supervisor's backoff, and beside the observer, which still starts and which it never takes
down, the watcher tries it again ([service.md](service.md)).

## If it cannot be downloaded

conflux says exactly what to do:

```
conflux: a network interface on Windows needs wintun.dll, and it could not be fetched: …

  Download wintun-0.14.1.zip from https://www.wintun.net and put
  wintun\bin\amd64\wintun.dll at:
    C:\ProgramData\.conflux\bin\998ece52739a7c74\wintun.dll

  Or run "conflux proxy PORT=BACKEND", which needs no interface at all
```

That last line is the real fallback. On a machine where the driver cannot be installed
at all, userspace mode is a complete way to use the overlay.

## Defender and SmartScreen

An 80 MB binary that writes a 50 MB executable to disk and immediately runs it with
elevated privileges is, structurally, a textbook dropper. Expect the first releases to
be flagged, and know the mitigations:

- Released binaries are not Authenticode-signed, so SmartScreen has no publisher
  reputation to go on; each release carries a build-provenance attestation instead.
- Extraction goes to a stable path under `%ProgramData%\.conflux\bin`, not a random
  temporary one — reputation attaches to paths and publishers.
- `conflux version` prints both anchor digests, so what was written can be checked
  against the release notes.
- If you need an exclusion, `%ProgramData%\.conflux\bin` is the directory.

If the extracted binaries will not run at all, conflux says so and names endpoint
protection as the likely cause rather than reporting a bare permission error.

## File permissions

Mode bits do not exist on Windows in the sense Go's `Chmod` implies — a call to
`Chmod(0600)` sets the read-only attribute and nothing else — and `%ProgramData%` lets
`Users` read everything below it and create files and folders in it. So conflux makes
`%ProgramData%\.conflux` belong to SYSTEM and Administrators instead: Administrators own
it, and a protected DACL grants the two of them full control and nobody else anything,
inherited by everything beneath. Every secret file gets the same, explicitly, before
anything is written into it. At every start the supervisor gives the root's own files — the
configuration, the identity, the state, the locks, the record of what `anchord` runs as and
the copy of conflux the service runs — back to the two of them where another account owns one
or its DACL grants anybody else, as it gives them back their modes on Unix.

`%ProgramData%` here, and `%ProgramFiles%` for the installed conflux, mean the folders Windows
keeps under those names, which conflux asks the system for (its known folders), and not the
environment variables, which whoever runs conflux sets: pointed elsewhere, they would move
the root, and the copy of conflux the service runs as SYSTEM, into a directory of their
choosing.

A root some other account created is refused rather than taken over: whoever made it
could have filled it first. What is in it is held to the same before its DACL is given
back, a root whose DACL somebody widened included, all but the contents of `anchor\`, `data\` and
`run\anchord\`, which `anchord`'s account writes: it owns what it writes there, and the
supervisor treats `anchor\` and `run\anchord\` as untrusted (copying from `anchor\`, remaking
`run\anchord\` at every start) and leaves `data\` persistent in place rather than remaking or
copying it. `anchor.root\` and `data.root\`, the
directories of an `anchord` that runs as SYSTEM, are SYSTEM's and held to the same. The
directories themselves
must be conflux's. And the two binaries the service runs as SYSTEM, and `wintun.dll` beside
them, are run only if Administrators, SYSTEM or the account running conflux owns them and
their DACL passes the binary's check (`NoNonAdminWrite` for `anchord.exe`, `AdminsAlone` for
`anchorctl.exe` and `wintun.dll`) — a
set directory is named for content anybody can compute, so one made by somebody else is
extracted again rather than trusted.

Where `anchord` runs as `LOCAL SERVICE` (below), the service's own SID,
`NT SERVICE\conflux`, is added to exactly what it needs: read and execute on its set
directory and `anchord.exe`, and read on `anchord.json`. `anchor\` and `run\anchord\`
are made with their security set as they are created — full control for that SID on what
is inside them, no `WRITE_DAC`, `WRITE_OWNER` or `DELETE` on the directories themselves,
and an `OWNER RIGHTS` entry so that owning a file grants nothing — and are never
propagated over afterwards. A SYSTEM `anchord` has `anchor.root\` and a `run\anchord\` of
SYSTEM's and Administrators' instead.

## An ephemeral run

`conflux up --ephemeral`, `conflux proxy --ephemeral`, `conflux seed --ephemeral` and `conflux datanode --ephemeral` need
Administrator on Windows, whatever the mode: every directory conflux keeps there, the ephemeral run's
`conflux-ephemeral` in that Administrator's `%TEMP%` included, is SYSTEM's and
Administrators'. anchord runs
as that Administrator, in conflux's job object, so it ends however conflux does. A TUN run
fetches `wintun.dll` into its own root, and when it ends removes the Wintun driver through
it, before the root goes: Wintun keeps the driver while any adapter is in use, so an
installed conflux's interface is untouched. See [ephemeral.md](ephemeral.md).

## The service

Registered as `conflux`, displayed as `VeilNet Conflux`, running as `LocalSystem`. See
[service.md](service.md).

`anchord` itself runs as SYSTEM only for a TUN, which wintun needs. In userspace mode the
supervisor logs `LOCAL SERVICE` on for it with `LogonUserExExW`, the service's SID and a
logon SID of its own added as groups, as the SCM gives a service, and takes every
privilege but `SeChangeNotify` out of the token — `LOCAL SERVICE` holds `SeImpersonate`,
which is the well-known way back to SYSTEM, and a privilege merely disabled can be
enabled again. The token's default DACL names only SYSTEM and the service's SID, and the
process's and its thread's own add Administrators, so nothing else that runs as
`LOCAL SERVICE` can open it or what it creates; it does still share that account's
logon session with them. Before it is relied on, `anchord -h` is started under the token
once: a host that will not start it so runs it as SYSTEM, as before, and `conflux status`
says why. See [security.md](security.md#what-anchord-runs-as).

Each `anchord` runs in a job object of its own, which ends it — and anything it started —
when it has gone, and when the supervisor's process ends, however that ends: the SCM
terminating a service that overran its stop, or a crash, takes the daemon with it rather
than leaving one holding the control socket.

## The control channel

The supervisor serves its [control channel](control.md) on the named pipe
`\\.\pipe\conflux-control`, whose protected DACL grants SYSTEM, Administrators and the local
group `Conflux Control`, which `conflux install` makes and `reset` and `uninstall` remove.
Who is at the other end is read from the client's token, never from what it says.
