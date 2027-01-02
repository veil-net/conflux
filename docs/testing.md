# Testing

```console
$ make anchor-bins # populate anchor/bin; see docs/build.md
$ make test        # everything
$ make race        # under the race detector
$ make golden      # rewrite the argv and cert show fixtures after an intended change
```

Most of the suite runs without the real anchor binaries — the tests that need them
skip, each saying `no anchor pair` (`internal/anchortest`), which is what CI's gate keys on.
The ones that need them are:

- `anchor`: the pair's own header check (`TestPairIsRealExecutables`);
- `internal/anchorctl`: the flag cross-check (`TestEveryFlagWeUseExists`) and lockdown check
  (`TestEmbeddedAnchorctlIsLockdown`);
- `internal/cli`: the collision and realm-control checks (`TestTheCollisionsAreTheDocumentedOnes`),
  the `conflux data` pass-through check (`TestDataPassesThroughUnchanged`),
  help exit-code propagation (`TestHelpReturnsVerbsExitCode`),
  help flag and pass-through checks (`TestHelpIsACommandOrAFlag`,
  `TestHelpFlagValuesPassThroughToLiveDaemon`),
  the three ephemeral-reader tests (`TestStatusWritesNothingIntoAStartingEphemeralRun`,
  `TestAKilledRunsMarkerIsNotTheNextRuns`, `TestAReaderTakesAnEphemeralRunsPairAsItIs`) and a
  pass-through to a named socket (`TestAPassThroughToANamedSocketMakesNothing`,
  `TestAPassThroughToANamedSocketReplacesConflux`);
- `internal/libexec`: the extraction tests (`TestEnsure*`), the integrity check (`TestIntact*`,
  `TestAnExtractionIsTakenOnAStat`), help's anchorctl (`TestUsageMakesNothing`,
  `TestForUsageSkipsUnexecutableExtraction`), on Linux the
  pair in memory (`TestInMemoryRunsWithNoFile`, `TestAnchorctlInMemoryIsAnchorctlAlone`,
  `TestForUsageWritesNothing`), on Windows the usage copy (`TestTheUsageCopyIsTheCallersOwn`),
  and `BenchmarkExtract` and `BenchmarkIntact`;
- `internal/daemon`: on Linux an ephemeral run's pair in memory
  (`TestAnEphemeralRunKeepsItsPairInMemory`), and the supervised-lifetime benchmark
  (`BenchmarkDaemonLifecycle`);
- everything under `test/`.

## The split

The interesting question for a wrapper is which parts can be checked without a kernel,
a daemon or a network. Most of conflux can be.

| Package | What is asserted |
|---|---|
| `anchor` | the embedded binaries are real executables of the right architecture; `SetID` is the same function of the two digests whether stamped or computed, and a malformed stamp is computed instead |
| `internal/config` | JSON round-trips, the tuning fields included; DataNode, S3, rate-limit, crypto-gate, DNS stub, and `credRenewalLead` validation (`data_test.go`, `security_test.go`); `conflux.json` and `state.json` rewritten in conflux's form where a hand edit left them otherwise and left as they are where conflux wrote them, a `state.json` that does not parse or is a newer version's refused and left alone (a refused `conflux.json` is the daemon's `TestARefusedConfigurationIsLeftAsWritten`); the mode rules match anchor's — a proxy needs userspace, `seed` serves no proxy or exit and requires a persistent port or uplink, a subnet, an exit, a gateway (`gateway`) and an IPv4 work in TUN or userspace mode, the two exits are alternatives, observing needs the observer and serves no proxy, the observer is refused where anchor has no capture, a port is refused beside an uplink, stream-fallback settings (`fallback*`) validate as anchor validates them, an empty taint set is accepted; proxy specs, IPv4 addresses, subnets — `*`, bindings to the machine's own taints and anchor's limits on a list included — AnchorIDs and taint names parse and refuse exactly as anchor does, and bootstrap entries by anchor's grammar (anchor skips a bad one with a warning, conflux refuses it), with conflux's own refusals of a comma in a list entry and of a descriptor uplink; the export block is read as protojson reads it and refuses what anchord refuses at startup; atomic writes leave old-or-new and never a truncated file, and narrow a file that was `0644`; on Unix, `WriteFileIfChanged` writing nothing for the same bytes, giving a widened mode back, and writing again, as its own, a file of those bytes another account owns; a `manifest.b64` that is there and cannot be read taken for an identity, never for none; on Windows, `ReadUntrusted` refusing a reparse point and a second name |
| `internal/enrol` | the manifest decodes exactly as anchorctl reads it, refuses a realm manifest, a future format version, and a field anchorctl would read under another spelling, in case or by Unicode folding, a second identity among them (`TestDecodeRefusals`), and **survives a renewal losslessly**; which documents are alpha's, and the taints check every start holds a machine to, with a way out that fits who issued the credential |
| `internal/enrol` (client) | against `httptest`: the alpha exchange byte for byte, taints in the enrolment's body and restated in the renewal's, none refused before anything is sent; the guardian bearer, 4xx and 5xx, an oversized body, a cross-host renewal URL and a downgrading redirect, a plain-http base, cancellation, and clock skew; a renewal's bootstrap list taken only when anchor would dial all of it; the renew route's answer read by one body, `DecodeRenewal`, for conflux's renewal and an app's pushed one alike, fields it does not know passed over, and one with no chain, a chain not base64, or an expiry that is no timestamp or has passed refused (`TestARenewalIsReadAsTheRouteAnswersIt`); and that an enrolment is handed back as it arrived, to be written before it is read |
| `internal/pair` | realm classification (alpha, guardian, fixed-term, unknown or incomplete `renewalAuth`), canonical `veilnet://pair` URI order, sorted deduplicated taints, trailing-slash stripping, `--url` override/refusal/validation rules, and guaranteeing no manifest secret material appears in the output |
| `internal/qr` | zero-dependency ISO/IEC 18004 Byte-mode EC level M (versions 1–14) encoding, capacity errors, quiet-zone framing, half-block and ASCII terminal renderers without ANSI escapes, and round-trip matrix checks |
| `internal/taint` | generated names — 26 symbols, a little over 128 bits — satisfy anchor's rule, avoid ambiguous glyphs, are grouped for reading, and do not repeat |
| `internal/daemon` | the renewal arithmetic: two thirds of the *observed* window, expiry, absent timestamps, and the clamp; a renewal against a stand-in issuer, restating the manifest's taints whatever `conflux.json` says, installed on the anchor and on the observer where it runs, the observer alone when it only observes, spliced into the manifest with the issuer's bootstrap list and mirrored into the state, and a failed one recorded; one standing, and not asked for again, where no running anchor is there to take it or the observer was stopped by hand; the timer waiting `minSleep` after a renewal that succeeds, as after one that fails; an enrolment asking for the configured taints, never for none, and none made for a machine whose manifest is gone while its state names the anchor it was, and kept before it is read even when it grants others; a machine whose credential grants other taints, or an alpha one granting none, refused for good with no call, and an issued one granting none started; a bad clock measured again rather than trusted; anchord's last words kept when it dies, in order, and each anchord's its own rather than one's before it; its output handed on a line at a time, the end taken off -- a newline, or a CRLF, its CR and its newline written apart among them -- a line written in pieces handed on as one, and a line that never ends handed on rather than held (`TestLineWriter`, which the Windows event log's writer shares); shutdown returning once anchord has gone, and closing a running one with its signal alone; the root, at every start, one that stops on its configuration included — nothing configured, or a `conflux.json` refused for good, which keeps its bytes — and both anchor directories, before every spawn, tidied of everything neither conflux nor anchor wrote, a write in progress spared, and the root's own files given back the modes the test names, `0600` and `0700` for the service's copy of conflux, and on Windows to SYSTEM and the Administrators, a grant added to one since taken back; the one removal of a directory's entries but what is kept going on past an entry that will not go and naming it once, taking a directory that is not there for an empty one, and removing a link as a link, what it leads to untouched; the anchor directory a record names taken only if it is one of the two, and the one an identity was given last given it again with what the anchor kept there; the run directory emptied as a supervisor starts, once the anchord its record names is stopped; the anchord a dead supervisor left recorded, stopped by the next one only when it runs the recorded executable or, with none reported, holds the socket's lock, a record of one that has gone cleared, and a second supervisor for one root refused; on Windows, anchord ended with its job, and the copy of what the account left in its directory taking regular files alone, a link to another file there left behind; a conflux.json read one way by every reader -- none is nothing to start, unparsable is permanent, unreadable is retried; an uplink reopen counted in the bring-up's own state write; the link watcher's device parsing, its grace against anchor's own dial timeout, and its giving up after three rebuilds refused for good, on the anchor alone where the observer runs beside it, which it goes on watching and renewing, a start beside the observer refused for good counted as the first; a rebuild's renewal installed on the observer beside it as well, and the driver fetched by a rebuild as by a start, before `conflux.lock` is taken (`TestTheDriverIsFetchedOutsideTheLock`), and a stop during that fetch, or while the start or the rebuild waits for the lock, ending it there, before anything under the lock, with the stop returned, no warning, neither the observer's start nor the anchor's, and no state written (`TestAStopOnTheWayToTheLockGoesNoFurther`); a start or a rebuild a stop cuts short taken for no failure of it, the start handing back the stop and the rebuild warning of nothing past the lost anchor, neither asking whether anchord would now be started otherwise (`TestAStopThatEndsABringUpIsNoFailure`); and on Unix, a stop while the observer is starting, the stand-in's `observe -start` held on a FIFO, taken for none either: beside the anchor, the start warning of nothing and going no further, no anchor directory made and no anchor started, but the state written, as after any failure once the credential is had, and the watcher's start of an observer whose capture ended saying only that it stopped, charged to no keeper and not given up (`TestAStopDuringTheObserversStartIsNoFailure`); observing alone, a cycle that starts the observer under the machine's manifest, on anchorctl's stdin, and no anchor, records the AnchorID the observer runs as, and enrols first where there is no credential, and one the host refuses to capture for ending for good; beside an anchor, an observer started first under the credential and kept when the anchor's start fails, even for good, or cannot have the Wintun driver, fetched before the lock and its failure handed to the anchor's start after the observer's, the service manager told the unit started, and neither started when no credential can be had; the watcher starting an observer whose capture ended again, leaving one stopped by hand alone, and giving up on one the host refuses; every argument vector anchord is started with one its own flag set accepts; what anchord is given to observe on each platform, and the anchor's kept settings granting nothing while it only observes; and which failures stop the supervisor rather than being retried, a list a Subnets order wrote that anchor cannot read among them; and an ephemeral run, against the stand-ins, that writes nothing of the credential and removes its root when cancelled, asking once first for the Wintun driver to go through the root's own library while it is there, as the removal of a killed run's root does, ends with its daemon, renews a due credential in memory by the AnchorID it started with, with the chain on anchorctl's stdin, is refused while another holds the root, clears its root while it still holds the lock, so a run starting as it ends keeps what it made, waits `minSleep` after a renewal as the supervisor's timer does, refuses an expired credential before anything starts, and, on Linux, whose anchord goes when the run is killed outright, and whose pair is in memory with nothing written under its root; `Down` stopping the anchor while the channel is still served, and a down record surviving a restart until `start` clears it; `Start` returning only once the anchor that ran before it has ended; a channel that cannot be served tried again and costing no anchor; a `Start` that comes while a start is prepared runs again, as a start of its own; and a start that fails short of the anchor tried again rather than waiting for a `start`; and a replaced identity written only once the anchor running before has ended, what that anchor kept removed, and kept where the same identity is written again in the same realm and tree, not in another realm or tree, a down withdrawn, and the new one started as its own AnchorID, a write that fails or panics starting the one there again (`TestAReplacedIdentityIsStartedWithNoOtherBesideIt`); a replace whose write fails while a start is being prepared making that start, which it held off (`TestAReplaceThatFailsWhileAStartIsPreparedStartsIt`); and a credential the app renews never renewed by conflux, before a start, by `conflux renew` or the timer, its issuer asked nothing, and an expired one refused for good at a start, waiting for the app (`TestAnAppRenewedCredentialIsNeverRenewedByConflux`); and a start anchor refuses for the credential refused for good, in anchor's words, where the app renews it, and tried again where conflux does, or the credential is not valid yet by the host's clock (`TestAChainAnchorRefusesIsRefusedForGoodWhenTheAppRenewsIt`); a pushed chain handed to the running anchor on stdin and then the observer, the observer's refusal told from the anchor's, the anchor's asking the observer nothing, and none installed where anchord holds no anchor, saying so (`TestAPushedChainIsInstalledOnlyOnARunningAnchor`), with the expiry anchor read in it; a start recording the window of the chain it took, and which chain it is, its expiry the started anchor's reading of it, in the state and the stored manifest, where the app renews the credential, and the app's word, the start standing, where anchor's status reads none or fails (`TestAStartRecordsTheWindowOfTheChainItTook`), warned of unless a stop came (`TestAStopDuringTheExpirysReadingSaysNothing`); and a restart, as `exit` asks, ending the run before and starting again, a machine kept down left down (`TestARestartLeavesAMachineKeptDown`) |
| `internal/anchorctl` | the argv goldens, the observer's starts, gateway and stream-fallback (`fallback*`) options, and a seed's on a port and on an uplink (`seed-port`, `seed-uplink`) among them, that every flag they use exists, and the output parsers against anchor's current `start`, `status` and `metrics` shapes, the `observer` row with an anchor and with none, as a live anchord printed it; DataNode RPC wrappers and status parsing (`TestDataWrappers`, `TestParseDataStatus`), event streaming and line parsing (`TestWatchEvents`, `TestParseEventLine`), and secret redaction in errors (`TestErrorRedactsSecrets`); and anchor's refusal of a credential, in each of its words, told from a run that failed for another reason, and one not valid yet by the host's clock told apart (`TestACredentialRefusalIsToldFromOtherFailures`); `renew`'s `works until` read as the chain's own expiry, never its `renew by` (`TestParseRenewedReadsTheChainsOwnExpiry`) |
| `internal/libexec` | extraction, idempotence, eight concurrent callers, repair of a truncated set, the supervisor's extraction held to the build's digests -- a binary changed on disk, its size kept, extracted again, and a pair verified once, or extracted by this process, taken on a stat -- and a sweep that keeps the bin directory to the supervisor's own set, the pair and its markers alone in it beside a temporary file a write is still making there, a stale one removed, and to a set or staging directory a newer conflux may be using; on Linux, the pair in sealed memory files, run by their descriptors and unwritable once made, anchorctl taken alone with no anchord made, and only where it starts, each of execve's refusals sending the caller to its next source, and command help (`conflux help <cmd>`) asking that anchorctl rather than a copy on disk; on Windows, help's temporary anchorctl the asking account's as well as SYSTEM's and the Administrators', so it runs for a user who is not elevated |
| `internal/wintun` | on Windows, the library the driver is removed through found in any set under a root's `bin/`, not only this build's, and none in a root with no set, or a set without one |
| `internal/cli` | DataNode flags, `runDataNode` transitions, switch-off confirmation, and redacted status (`datanode_test.go`), security/rate-limit/crypto-gate/DNS-stub flag parsing (`security_test.go`), `pair` flag parsing, exit codes (2, 13, 69, 78), `--raw`/`--ascii` output, and no secret leakage (`pair_test.go`), a pass-through with nothing running makes nothing — no directory, no extraction; one to a socket the user names replacing conflux with an anchorctl that outlasts it, extracted or in memory; a temporary anchorctl run as conflux's child sent the SIGTERM conflux is, and not a SIGINT, which the terminal gives it itself; `help` a command only first and a flag only as a flag, `--h` among the flags; `help` given `help`, `status` or a help flag printing the whole page, the flag passed to no anchorctl, and a leading `--` passed over and to no anchorctl, `help --` the whole page and `help -- up` `up`'s usage; conflux's usage and each verb's on stdout where any word a flag set takes for help asks for it, `--h` among them and `start` and `renew` included, and a mistake — a flag it does not take, an argument too many or too few, a flag it cannot do without — said on stderr with the usage beneath it, exit 2, among them an argument given to `up`, `seed`, `datanode`, `install`, `down`, `reset`, `uninstall`, `serve`, `start`, `renew`, `pair`, `update`, `observe`, `version` or `enrol`, which take flags alone, named on a line of its own above the usage, a dash alone and any word after `--` among them, a flag's spelling included, which `start`, `renew` and `observe` do not take for anchorctl's, and any other word that is no flag's spelling, `---h`, refused by the flag set as bad syntax in `observe`, `proxy`, `start` and `renew` too, which look at their flags first; `--` ending the flags of the verbs with a flag set, `start`, `renew`, `observe` and `proxy` among them, and of `cert`'s commands, `start --`, `renew --` and `observe --` the bare verbs, `proxy --` refused as bare proxy is, a word after it proxy's spec, served where it is one and refused as one where it is not, never a flag, and every word after it a `cert` command's argument, in the order given, `show`'s `-h` and `fingerprint`'s `--bogus` files to read (`TestTwoDashesEndTheFlags`); `cert`, `cert ca` and `cert p12` listing their commands on stdout, exit 0, for each word a flag set takes for help, `help` beside them, and on stderr, exit 2, given none; `renew` with no credential unavailable; a refusal for privilege repeating the command, with the privilege check stubbed so a root runner tests it too; an oversized manifest refused; on Windows, only the supervisor's transient exit asking the SCM for a restart, `Stopped` reported once, and what the service says reaching the event log a line an event, split as anchord's lines are, an empty line no event, and lines written at once from many goroutines each arriving whole; the collision rules — `start`, `renew`, `proxy` and `observe` by shape, a flag's value read as its flag set reads it, so `observe --taint -- -start` is answered as anchorctl's `-start`, and `status` by arity — and that nothing shadows anchorctl unintentionally, the realm-control commands included; proxy's specs and flags in any order, each flag asked of its flag set whether it takes a value, so a value — a device path, a prefix, `--lan-discovery`'s `no`, a collector — is never a spec, and a spec after a switch stays one (`TestProxyTellsItsFlagsFromItsSpecs`); the IPv4 asked once; `--taint` as the enrolment's request before a credential is held, and checked against it after; `enrol` taking the credential's taints, refusing an alpha one granting none, an API or renewal URL every start would refuse, and a `manifest.b64` it cannot read, which it takes for an identity, and refusing before it writes; a subnet list set from the terminal replacing a member's order; the observer kept, replaced or turned off by `up`'s and `proxy`'s flags, an option implying `--observe`; `observe` taking `--taint` and `--api` for the credential it runs under; `--export` pointing the collector and keeping the headers and TLS `conflux.json` holds; where the observer's records go said either way; and switching an anchor to observing refused off a terminal without `--yes`; `--manifest` refused without `--ephemeral`, an ephemeral run taking a handed credential's API and taints and never asking for an IPv4, and an ephemeral proxy needing no root where an ephemeral `up` and observer do; `seed` refusing what it does not serve — a port spec, a subnet, an exit, an IPv4, an interface — as a usage mistake naming the verb that serves it, before anything is written, and a seed with no port that outlives a restart, installed or ephemeral, naming `--port`; the port kept for every seed after, a credential's `listenPort` taken in its place, and an uplink needing none, `--no-port` moving a seed onto one; a seed keeping the IPv4, subnets and exits for `up` and `proxy` with the identity, dropping the proxy specs and saying what it no longer serves, dropping a member's Subnets order and saying one given it since, its report and `status` naming its `--peers` entry and none of what it keeps, observing asking before it stops one, and no seed saying how to reach it; `reset` taking every step `uninstall` takes but the installed conflux, a killed ephemeral run's root among them, asking first and refused off a terminal without `--yes`, asking nothing where no credential is held, and saying what it cannot undo of the credential it deleted — the AnchorID and the expiry, that an alpha credential cannot be revoked, a renewing issuer can refuse its renewal and nothing renews a fixed-term one, the state's expiry where the credential cannot be read, and that an expired one is over — a run whose step failed included; `reset` and `uninstall` refused beside a live ephemeral run, naming the verb typed; their removal of the accounts, and uninstall's of the installed conflux, reaching the machine only through seams `TestMain` replaces; an ephemeral run's lock, given a second name in `run/anchord/`, which the account writes, as anchor's socket lock, still read as a live run or a killed one (`TestEphemeralAtSeesARunWhoseLockHasASecondName`); a configuration written under the machine's lock; a start of the service placing its copy and putting its registration back; `update` taking the newest release, `latest`, whatever build runs it, and asking nothing where what is installed is no dev build — a release run by a dev build, answering `version` whole as this build does as one, so no line after the first is taken for the dev build's, nothing, a file that does not run, which cannot say what it is, and this process as a release — and asking first where it is one, as its `version` says, what this build's own says as one, or as this process is one, and `--dev` the newest dev build, `dev-latest`, asking its own question alone, of an installed dev build too; each question, in one table (`TestAnUpdateAsksFirst`), taking its build only once `y` or `yes`, in any case, is typed at a terminal (a seam, `atTerminal`, standing in for one), any other answer, `n` and the end of input among them, changing nothing, exit 2, and asked only once root is had, each refused for privilege first; and in another (`TestAnUpdateThatAsksIsRefusedOffATerminal`), refused off a terminal, exit 1, before anything is downloaded, stdin left unread, `--dev`'s refusal naming `--yes` and the plain update's naming no way past; `--dev --yes` taking `dev-latest` without asking, off a terminal reading nothing of stdin, and at one, of an installed release and of a dev build; `--yes` without `--dev` a usage mistake, exit 2, before anything is read, so a plain update of a dev build is still asked; and `--check` asking nothing, `--dev --check` naming the dev build, `--yes` beside it no mistake; on Unix, an update that installs conflux where there was none linking it for sudo where the conflux root's PATH finds is not it, its directory left out or another conflux found first, as install.sh does, and keeping the link only where that PATH then finds it through it, so none is left behind another conflux, one made before included, and the other named with the way out that PATH holds now: where the installed file's directory is on it, before the link's or after it, a third conflux behind the other or not, the other removed; where only the link's is, the other removed before the link is made by hand, the `sudo ln -s` line that makes it said; and where neither is, the installed file's full path alone; and leaving a file of the link's name alone, saying so, and, where that PATH finds that file, through the link's directory by any name, that it is to be removed, alone where the installed file's directory is on that PATH too, another conflux between them or not, and otherwise before the link is made the same way, where it finds another conflux first, that one removed where the installed file's directory is on that PATH, and where it finds none, the file removed before the link is made by hand where the link's directory is on that PATH (a link to nothing at that name) and the full path alone where it is not (a file somebody else's); never what that PATH would find once something is removed, nor the `sudo ln -s` line where the link's directory is not on it; and whether a path is the conflux running, or the directory its image is in, asked of what the path names — through a link, in another spelling — not of how it is spelled; the control channel's `status` answering every field docs/control.md names, with the status report when asked; root's `down` keeping the service serving and the machine down, `start` withdrawing it, and a down whose restart failed taken back, but an earlier down kept; `reset` and `uninstall` naming the account a control group they left lives in; the channel's `start` and `down`, a start with nothing configured refused as `not-configured`; `update` restarting a supervisor that serves the channel; and, on Linux and macOS, a member's `status`, `start` and `down` asked over the channel rather than of the root, a `start` printing what root's does and exiting 78 with nothing configured, a member refused exiting 13 and naming the group (a refused `status` printing what it prints with no channel), and a channel not served exiting 69 where no service is installed and 13 where one is; the channel's `install-credential` swapping an alpha credential for a ghost realm's and back, each written with a configuration of its own in TUN mode, the state forgetting the identity before, and each started as its own AnchorID (`TestInstallCredentialSwapsTheIdentity`); safe `export` blocks (including inline PEMs and `insecure: true`), overlay IPv4 CIDRs, and clearing `export` on swap (`TestInstallCredentialAcceptsSafeExportAndCIDR`); rejecting `export.*` local TLS file paths (camelCase, `snake_case`, disabled, whitespace, double-fault path-first), invalid/malformed/duplicate `export` blocks, and `/0` or reserved-overlapping IPv4 prefixes (`TestInstallCredentialRefusesExportFilePathsAndInvalidExport`); and a manifest it refuses answered `refused-manifest`, `refused-taints` or `refused-tree` with a detail, one setting a stream-fallback listener, a `listenPort` below 1024 (1023 among them, 1024 taken, with relay and LAN discovery on), or a field anchor would read under another spelling among them, each naming its field, and a bad IPv4 of the request's `failed`, before the supervisor is asked anything or anything is written (`TestInstallCredentialRefusesWithTypedReasons`); and the configuration it writes marked the app's, status saying `app` or `admin`, and one `enrol` wrote and a credential with no configuration each refused `refused-admin-owned`, the supervisor asked nothing and the machine as it was, while members' `start` and `down` are taken on it (`TestAnAdminsConfigurationIsRefused`); and a Kyber Veil credential refused `refused-tree` unless `appRenewed`, which installs it as the app's to renew, with no API of conflux's, status answering `app-pushed`, and the mark gone with the next credential (`TestAnAppRenewedCredentialIsInstalledAsTheApps`); and `exit` setting `useExit` in the app's configuration, everything else kept, and restarting the anchor, a machine kept down left down, nothing configured `not-configured` and an administrator's `refused-admin-owned`, conflux.json as it was, and a credential with no configuration `not-configured` (`TestExitSetsUseExitAndKeepsTheRest`); an install whose credential could not be written putting back the configuration and state it found, and on a machine with nothing leaving none (`TestAnInstallThatFailsPartwayLeavesWhatItFound`); an administrator's configuration written between the owner check and the write refused under the lock and left as it is (`TestAnAdminsConfigurationWrittenMeanwhileIsNotReplaced`); root's `conflux renew` on an app-renewed credential exiting 69, whatever runs; and root's configuring refusing the app's machine, naming `conflux reset` — `up`, `proxy`, `seed` and `observe` from the configuration they start from, `enrol` with no credential beside it, and a configuration read before the app's not written over it, asked again under the lock (`TestRootsConfiguringRefusesAnAppsMachine`); the channel's `push-renewal` handing the running anchor the pushed chain and asking the supervisor nothing, then writing the chain, its expiry and the issuer's bootstrap list into the stored manifest, the identity as it was, and the new window into the state, the failure recorded before cleared; an observer refusing what the anchor took written and answered `failed`; a marker left by an anchor gone, and nothing running, writing it and starting the anchor, the state's window left to the start; root's status naming a renewal written for the next start; and a machine kept down left down, nothing waited for (`TestAPushedRenewalIsInstalledHot`); a renewal expiring before the chain anchor last took `refused-chain`, running or not, the same one again taken, and one expiring before a chain written for a machine kept down taken (`TestAnEarlierRenewalIsRefused`); a push meeting another under way, while its start comes up, answered `refused-busy` at once, the machine as it was, and one read as the supervisor stops writing nothing (`TestPushesAreTakenOneAtATime`); the window recorded as anchor reads the chain's expiry hot, from `anchorctl renew`, over a `notAfter` stated far past it, and one stating less than its chain holds taken when pushed again (`TestTheExpiryIsAnchorsReadingOfTheChain`); a push the running anchor took whose manifest cannot then be written recording the state's window first and saying anchor took it (`TestATakenPushThatCannotBeWrittenSaysSo`); root's status naming a pushed renewal only while it waits for a start, never one anchor took or conflux's own, told by the chain the state records where it records one, and never one expiring before the window (`TestOnlyAWaitingPushedRenewalIsNamed`); a retry of the same chain never moving the expiry back, kept down, taken or not, and the chain anchor took held to its reading whatever a retry states, and an older chain a failed write left in the manifest refused rather than installed again (`TestARetryNeverMovesTheExpiryBack`); the chain before one the running anchor took, where the state's window could not be written, refused rather than installed again (`TestAnOlderChainIsRefusedWhereTheStateWasNotWritten`); the chain anchor took told from the manifest's word by the state's record of it, a retry and an honest renewal taken where a start could not write anchor's reading into the manifest (`TestTheChainAnchorTookIsToldFromTheManifestsWord`); the wait for a start's writes bounded, a start answering once the bound has passed whoever holds the root's lock, the app's credential or conflux's, and ending, `failed`, at the supervisor's stop (`TestTheWaitForAStartsWritesIsBounded`); a cold push, `start`, `exit` and `install-credential`, for a credential the app renews or conflux does, answering once the start has recorded anchor's reading, under the root's lock (`TestTheChannelAnswersAsTheStartLeftIt`); a push refused `not-configured` with nothing configured, `refused-not-app-renewed` for a credential conflux renews, whatever the renewal, and `refused-admin-owned` on an administrator's configuration or a credential with none, each asking the anchor and the supervisor nothing and leaving the machine as it was (`TestAPushIsRefusedForAConfluxRenewedCredential`); and `refused-chain`, saying why, for a renewal that is not the route's answer, before anything is asked, and for a chain the running anchor refuses, for another AnchorID, place in the tree or taints, before anything is written, an anchor that could not be asked `failed` and nothing written; with nothing running, a chain anchor refuses the start on taken back, the credential put back, the state as it was, and the anchor started again, one written since by another left alone, and one whose start was refused for anything else, or not up in time, a refusal from an earlier start on record, kept and `failed` (`TestAPushForAnotherIdentityIsRefused`) |
| `internal/control` | the request parser holding a request to one JSON object of at most 64 KiB naming one of its operations with its own fields alone, each of the type it takes, `exit` refused without `on` and `push-renewal` without a `renewal` object, every operation handed to its handler (`TestEachOperationReachesItsHandler`), its reason the same for a request with several faults every time, and fuzzed; the endpoint per platform and none on the BSDs, where nothing listens or dials; a member admitted and a stranger refused by the kernel's credentials, root on its uid alone and a member by its primary group as well as its listed ones; a client that will not ask a socket root does not serve, and on Windows asks only the pipe the service's own process serves, and the Administrators own; a client still sending holding up no stop, a handler that panics answering `failed`, and four requests acted on at once, every one answered, with a plain status answered beside them; the socket's mode and group, a group the socket cannot be given refused; the pipe's DACL on Windows, the group given no right to change it; only `status`, `start`, `down`, `install-credential`, `exit`, `push-renewal` and `peers` served (`TestOnlySevenOperationsAreServed`), a request written with its operation's fields alone, `exit`'s `on` always (`TestARequestIsWrittenWithItsOperationsFieldsAlone`); and a request's credential printed by none of its verbs, one meant for another type included |
| `internal/account` | the account's name per platform and the commands that make and remove it, a group of its name adopted only where it lets nobody in; the control group's name and commands per platform, a group wherever the channel is served and none where it is not, and one that is some account's primary group left by `reset` and `uninstall` |
| `internal/service` | the systemd unit, its `ExecStart=` quoted against splitting and expansion, naming no user and no group, and its protections, with no `ProtectClock` and no device policy; the unit's four drop-in directories in `/etc` and `/run` removed, `system.control`'s included; systemd's `Remove` saying a file it could not remove even with the unit file gone, where systemctl's refusals are forgiven, and FreeBSD's and OpenBSD's an `rc.conf` or `rc.conf.local` line left, refused or not, where `sysrc`'s and `rcctl`'s answers are forgiven once it is gone, each keeping its rc script while the line is left, so a second remove can ask again, and taking `rcctl get`'s exit 2, a service with no script, for no answer, where `rcctl disable`'s own result stands; the launchd plist carrying any path and naming no log file; the rc scripts the BSDs get, FreeBSD's sending the output to syslog after `syslogd`, OpenBSD's naming no `daemon_class` and its login class `conflux` with the open-files limit raised, rendered and parsed by `sh`, and a path they could not match refused; the copy the service runs |
| `internal/paths` | the machine's root an absolute path to a `.conflux`, with every file and directory conflux keeps inside it; `UseRoot` moving it and putting it back; on Unix, a root another account owns refused before anything is changed, a symlinked one followed only to its owner's directory, and our own narrowed to `0700`; on Windows, the root made Administrators', a DACL somebody widened since taken back, beside what anchord's own account wrote in the directories it writes (`anchor\`, `data\`, and `run\anchord\`), but not beside another account's file in `anchor.root\` or `data.root\`, and files restricted to them trusted, and the root and the installed conflux in the known folders whatever `%ProgramData%` and `%ProgramFiles%` say; an ephemeral root never inside the machine's, and always somewhere a reboot empties: root's under the system's runtime directory, a user's under their runtime directory on every Unix that names one, or else their temporary directory, each platform's answer held on any host, a Unix's a Unix path on Windows too |
| `internal/flock` | a held lock reported as held, not waited for; asked after by `Held` and `HeldUntrusted` alike, held while somebody holds it, free once they let go, and nobody's when it is not there, which asking does not make; asked after without trusting the file, a symlink and a FIFO refused; and on Unix a lock with a second name, which a hard link to root's would be, refused only where it is asked after in a directory anchord's account writes (`HeldUntrusted`, the socket's lock), by either name, while one asked for by its own name (`Held`) is answered whatever its links |
| `internal/ui` | a prompt asked again reading the next line of the same input, not one its first read buffered away; non-EOF read errors surfaced even after partial input; `[y/N]` taking only an explicit yes -- y or yes, in any case -- and Enter alone, end of input and any other word as a no; `AskSecret` preserving spaces, restoring echo, and unblocking promptly on context cancellation; the last hour of a credential in minutes |
| `internal/anchorrelease` | fetching pinned, garbled anchor binaries from public `veil-net/anchor-public-releases` (token optional), verifying `manifest.json` against the release document's SHA-256 and each binary against the manifest's size and SHA-256, ignoring companion assets (`proto.tar.gz`), refusing `anchoradmin*`, unfinished assets, bad repos, plain HTTP and oversize responses |
| `internal/pki` | key generation, PKCS#8 and PBES2 encryption/decryption, X.509 issuance, CRLs, chain verification, `show` goldens, fingerprints, `cert ca` lifecycle and locking, PKCS#12 PBES2/PBMAC1 profile, `tlsprobe`, and the module-wide FIPS 140-3 source scan (`approved_test.go`) |
| `internal/update` | looking up `latest` and `dev-latest` releases, enforcing `maxRelease+1`, checking asset digests and sizes, atomic replacement, refusing plain HTTP, substituted same-length bytes, and truncated downloads |
| `internal/version` | `Version` matches the `VERSION` file's `MAJOR.MINOR.PATCH` string (`TestVersionMatchesFile`), and `fipsLine` formats the FIPS 140-3 status row (`TestFIPSLine`) |

No test reaches the machine's `.conflux`. `anchorctl`, `cli`, `config`, `daemon`, `libexec`
and `service` each have a `TestMain` that hands the run to `pathstest.Main` (`cli`'s once its
stand-ins are set, `daemon`'s when the binary is not running as one of its own), which roots
conflux in a temporary directory of the run's own through `paths.UseRoot`, a function for tests
alone that nothing in conflux calls and no flag or environment variable reaches. A test that
wants a root of its own takes one from `pathstest.Root`, made as `EnsureAll` makes the
machine's and put back when the test ends, or through `paths.UseRoot` directly where it wants
one `EnsureAll` has not made, or a shorter one for a socket's sake.

## The tests worth knowing about

**`anchor.TestPairIsRealExecutables`** parses each embedded binary's ELF, Mach-O or PE
header and checks the machine field against `GOARCH`. It exists because a wrong file in
`anchor/bin` — a truncated copy, one named for the wrong architecture, a CRLF-mangled
one — builds and links perfectly and fails at exec on somebody else's machine.

It skips when `anchor/bin` holds the placeholders `make anchor-bins FETCH=0` writes,
through `anchortest.Require` as the rest do: it is in the external
package `anchor_test`, since `anchortest` imports `anchor`. `anchor.Supported` is a size check
because of those placeholders, so a placeholder build reports that it carries no anchor
binaries rather than pretending.

A skip is green, so the job that fetches the real binaries asserts that none of the
tests needing them skipped: a job that provides the binaries and then reports "no
anchor pair" has lost them, and saying so is the difference between a gate and a
decoration. On Linux and macOS CI runs unprivileged with symlinks available, so any
`--- SKIP` fails the leg once real anchor binaries are present (locally, individual tests
may still skip under root or group-0 accounts, when symlinks are unavailable, or when a
directory cannot be made read-only); on Windows, where Unix-only tests skip for the
platform, the gate looks for `"no anchor pair"` rather than a list of names a new test
would be missing from. A test that never runs is green too, so every job that tests also
holds the tests that ran, by name, to the ones the source declares for its platform
(`scripts/tests-ran.sh`): every top-level `func TestXxx(t *testing.T)` in the test files
`go list` says each package's tests are built from there, benchmarks aside. On Linux and
macOS each must have passed, and on Windows passed or skipped for the platform. A package whose tests stop running, a `TestMain` that
returns before `m.Run` among them, fails the job rather than passing it with none, which is
why the list is the source's: `go test -list` asks the same test binary, and that `TestMain`
hides its tests from it too. A test file a build constraint leaves out of a platform is not
expected there; `make cross` is what compiles it.

**The argv goldens**, in `internal/anchorctl/testdata/argv/`, hold one file per
scenario, one argument per line. Argv construction is where a wrapper's bugs live and
it is invisible in a review diff — anchor's flag is `-serve-subnets`, plural — so a
change to what conflux passes anchorctl shows up as a reviewable text diff instead.
`make golden` rewrites them after an intended change, and `TestArgvGoldens` fails on
any other.

Paired with them is `TestEveryFlagWeUseExists`, which runs the **embedded** anchorctl,
scrapes each command's `-h`, and fails if conflux's argv names a flag that no longer
exists — every flag conflux can pass, including the ones it passes only when set. Go's flag
package refuses an unknown flag rather than ignoring it, so that would otherwise be a
daemon that will not start — discovered after the binaries were dropped into
`anchor/bin` and shipped.

**`pki.TestOnlyApprovedCryptographyIsUsed`** reads every non-test Go file for the
cryptography `fips140=only` does not refuse as it happens: anything from golang.org/x/crypto,
which the module never sees; an AES block alone, which is AES-ECB; AES-CBC outside
`internal/pki/pbes2.go`; and the rest of the list in
[security.md](security.md#fips-140-3-and-cmvp). Each rule's control is a file planted to
break it. **`pki.TestPBES2KnownAnswer`** holds an encrypted key's exact bytes under a fixed
salt and IV, which OpenSSL 3.5 opens to the same key; **`pki.TestPBMAC1KnownAnswer`** holds a
PKCS#12 MAC to the digest Python's hashlib computes independently, and its parameters to RFC
9579's encoding; and **`pki.TestShowGoldens`** holds what
`cert show` prints of committed certificates, a request, a list and a public key, in
`internal/pki/testdata/show/`. They are public material alone; the keys that made them were
thrown away. `make golden` rewrites them with the argv goldens after an intended change.
**`cli.TestAManagedCAEndToEnd`** is the toolkit whole: a managed CA with an ML-DSA-87 root and
an ML-DSA-65 issuing CA issues a server certificate, a FIPS 140-3 mode client reaches it over a
hybrid group with its authentication pqc throughout, and once revoked `verify` fails it against
the CA's own lists; an ECDSA leaf from the same CA is classical.

**`enrol.TestWithRenewalIsLossless`** renews a manifest and compares every field.
Four are meant to change — `chain`, `notAfter`, `issuedAt` and `bootstrap`, which the
issuer's answer refreshes — and every other must not, `taints` above all. The document
carries fields conflux never reads — `genesis`, which anchor does, and `realm`, which
anchor carries — beside `renewalAuth`, which only conflux reads and a renewal must keep,
and `taints`, which the chain commits to. Round-tripping through a struct with only the
known fields would delete them on the first renewal, and the anchor would come back
after the next reboot unable to start — days later, with nothing pointing at the
renewal that caused it.

## Testing the boot service

The part that matters most is the hardest to check: that a machine which was up before
is up again afterwards with nothing typed. A container that boots systemd is the way,
and restarting it is the reboot.

`test/systemd/Dockerfile` builds a Debian 13 image running `systemd` as PID 1; `make image`
(run automatically by `make integration`, `make uplink-test`, and `make service-test`) builds
`dist/conflux-linux-amd64` and copies `conflux` into `test/systemd/` for you:

```console
$ make anchor-bins && make integration   # the whole integration suite
$ make uplink-test                       # two --network none nodes over a PTY uplink
$ make service-test                      # or just the unit
```

By hand, which is what those run:

```console
$ make anchor-bins && make image
$ docker run -d --name cfx-a --privileged --cgroupns=host \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw --device /dev/net/tun conflux-systemd-test
$ docker exec cfx-a conflux up --taint mynet --ipv4 10.128.0.1/24
$ docker restart cfx-a && sleep 25
$ docker exec cfx-a conflux status      # same AnchorID, nothing typed
```

A second container joining with the same taint gives a real two-node reachability
test. The suite polls every second for up to two minutes and prints how long it took —
around five seconds on the Docker bridge — and `conflux peers` lists the peer, which
it does only once the taints have been compared and data may flow.

Before B joins, A is held to its credential. The credential must grant the run's taint;
an `up --taint` naming another is refused, naming `conflux reset`, with the identity
and the credential left as they were; and `conflux renew` against the live API must
install a fresh chain hot with the identity and the taint unchanged — the running anchor
refuses a chain granting any other set, so a hot install that succeeds is the proof the
renewal restated it. On A, `conflux pair` is also checked read-only in default half-block,
`--ascii`, and `--raw` forms against A's actual API and taint, with no secret fields emitted.
Once B is up, the realm's control is shown to pass through:
`conflux blocks` prints anchorctl's table, and `conflux telemetry -from` B's AnchorID is
refused for want of the capability, since an alpha credential grants none. Once both are
connected, `conflux` also smokes all pass-through commands (`nodes`, `peers`, `routes`,
`config`, `policy-rules`, `rate-limits`, `residency`, `canary`, `active-defense`,
`crypto-gate`, `dns`, `data`, `data-acl`, `data-freeze`, `quarantines`, `jits`, `refusals`,
`host-defense` with a live canary add/list/remove, `timeout 2 conflux events`, and
`anchorctl status`) and checks that `stop`/`restart` exit 2 naming `down`/`start`. After
A's `SIGKILL` recovery, the suite exercises all five host active-defense bindings on A
(`canary` blackhole, `canary` banner, `tarpit` trickle/window, `mirage` banner rotation, and
`redirect` to a TCP echo honeypot on B at its overlay IPv6 address, not its IPv4 alias), checks `conflux host-defense -watch`
records events for all five IDs, removes them, and verifies the listener refuses connections.
On B before `down`/`start`, the suite checks `--serve-exit --use-exit` mutual exclusion,
configures `--interface cfxtun0 --low-latency --outbound-only --crypto-gate-* --rate-limit-*
--dns-listen 127.0.0.1:5353 --cred-renewal-lead 15m`, asserts status and the bound UDP DNS
stub listener, probes the DNS stub via `test/e2e-probe.py` (matching TXID, `QR=1`, `RCODE=5`,
and silent drop of malformed packets), verifies `--outbound-only` blocks unsolicited inbound
TCP while allowing outbound TCP, disables those flags, and checks inbound recovery and a closed
DNS stub as the live control.

A reboot proves a machine comes back; the suite also kills `anchord` on a running one,
with `SIGKILL` so nothing is said on the way out, and requires the supervisor to bring
it back — a new process, the readiness marker rewritten, the same identity, and the
peer reachable again at its IPv6 address — without a reboot or anything typed.

Every anchord in it is conflux's own account with `CAP_NET_ADMIN` alone — read from
`/proc` after `up`, after the reboot and after the kill, and from `status` — so the realm,
the overlay, the pings and the reboot are all proved of an anchord that is not root. The
image sets `/dev/net/tun` to `0666` at every boot through `tmpfiles.d`, as a stock host's
udev leaves it, so this holds whatever the runner's own device is.

All of that is `make integration`. `make service-test` is the unit on its own, and enrols
once, for the observer: `install` registers it and starts it with nothing to run, serving the
control channel on a socket that is root's, `conflux-control`'s and `0660`, in a directory
only root writes; a member of `conflux-control` is answered through it as root is by itself
(`status` and a `start` with nothing configured exit 78, `down` keeps the unit active and the
machine down) and an account outside the group exits 13, its `status` naming `sudo` and its
`start` the group; the unit runs the
root-only copy in `/var/lib/.conflux` rather than the file conflux was run from, and
`uninstall` leaves no unit file, no `wants` link, no drop-in (`systemctl set-property`'s
included), no `/var/lib/.conflux`, no `conflux` account, no `conflux-control` group and no
`/usr/local/bin/conflux`.
Both build the image first, and CI runs the same command a developer does.

In between, it takes every branch of what `anchord` runs as, under the real unit. Until the
observer's legs its configuration names an API that a `silent.socket` in the container accepts
and never answers, so `anchord` stays up while the enrolment waits. The observer runs only under
a credential, so its legs run under one anonymous alpha credential, enrolled by the first of
them at `$VEILNET_API` in a random taint, and are held to it: `manifest.b64`'s SHA-256 and the
AnchorID `state.json` records are still the first leg's after the export leg, after the legs
beside an anchor, and before `uninstall`. Each leg reads anchord's uid, capabilities,
`no_new_privs` and groups from `/proc` and the reason from `status`:

| leg | anchord |
|---|---|
| the unit | `UMask=0077`, `PrivateTmp`, `ProtectHome=read-only`, `ProtectHostname`, `ProtectControlGroups`, `LockPersonality`, `RestrictRealtime`, `RestrictSUIDSGID`, `SystemCallArchitectures=native`, `NoNewPrivileges=no`, `ProtectSystem=no`, `ProtectKernelTunables=no`, `ProtectKernelModules=no`, `ProtectKernelLogs=no` as systemd reads them, and no `ProtectClock` or device policy, which would close `/dev/net/tun` and an uplink's line to anchord; a second `conflux serve --foreground` while active is refused |
| userspace, and again after a restart | the account, no capabilities (`CAP_NET_ADMIN` where the host's `rmem_max`/`wmem_max` are low), `no_new_privs`; the root and `run/` `710 root conflux`, its own `0700`, the token root's |
| port 443, port 4444 with `lowLatency`, `dnsListen` port 53, `fallbackListen` port 443 | the account with `CAP_NET_BIND_SERVICE` for each privileged port; no extra capability for port 4444 with `lowLatency` |
| an uplink device of `dialout`'s, then one of root's | the account in `dialout`; then root, naming the device |
| a TUN, `/dev/net/tun` opened up | the account with `CAP_NET_ADMIN` alone |
| a TUN, `/dev/net/tun` root's | root, in `anchor.root/`, which got the account's file and not its symlink or hard link to a file of root's |
| stand-ins for firewalld and for legacy iptables | root, naming each |
| a stand-in for iptables on nf_tables, no nft | the account with `CAP_NET_ADMIN` alone |
| back to userspace | the account, starting from root's state, as its own |
| DataNode silent legs (userspace `s3Listen` 444, userspace `overlay:9000`, `tun: true`, dummy shard) | `CAP_NET_BIND_SERVICE` for port 444, no extra capability for `overlay:9000`, `CAP_NET_ADMIN` for `tun: true`; `tidyRoot` preserves `/var/lib/.conflux/data/shards/aa/test.shard` and non-tty `conflux reset` warns about it |
| observing alone, enrolling its credential | the account with `CAP_NET_RAW` alone, `no_new_privs`; status shows the capture (`af_packet`) and the records kept here, the inventory a connection to port 443, and `manifest.b64` holds the credential |
| observing alone, exporting | the same (`CAP_NET_RAW` alone, `no_new_privs`); status reports the configured collector endpoint, local inventory still captures port 443, and OTLP delivery stays suppressed without `CapDiscovery` on an alpha credential |
| observing beside a userspace and a TUN anchor | `CAP_NET_RAW` added to what each mode has, under the same credential; non-tty `conflux observe` while on TUN exits 2 |
| observing with `loopback` and `hideNames`, and control-channel JSON refusals | `CAP_NET_RAW` alone and `af_packet`; unknown op (`refused-unknown`), invalid JSON (`refused-malformed`), and `exit`, `push-renewal`, and `install-credential` on admin config (`refused-admin-owned`) |
| `start` over a unit changed by hand | the unit replaced by this conflux's |
| a start by systemd over a unit changed by hand and a drop-in | the unit put back and the drop-in directory removed, by the supervisor itself |
| a running unit whose file was deleted, then `uninstall` | no `conflux serve` left running, and no `wants` link |
| an account named `conflux` that conflux did not make | root, saying so; `uninstall` leaves the account |

Before any of that, `test/service.sh` starts the unit once in a second container, one that is
not `--privileged`: it is given what Docker gives any container and, over that,
`CAP_NET_ADMIN` and `/dev/net/tun`, which a TUN takes, the cgroup mount the first has too, and
`/run`, since a systemd without `CAP_SYS_ADMIN` mounts nothing of its own. Every other
container that boots systemd in the two suites is `--privileged`, with every capability, and
a unit systemd can start only with one of them starts there all the same: from systemd 255
on, a unit that names a user, root included, beside a system-call filter is one
([service.md](service.md)), and without `CAP_SYS_ADMIN` its start ends `217/USER` before
conflux runs. So in the second container the script checks that systemd holds no
`CAP_SYS_ADMIN`, registers the unit and starts it with nothing configured, and requires
conflux's own answer: the unit active, serving the control channel's socket. Nothing enrols
there.

`test/service-host.sh` is the same lifecycle against launchd and the SCM, on the machine
itself, which is why only a CI runner that is thrown away afterwards runs it: `install`
registers the service and starts it with nothing to run, serving the control channel — on
macOS a socket that is root's, `conflux-control`'s and `0660`, on Windows the pipe, with the
`Conflux Control` group made — and on Windows with the three restarts and recovery that
covers a service stopping with an error, a SID of its own and the DACL conflux sets;
`status` exits 78 and says the service is
running, `down` succeeds on it and leaves it running, restarted as another process that is still the
one running six seconds later (past launchd's throttle), and on macOS the first launchd spawned, a userspace configuration started
by `start` runs `anchord` as `_conflux` or `LOCAL SERVICE` and gets as far
as enrolling, which it does only once `anchord` has answered on the socket it made as that
account — read in the system's log, the unified log or the Application event log — observing
alone comes up under one anonymous alpha credential enrolled at `$VEILNET_API` in a random
taint, capturing as that account, and `uninstall` leaves no plist, no entry in launchd's
disabled database, no `_conflux` account, no SCM service, no event source and no directory.
It runs conflux from where the installer puts it — `/usr/local/bin`, or `%ProgramFiles%\conflux`
on the machine's `Path` — so that `uninstall` is seen to take that too, on Windows once the
running program has exited.

`test/service-bsd.sh` is the same against `rc.subr`, in a FreeBSD and an OpenBSD VM: install,
a userspace `anchord` running as `conflux` or `_conflux` (the record, and the process
itself), port 80 and a TUN keeping it root with their reasons, and `uninstall` leaving no
script, no `rc.conf` line, no directory, no account and no `/usr/local/bin/conflux`. Before
the service, `install.sh` installs the published release as root with curl and wget set aside
— `latest`, or the one `CONFLUX_VERSION` names, which CI sets to `dev-latest` with the
`anchor-dev` PR label or for a hand-run with `channel=dev-latest` — so the base system's own `fetch` or `ftp` downloads it and its own tool
checks the digest; `conflux` must then resolve to `/usr/local/bin/conflux`, and a second run
must find the release already there. The first run is asked again, twenty tries at most and
fifteen seconds apart, while it says it could not download the release: a dev build
deletes `dev-latest` and publishes it again, and for half a minute there is no whole release
to install. The build under test is copied over it for the service.

### Local network discovery, the bootstrap list, and `conflux enrol`

Two containers on one Docker bridge are on the same link, which is the one thing no Go
test in this tree can arrange: a real kernel, real multicast, a real answer. The run makes a
bridge of its own, `cfx-it`, and removes it with its containers, so no other run's nodes are on
that link to be found and carry A and B anywhere else. anchor
probes the link only until its first connection, though, and the live realm answers
within a second — so A and B are started with `--peers 192.0.2.1:4700`, an RFC 5737
documentation address that never answers, in place of the realm's own list. The only way
they can meet is then discovery on the bridge: their reachability proves it, and
`make integration` asserts `anchor_lan_peers_found_total` is **non-zero** on one of them
— non-zero rather than present, because the assertion is that the probe found a peer,
and a check for the name alone would pass on whatever else writes it. Reachability is waited for in both directions, since each learns the other's
IPv4 from a signed advertisement and the two need not arrive together.

The third node takes the other paths, and with the seed (E), the isolated stream-fallback node
(`cfx-fb`), and the ephemeral node (D) it is why the suite enrols seven times:

- **It is enrolled from a live alpha manifest** — fetched on the host with
  `POST /ghosts/alpha` carrying `{"taints": ["$TAINT"]}`, and handed to
  `conflux enrol --manifest -` on stdin. Its credential must grant the run's taint;
  `up --taint "$TAINT"`, restating it, is accepted; and `up` must start from the
  manifest without enrolling again. That is the path a commissioned machine takes, and otherwise
  it would only ever see hand-written fixtures.
- **It reaches the realm through the manifest's own bootstrap list.** It names no
  `--peers` and runs `--lan-discovery no`, and A and B reach no realm node themselves,
  so a connection can only have come from the list the issuer shipped.
- **Its discovery counter stays at zero** on the link where A and B found each other,
  which proves `--lan-discovery no` reached anchor rather than being accepted by conflux
  and dropped.

A fourth node, E, **seeds** ([modes.md](modes.md#seed--conflux-seed)). It is booted with no
`/dev/net/tun` — `--privileged` gives a container the host's, so it is removed once the node is
up, and its absence checked — and runs `conflux seed --port 4711 --peers 192.0.2.1:4700 --lan-discovery yes`,
so the members it knows are the ones it finds on the link, A and B. It must print its entry,
`--peers <E>@HOST:4711` with its own AnchorID; `status` must say `seed — userspace`; and its
anchord must be `conflux` with `no_new_privs`, as a proxy's is. C, its discovery still off, is
then pointed at E with `up --peers <E>@<E's address>:4711`, which overrides the manifest's
list, and must reach A at `10.128.0.1`, its discovery counter still 0. C still holds the live
realm nodes it met before, and A and B reach them only through E: C bootstraps from the seed, by the
entry it printed, and finds another member through it.

While E runs with TLS stream fallback (`:8443`) and a co-located DataNode (`--data-dir /var/lib/cfx-data-ext`,
`--s3-listen 127.0.0.1:19000`), the suite drives live DataNode, S3, and fallback checks using
`test/e2e-probe.py` (pure Python 3 stdlib, copied into each integration container by `test/integration.sh`):

- **Local DataNode CRUD and SigV4 S3:** `conflux data` creates bucket `ci-crud`, puts/lists/gets/deletes
  `k1`, and `e2e-probe.py s3-test` checks unsigned `403`, then signed AWS SigV4 `PUT` bucket,
  `PUT` object, `GET` exact match, `list-type=2`, `DELETE` (`204`), and post-delete `404`.
- **Local erasure coding, gated cross-node replication, and IPv6 S3:** E and A pass explicit
  `--data-shards 1 --data-parity-shards 1` (producing local `mode=erasure(1+1, stored=2)`). A
  co-locates a local DataNode with `--s3-listen [<A6>]:19001` (TUN mode binds the overlay IPv6
  address directly); E puts a 96 KiB object (`> 64 KiB` inline threshold) into `ci-raid`
  (`mode=erasure(1+1, stored=2)`), reads it back locally with matching SHA-256, and A reports
  `not found` because public alpha credentials lack `CapDataNode`. A creates `ci-a-s3/s3-peer.txt`
  locally and B performs an IPv6 SigV4 `s3-get` (`403` unsigned, `200` signed) against A's
  `[<A6>]:19001` listener.
- **Stream-fallback failover (TLS and HTTPS):** `cfx-fb` boots on an `--internal` Docker network
  (`cfx-it-fb`) with zero UDP path, reaching E's `:8443` listener solely through a `socat` TCP
  relay (`cfx-fb-gw`). `cfx-fb` must ping A (`10.128.0.1`) over `tls://` and then over `https://.../fb`.
- **External `--data-dir` survives `reset`:** E is then reset and removed before D's leg.

Before C is reset, it also exercises live reverse-proxy and userspace-gateway forwarding:

- **Proxy TCP/UDP, `;allow-taint=`, and `;proxy-v2`:** C proxies `18081` (allowed taint + `proxy-v2`
  to a server asserting the 12-byte signature, `0x21`, family, and TLV payload), `18082` (denied
  taint), and `18083/udp` (UDP echo); A proves `18081` and `18083/udp` succeed while `18082` fails.
- **Userspace `--subnet` / `--gateway` forwarding:** `cfx-lan` runs a TCP echo on an `--internal`
  network (`cfx-it-lan`) attached to C; A fails to reach it directly, then succeeds once C enables
  `conflux proxy --gateway --serve-exit --subnet <if>@<taint>`.

C is then **reset**. `conflux reset --yes` must name C's AnchorID and say its credential is
`still valid` at its issuer, and leave no unit or `wants` link, no `/var/lib/.conflux`, no
`conflux` account, no process named anchord — by name, since a survivor's executable would
read as deleted — and no interface; `/usr/local/bin/conflux` must still be there
and run `version`, `status` must exit 78, with nothing configured, and a second `reset`, with
nothing left to ask about, must exit 0.

A last node, D, runs **ephemeral** ([ephemeral.md](ephemeral.md)), and enrols twice more:

- `up --ephemeral`, enrolled in memory, must be reached by A over the overlay, with no
  `/var/lib/.conflux`, no unit, no manifest, configuration or state anywhere in its root, and
  no file of the pair anywhere on the machine: its anchord runs from memory, as
  `conflux-ephemeral` with `CAP_NET_ADMIN` alone. SIGTERM must leave no anchord, no root and no interface, and the
  account, which is kept.
- `proxy --ephemeral --manifest -`, from an alpha manifest piped in, is killed with SIGKILL,
  and its anchord must go with it: the parent-death signal it was started with. Started again
  on the same credential, the run clears what the killed one left and comes up.
- While that run is live, `uninstall --yes` is refused, exit 2, saying an ephemeral anchor is
  running, and leaves the run, its anchord, its root, the `conflux-ephemeral` account and
  conflux itself as they were. Once the run is stopped with SIGINT, `uninstall --yes` removes
  the account.

Note what discovery cannot do, and anchor's own `docs/discovery.md` is the reference:
the probe is sealed under the realm's **root public key**, which a node only holds after
it has enrolled. So it never replaces enrolment — it decides who is worth dialling,
never who is let in. Loopback is not probed, so two anchors on one machine still need
`--peers`.

## Testing the published image

```console
$ make anchor-bins && make container-test
```

`container/Dockerfile` is the image [container.md](container.md) describes, built here from
`dist/` as `image.yml` builds it from a release's assets. `test/container.sh` holds it to
five things against the live API, each run in a random taint of its own: the image's
`conflux version` is the one `dist/` holds; `proxy --ephemeral` comes up as `nobody` with
every capability dropped and a read-only root, and serves both TCP (with `allow-taint` and
`proxy-v2`) and UDP specs; `seed --ephemeral --port 4712` and `datanode --ephemeral --data-zone ci`
come up the same way; and `up --ephemeral` comes up with `CAP_NET_ADMIN` and `/dev/net/tun` alone
and its interface exists in the container.
Each is then stopped as Docker stops a container, and must exit 0, with anchord saying it shut
down, the run saying nothing of it remains, and no warning from conflux anywhere in its log. `CONTAINER_ARGS` is added to every `docker run`, for a host that needs something of
its own there, such as a TLS-inspecting proxy's CA.

## What CI runs, and on what

**The tests run with the FIPS 140-3 module refusing what it does not approve**:
`GODEBUG=fips140=only`, set on the test binaries alone through `go test -exec`, in `make test`,
`make race` and every CI job that tests. A non-approved algorithm, or an approved one used
outside its approved parameters, is then an error or a panic rather than a passing test. Every
build CI makes is against the module, as a release is ([build.md](build.md#fips-140-3)), and
`make buildcheck`, which `linux` and every `platforms` leg run on their own `make build`, checks
that the binary that ships carries its pair's own digests, passes the module's integrity check,
and refuses to run with the mode switched off.

CI verifies that the code builds and runs. The utility checks — `gofmt`, `staticcheck`,
`go mod tidy`, the docs links, which `make all` runs, and `govulncheck`, `actionlint` and
`shellcheck`, which it does not since they need the network or tools of their own — run
on a developer's machine before a push, and not in CI.

Every job fetches the **pinned, garbled** release build from public
`veil-net/anchor-public-releases` for the channel it runs against — `latest` for a pull
request by default, `dev-latest` when the pull request carries the `anchor-dev` label or
a hand-run passes `channel=dev-latest` — and verifies every digest, with no anchor
checkout and no repository secret. CI passes `${{ github.token }}` to avoid shared-IP
API rate limits — see [build.md](build.md).

| job | machine | what it runs |
|---|---|---|
| `linux` | veilnet-dev | the whole suite under `-race` and `fips140=only` with the real binaries, nothing skipped and every test the source declares for Linux passing; a minute of fuzzing of the control channel's request parser (`FuzzControlRequest`), which reads what a group member sends as root; `make cross`; `make buildcheck`: the digests `make build` stamps are the pair's own, and the built conflux runs in FIPS 140-3 mode, its integrity check passing, and refuses to run with the mode off; an offline smoke across all 14 `conflux cert` subcommands (`genkey --encrypt`, `req`, `selfsign`, `sign`, `verify --require-pq`, `show`, `convert`, `match`, `fingerprint`, `crl`, `ca`, `p12`, and `serve --once` + `probe` on loopback), offline `conflux pair` help/usage/stray-arg/mutex checks, and offline `conflux update --yes` refusal (exit 2); live GitHub `conflux update --check` (and `--dev --check` only when `CONFLUX_VERSION=dev-latest`); `conflux cert probe` handshaking, in that mode, with every host conflux reaches (`api.veilnet.com.au`, GitHub's API, web and asset hosts, `wintun.net`) |
| `integration` | GitHub Ubuntu | `test/preflight.sh`, then `make -j4 -O service-test integration container-test uplink-test` — `dist` with the size gate for every target, once, then the boot service, the integration suite (discovery, DataNode/S3 SigV4, local erasure coding, TLS/HTTPS stream fallback, host-defense decoys, proxy ACL/PROXY v2/UDP, userspace gateway forwarding, DNS stub/`--outbound-only`, seed, reset, and ephemeral), the published image, and two `--network none` nodes over a shared PTY uplink with drop/reopen, against `$VEILNET_API` (`https://api.veilnet.com.au`) side by side |
| `bsd` | FreeBSD 15.1 and OpenBSD 8.0, each a VM on GitHub Ubuntu | `install.sh` against the published release of the channel being tested (`latest` for a pull request, `dev-latest` with the `anchor-dev` label or when dispatched with `channel=dev-latest`), with the base system's own download and digest tools, run twice, the first run asked again while it says it could not download the release; then `test/service-bsd.sh` against `rc.subr`, with that platform's own pair; FreeBSD's conflux in FIPS 140-3 mode, its integrity check verified and exit 70 with the mode off (`scripts/fips-check.sh`, the half of `make buildcheck` that needs no Go, which the VM has none of), making and verifying an ML-DSA certificate; OpenBSD's without the module, its `conflux cert` refusing with 70 |
| `platforms` | GitHub macOS, Windows and Linux arm64 | the suite under `fips140=only` with that platform's own pair, built as a release is (`CGO_ENABLED=0`, `-trimpath`), the tests that need the pair included and every test the source declares for that platform run; `make buildcheck` on that platform's own build; on macOS and Windows, `test/service-host.sh` with that build, against the real service manager; on Windows, that the pinned wintun digest is the published one; then the install scripts against the published release of the channel being tested (`latest` for a pull request, `dev-latest` with the `anchor-dev` label or when dispatched with `channel=dev-latest`), run as a person runs them, the first run that installs asked again while it says it could not download the release, and then run again: `install.sh` on macOS and Linux arm64, `install.ps1` refusing 32-bit Windows PowerShell, then under Windows PowerShell 5.1 and then PowerShell 7 |
| `fork-check` | GitHub Ubuntu | for community fork pull requests only: the suite under `-race` and `fips140=only` with `latest`'s `linux-amd64` pair, nothing skipped and every test the source declares for Linux passing; `make cross`; `make buildcheck`. No secrets, no live API calls, and never touches veilnet-dev |

`linux` is one job because veilnet-dev is one machine with one runner process: separate
jobs would queue anyway, each paying a checkout and a fetch. Its fetch goes through the
runner's tool cache, which survives between runs, so an unchanged release costs a read of
the files the fetcher already holds rather than some 493 MiB. For the same
reason the Go build and module caches are not restored or saved there: the machine keeps
its own on disk, and round-tripping them through the Actions cache cost ten minutes a
run where the suite itself takes seconds. The hosted jobs start empty and do use it,
`integration`, `fork-check` and each BSD job under a key of its own, since they build different things on the
same runner image and would otherwise share setup-go's one. The container
suites run on a hosted runner instead, because the third integration node reaches the
realm through its manifest's bootstrap node over UDP, and from veilnet-dev no handshake
gets through to it. Every self-hosted and live-API CI job refuses a fork's pull request — a
machine that survives the job does not run a stranger's code, and hosted integration/BSD/platform
jobs run against the live API — so a fork's pull request runs `branch-flow` (hosted, read-only,
checking the target base from the event) and `fork-check` (hosted, no secrets, no live API,
running the unit suite under `-race`, `make cross`, and `make buildcheck` against `latest`'s
`linux-amd64` pair). Full self-hosted and live-API CI stays maintainer-run on a branch of this
repository before merge. No checkout leaves its
token in `.git/config`,
and every action outside this repository is pinned to its release's commit, with the
tag beside it in a comment.

### Branches

One long-lived branch, `main`, and every change reaches it the same way:

| Build | Of | Published at | Embeds anchor's |
|---|---|---|---|
| the release, when one is asked for | `main`'s tip, once CI has passed on it | `VERSION`'s tag and `latest` | `latest` |
| a dev build, when one is asked for | the head of any other branch, with or without a pull request | the pre-release `dev-latest` | `dev-latest` |

1. Cut a branch from an up-to-date `main`, do the work, and open its pull request against
   `main` (`gh pr create --base main`). CI runs in full on it, against anchor's
   `latest`.
2. A dev build of the branch is made when one is asked for, at any point once CI has passed on
   its head: `gh workflow run release.yml --ref main -f branch=<name>`. A PR run satisfies
   `release.yml -f branch=<name>` only when the PR carries the `anchor-dev` label; otherwise
   (or for a branch with no pull request) run `gh workflow run ci.yml --ref <name> -f
   channel=dev-latest`, which tests it against anchor's `dev-latest`, as its dev build embeds it.
   It is published as the pre-release `dev-latest`, which the next dev build replaces, and which
   only a request by name reads: the install scripts install it when `CONFLUX_VERSION=dev-latest`
   names it ([install.md](install.md)), and `conflux update --dev` takes the newest one, where a
   plain `conflux update` takes `latest`.
3. The owner merges the pull request when it is green. The merge publishes nothing.
4. A release is made when the owner asks for one: `gh workflow run release.yml --ref main -f
   release=true`, once a run of `ci.yml` has passed on `main`'s tip (`gh workflow run ci.yml
   --ref main` where none has). The release skill (`veilnet:release`) asks for both builds,
   with `.claude/project/release.md`.

**`branch-flow.yml` holds the branch to that** (`scripts/branch-flow.sh`), on every pull
request and every edit of one — moving a pull request's base fires only `edited`: one into any
base but `main` fails, while pull requests from branches of this repository and from community
forks targeting `main` both pass. It runs on `pull_request`, so the workflow
and the script are the pull request's own copy, which it could rewrite to pass: CI green and the
owner's merge are what hold `main`. It moved off `pull_request_target` on 2026-12-12, which
GitHub blocks by default on public repositories and which runs the base's copy whatever the pull
request holds. It reads nothing of the pull request but the event. On a hosted runner, with a
token that reads contents and nothing more, and no secret.

**Branch protection on `main`:** require a pull request, require CI's checks and
`branch-flow`, and require the branch to be up to date before merging. On fork pull requests
GitHub treats skipped required checks as passing, so `fork-check` plus maintainer-run full
CI on an in-repo branch is what gates merges.

**The release** runs only when asked for, by hand: neither a merge nor a push publishes
anything. Its first job, `asked`, decides, and refuses a run that asks for both or neither: `-f
release=true` publishes `main`'s tip, only from a run on `main` and only where a run of
`ci.yml` succeeded on that commit with every required job's `anchor-bins (latest)` step
succeeding; `-f branch=<name>` builds that branch's head, only where the
branch is this repository's and not `main`, its head holds `main`'s tip, and a run of
`ci.yml` succeeded on that head with every required job's `anchor-bins (dev-latest)` step
succeeding. It only releases: it does not re-run any of the above. It fetches anchor's `latest` for a release and its
`dev-latest` for a dev build, runs `make dist`, attests
the artifacts and writes one set of notes. It builds on veilnet-dev, but from nothing another
build left there, all of it under the job's temporary directory: the Go toolchain `go.mod`
names, downloaded from go.dev and held to the SHA-256 go.dev publishes for it
(`scripts/go-toolchain.sh`) rather than taken from the runner's tool cache, so the compiler,
the standard library and the Go Cryptographic Module it compiles in are nobody else's; and
empty build and module caches of its own run rather than the machine's shared ones, with every
module downloaded afresh against `go.sum` and verified (`go mod download`, `go mod verify`)
before anything is built. The
notes are the changes since the previous version — the pull requests `main` merged — and
what is inside. A dev build is published at the pre-release `dev-latest`, never Latest. A
release is published twice, with the same artifacts and notes: at the tag the `VERSION` file
names, verbatim, and at `latest`, which is the repository's Latest release.
Each is deleted, with its tag, just before it is released again, so a merge that leaves
`VERSION` alone replaces that version's release with one built from the commit that
landed, tag and all. anchor's `latest` moves, so a release carries whatever anchor
published most recently, which is the intent — conflux ships the newest anchor, not a
remembered one. All seven targets are cross-built from the one Linux machine,
`CGO_ENABLED=0` throughout. See [build.md](build.md#version-stamping) for how `VERSION`
moves.

**The binaries CI uses are the pinned ones**, which a locally-built `make dist` cannot
be: an anchor pinned to the genesis realm refuses to handshake with any other tree. So
`integration` exercises the binaries that ship, in **the tree they are pinned to** and
nothing else ([The genesis node](#the-genesis-node)) — and a join there proves the pin
as well as conflux.

**A machine that is not thrown away.** Both container suites reap their fixed container
names before themselves as well as after, because a cancelled run fires no `EXIT` trap,
and on a developer's machine the leftover name fails the *next* run for a reason that
has nothing to do with the commit under test. `test/preflight.sh` says what
the machine gives them — Docker, `/dev/net/tun`, the cgroup mount (v2, or v1, which
works), IPv6 — before anything is built, because each of those otherwise fails much
later and names something else. The runner may be root, so
`TestWriteFileAtomicPreservesOnFailure` probes whether making a directory read-only took
rather than assuming it did, and the privilege refusal's test stubs the check rather
than skipping, as `TestWriteFileIfChangedTakesBackAnotherAccountsFile` makes the writer see
itself as another account rather than needing root to give a file away.

## The genesis node

There are two trees, and a build belongs to one of them by the anchor it embeds:

| Build | Embeds | Pinned to | Enrols at |
|---|---|---|---|
| a release, of `main` | anchor's `latest` | the production genesis | `https://api.veilnet.com.au` |
| a dev build, of a branch | anchor's `dev-latest` | the dev genesis | `--api URL` (or `https://api.veilnet.com.au` when both share one tree) |

A dev build cannot join the production tree when its anchor carries a different pin, nor a
release the dev one: each anchord refuses a credential under a root other than its pin.
conflux's default API is `https://api.veilnet.com.au` in every build.

conflux never names a bootstrap node itself and must never: end users get their
bootstrap list from the enrolment manifest, which is what lets the API move a node
without touching a single machine. To exercise `--peers`, point a run at a peer
explicitly, from a run that leaves the machine's own installation alone:

```console
$ conflux proxy --ephemeral \
      --peers ANCHORID@HOST:4700 8080=127.0.0.1:3000
$ conflux status    # from another terminal: the ephemeral run, peers > 0, up=yes
```

Port 4700 is UDP; a TCP probe of it is refused, and that is expected rather than a fault.

**Run it in userspace, as above.** A host runs one TUN anchor. Two do not collide on the
interface's name, which each anchor takes from its own identity, but they share
everything else a TUN anchor sets up on the host — its routes, forwarding and firewall
rules, which carry fixed names — so a second's start replaces the first's and its stop
removes them (anchor's `docs/operations.md`, "Deploying"). An ephemeral run is kept apart
from the installation in everything but that, because the host's networking belongs to
the host and not to conflux. `conflux proxy` sets nothing on the host up.

Two things worth checking deliberately, because neither is obvious from a passing run:

- **The no-flag path still works.** `conflux up` with no `--peers` must bootstrap from
  the manifest's own list — `make integration` asserts it for its third node, and a dev
  run named `--peers` is exactly the case that would not notice it breaking.
- **The realm matches.** The embedded binaries are pinned to a genesis realm ID at
  build time (`-X anchor.pinnedGenesis`, see [build.md](build.md)). A test node minted
  from a different root will enrol fine and then never handshake, because the pin is
  what refuses it. That failure is on the anchor side, not conflux's.

  Each genesis node answers only a build carrying its tree's pin: `make anchor-bins`
  prints the realm the binaries it fetched are pinned to, and a local `make release` pins
  whatever `genesis/genesis.pin` says.

## The other half of the contract is tested in the other repository

`renewalAuth`, `conflux enrol` and the `export` block are half of an exchange
whose other half is guardian. Everything here asserts what conflux *sends* and
what it *accepts*; nothing here can assert that a document guardian writes is one
conflux installs, because no guardian is running.

That test lives in guardian, at `api/test/conflux.e2e-spec.ts`. It builds a
machine image from **this checkout's** `bin/conflux` — so what runs is what this
repository currently produces, not a release that may predate the change — puts
it on the deployment's own network, and drives the whole life of a node:

```
commission → conflux enrol → conflux up → conflux renew → reboot → same anchor
```

The reboot is the one that matters most and is hardest to fake. An overlay
address is derived from an identity, so a machine that comes back as a different
anchor has silently orphaned every peer that knew it — which is what a renewal
falling back to enrolment would do. Restarting the container is the reboot.

It needs `make build` here first, and refuses rather than skipping when the
checkout is missing: a suite that quietly covers nothing is one that covers
nothing on CI the day somebody moves a directory.

The shape of the exchange is written down once, in
[guardian's contract document](https://github.com/veil-net/guardian/blob/main/docs/contracts/guardian-node.md).

## What has no coverage, and why

- **`image.yml` itself.** It runs only when a build is asked for, so no pull request runs
  it; its Dockerfile is CI's (`container-test`, on `linux/amd64`), and at a release it runs
  each platform's image, `linux/arm64` under emulation, before it tags either.
- **FreeBSD and OpenBSD's Go suite.** `make cross` vets it and the `bsd` job runs the
  service under `rc.subr` in a VM, but the suite itself does not run there.
- **What anchord runs as, for the cases no runner has.** A TUN as the account against a
  real firewalld or a real legacy iptables: CI stands in for the
  tools to take each decision, and anchor's own suite tests what they do. A kernel without
  an ambient set. These are `decide`'s and `canGive`'s table tests.
- **macOS Local Network privacy for a LaunchDaemon's child that is `_conflux`.** No runner
  has a second machine on its network to be blocked from.
- **macOS `utun` under a LaunchDaemon and live traffic.** CI can build and test on macOS, but
  cannot open a `utun` from a system daemon or carry live overlay traffic over it.
- **The Windows service's recovery in action.** `test/service-host.sh` checks the
  actions and the flag are registered; nothing makes a supervisor fail under the SCM
  to watch it come back.
- **Physical serial cables and Windows uplinks (unsupported by anchor).** Real PTY uplinks are
  covered by `test/uplink.sh` (`make uplink-test`), where two `--network none` containers share a
  Unix domain socket bridged via `socat` into `/dev/ttyUPLINK:115200` on each side and verify
  no UDP socket is bound by `anchord`, bidirectional overlay pings, drop/negative control, wait
  past the 10 s watcher tick, and recovery with `linkReopens >= 1` in `state.json`.
- **Windows `wintun` live traffic.** The `platforms` job starts the supervisor under the SCM and
  an `anchord` as `LOCAL SERVICE` that answers on its socket, but no anchor brings up a `wintun`
  interface or carries live overlay traffic there.
- **Self-hosted guardian control plane.** Only `guardian`'s own `api/test/conflux.e2e-spec.ts`
  exercises the full guardian-to-conflux commission/renew contract against a live guardian instance.

- **OpenSSL 3.5 external binary interop (`conflux cert` against OpenSSL).** OpenSSL 3.5 is the
  first to read ML-DSA and no runner ships it, so the interop in [cert.md](cert.md#checked-against-openssl)
  was checked by hand, in a container, TLS both ways included; the PBES2 known answer is what CI
  keeps of it. The passphrase prompt's echo, too, is checked by hand under a pseudo-terminal: CI
  has no terminal, and the tests replace the one it opens.

A local fake for the enrolment API is used for the client's error paths, but it cannot
stand in for a full end-to-end test: the shipped `anchord` is pinned — a release's to the
production genesis, a dev build's to the dev genesis — and the `anchorctl` beside it is the lockdown build, so nothing can mint a
credential those binaries will accept.
