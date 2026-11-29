---
name: conflux-maintenance
description: Full audit, optimization and consolidation pass over the whole conflux repo (code, tests, scripts, docs, CI/CD and this skill), brought in line with the current anchor checkout and the live traveller APIs (https://api.veilnet.com.au, and https://api-dev.veilnet.com.au, which dev follows), with the embedded anchor binaries rebuilt from anchor's pinned `make release`. Use when asked to run maintenance on conflux; to audit, optimize, clean up or consolidate conflux; to sync or align conflux with anchor, anchorctl, or the traveller/enrolment API; to rebuild, refresh or re-embed the anchor binaries (anchord, anchorctl, anchor/bin, make anchor-bins); or when /conflux-maintenance is invoked.
---

# Conflux maintenance

A run starts from a freshly pulled `dev`, works on a new branch, and ends with that branch merged into `dev` through a PR whose CI is green, plus a summary message. The release, `dev` into `version3`, is the user's (CLAUDE.md). Supporting files:

- [reference.md](reference.md): repo map, Make targets, binary pipeline, harness, CI/CD, anchor surface map, anchor's release build, live API contract, baseline commands, tools, and how step 6's sub-agents work.
- [standards.md](standards.md): audit goals, performance, CI/CD and test rules, threat model, design references, audit areas, invariants.

## Project context (authoritative; changes only on the user's explicit instruction)

`conflux` puts one machine on a VeilNet overlay with a single command. It is a thin CLI over anchor: it embeds `anchord` and `anchorctl`, extracts and drives them, and adds only enrolment, credential renewal, a configuration file, a boot service, updating itself, and a certificate toolkit beside it.

- **Pass-through:** everything `anchorctl` can do, conflux can do. Any command conflux doesn't recognise goes to `anchorctl` unchanged. That includes the realm control commands (`block`, `unblock`, `blocks`, `taints`, `subnets`, `telemetry`), whose power comes from the capabilities in the machine's credential. Conflux commands never shadow an `anchorctl` command unintentionally.
- **Embedded binaries:** exactly one pinned, garbled anchor pair (`anchord` + lockdown `anchorctl`) per build, selected by the build-tagged `anchor/bin_GOOS_GOARCH.go` files, each naming its two files explicitly. The binaries are not in git; `anchor/bin/` is populated by `make anchor-bins`. `anchoradmin` is never embedded, copied, or shipped. A placeholder build compiles, reports it carries no anchor pair, and is refused by the `dist` size gate.
- **Targets:** exactly the Makefile's `TARGETS` (linux amd64/arm64, darwin arm64, windows amd64/arm64, freebsd amd64, openbsd amd64). `anchor-bins.sh` agrees with them.
- **Three modes, mutually exclusive:** `conflux up` is TUN mode (a host interface, which anchor names after itself, `anchor` and the start of its AnchorID, on Linux and Windows, unless `--interface` names another; `anchorctl status` reports the name it holds). `conflux proxy` is userspace mode (no interface, no privilege; reverse-proxy specs `OVERLAYPORT[/NETWORK]=BACKEND`, backend dialled fresh per connection). Both take subnets and exits (`--serve-exit`/`--use-exit`): with an interface the host forwards, in userspace anchor's own process does. `conflux observe` runs the daemon's observer and no anchor, under the machine's credential (enrolled as `up` enrols one where there is none, `--taint` or minted, and renewed), the anchor's settings kept for the next `up` or `proxy`, which come back with the same identity. Running any one replaces another; switching an anchor to `observe` is confirmed (a terminal, or `--yes`). Exits are passed explicitly, never taken from the manifest.
- **The observer:** anchor's Observer, which anchord always serves, an inventory of the cryptography of the host's traffic, which carries nothing. It runs only under a credential, checked as an anchor's start is: conflux starts it under the machine's manifest on stdin (`observe -start -manifest -`) and installs every renewal on it (`observe -cred -`), since anchor holds its credential apart from the anchor's; observing alone, the AnchorID it reports in full is what renewals ask for. It runs alone (`conflux observe`) or beside either anchor (`--observe`), where it also records what the anchor carries over the overlay, in userspace as with an interface, continuously until stopped and from every boot; the supervisor starts it after every daemon start, once the credential is had and before the anchor, so an anchor whose start fails never takes it down. Its records go to the collector `export.flows` names as each is made (`--export HOST:PORT` sets that, keeping the file's headers and TLS), and stay in the daemon's inventory either way (`conflux inventory`, anchorctl's, passed through). The host setup capturing needs is conflux's, given by the supervisor at every spawn, never anchor's: `CAP_NET_RAW` on Linux, the account's group given read access to `/dev/bpf*` on macOS (taken back by a start that does not observe as the account, and by uninstall), `LOCAL SERVICE` on Windows; refused on FreeBSD and OpenBSD, which have no capture.
- **Served subnets:** the last set is what is served. Conflux sets the list at start. A member's Subnets order can replace it. An explicit `--subnet`/`--no-subnet` on `up` or `proxy` replaces the order again.
- **Uplink:** `--uplink` picks the medium (e.g. a serial line) independently of the mode.
- **Addresses:** IPv6 is derived from identity. IPv4 is asked once; a re-run never changes a machine's address.
- **Taints:** granted by the issuer, and fixed for the life of the identity.
  - An alpha enrolment asks for them: minted for a network's first machine (about 128 bits), or given with `--taint` by the machines joining it. Conflux never asks alpha for none.
  - The credential commits to them, anchor starts under no others, and every renewal restates them.
  - A different taint is a new identity, never drawn automatically.
  - An imported credential carries what its issuer granted: none included for a guardian's; an alpha credential always carries the taints conflux asked for, so one granting none is refused.
  - Machines sharing a taint reach each other; others have no address for them.
- **Two trees**, whose genesis differs on purpose: production (traveller at `https://api.veilnet.com.au`, bootstrap `genesis.veilnet.com.au:4700`, anchor's `latest` pinned to it) and dev (traveller's dev deployment at `https://api-dev.veilnet.com.au`, bootstrap `genesis.veilnet.com.au:4701`, anchor's `dev-latest` pinned to it). A pinned anchord refuses a credential from the other tree. Every build defaults to production; api-dev is only ever named with `--api`, by testing a build of `dev`: CI's live suite on a PR into `dev`, and this skill's live checks.
- **Two issuers:**
  - Public alpha realm, served by traveller (production's is conflux's default API): anonymous stateless enrolment in the requested taints (`POST /ghosts/alpha`), unauthenticated renewal restating them (`{anchorId, taints}`), thirty-day window, no revocation.
  - Self-hosted guardian: operator-commissioned manifest installed by `conflux enrol --manifest FILE --api URL`, renewal with the same body plus a bearer against that guardian's own API, revocation by refusing to renew.
  - Renewal happens at two thirds of the observed window and never changes identity.
- **Ephemeral runs:** `--ephemeral` on `up` or `proxy` runs one anchor in the foreground from a credential held in memory alone (enrolled in memory, or handed in with `--manifest FILE|-`), reading and writing nothing of the machine's — no `conflux.json`, `manifest.b64`, `state.json` or `anchord.json`, no boot service — and anchord gets no `-dir`. It renews in memory (`renew -cred -`), never restarts or rebuilds, and when anchord stops everything is gone, its root (`paths.Ephemeral`: the lock, token, socket and pid record) with it. On Linux the pair runs from sealed memory files (`libexec.InMemory`), so no file of it is ever on disk; where the kernel refuses that, and on every other platform, it is extracted into the root. The root is somewhere a reboot empties wherever the platform has one: `/run` (or `$XDG_RUNTIME_DIR`, else `$TMPDIR`) on Linux, `/var/run` (or `$XDG_RUNTIME_DIR`, else `$TMPDIR`, which on FreeBSD survives a reboot unless `clear_tmp_enable` is set) on macOS and the BSDs, the account's `%TEMP%` on Windows. anchord dies with conflux on Linux (a parent-death signal, from a held thread) and Windows (the job); on macOS and the BSDs the next run reaps it. As root, anchord drops to its own kept account, `conflux-ephemeral`, never the installation's; as anybody else it runs as them, so `proxy --ephemeral` needs no root. Core dumps are off for the run. An installed conflux is never touched.
- **Certificates:** `conflux cert` makes and checks X.509 — keys, requests, certificates, revocation lists, chain verification, conversion, matching and fingerprints, a certificate authority kept in a directory (`ca`), PKCS#12 in its approved profile alone (`p12`: PBES2 bags, PBMAC1), and a TLS client (`probe`) and server (`serve`) that say whether a handshake's key exchange and authentication are post-quantum — ML-DSA-87 by default, with ML-DSA-44/65, ECDSA P-256/384/521, RSA 2048–4096 and pure Ed25519 beside it, every service the Go Cryptographic Module's in FIPS 140-3 mode and approved in v1.0.0's Security Policy, ML-DSA the exception. It refuses every command where the module is not in that mode (OpenBSD), exit 70. Keys are PKCS#8, ML-DSA as its seed; encrypted only with PBES2 (PBKDF2-HMAC-SHA-2, AES-CBC), and anything else is refused with the line that re-encrypts it. A key is never overwritten without `--force`, never printed to a terminal, and its passphrase never comes from a flag's value. It needs no root, configuration or anchor, and its output interoperates with OpenSSL 3.5. Exit 3 is a check that did not hold.
- **One root:** everything conflux keeps on a machine is in one directory, `.conflux`, at the platform's place for a system service's data: `/var/lib/.conflux` on Linux, `/Library/Application Support/.conflux` on macOS, `/var/db/.conflux` on FreeBSD and OpenBSD, `%ProgramData%\.conflux` on Windows. Nothing a person sets moves it (no `CONFLUX_DIR`; `paths.UseRoot` is for tests alone), and there is one installation per machine. No older layout is read, moved or migrated.
- **Secrets on disk:** the manifest is the identity. It is written before anything else is done with an enrolment response, `0600` with the mode set on the descriptor, in the root-only `.conflux` (a replaced DACL on Windows). Never in argv (stdin to `anchorctl start -manifest -`), never in a log (redacting `String`/`GoString`). Config writes are atomic.
- **Boot service:** systemd, launchd, rc, or a Windows service, set up by conflux and given the protections each platform normally gives a system service (on OpenBSD, a login class of its own). The supervisor is privileged; anchord is privileged only where its mode needs it. It runs a copy of conflux kept in `.conflux`, which `up`, `proxy`, `install` and `start` refresh, never the file conflux was run from. Its output is the system's log: journald, syslog, the unified log, the Event Log. The supervisor owns `.conflux`: at every start it puts back what conflux writes there — the registration, the service copy, the extracted pair (re-extracted when modified), `conflux.json` and `state.json` in conflux's own form (an invalid one refused, never rewritten) — and deletes whatever neither conflux nor anchor wrote. `down` and `start` leave it registered; `uninstall` leaves no trace of conflux on the machine — the service, `.conflux`, the accounts (the ephemeral one included), the installed executable, its link and `Path` entry, the Wintun driver, the event source, OpenBSD's login class — and refuses while an ephemeral run is live. An ephemeral run registers nothing.
- **Branches and releases:** work branches from `dev` and goes into `dev` by a PR whose CI is green; a merge into `dev` publishes the pre-release `dev-latest`, built with anchor's `dev-latest`. `version3` takes `dev` alone, by a PR the user opens; its merge publishes `VERSION`'s release and `latest`, built with anchor's `latest`, and `release.yml` then merges `version3` back into `dev`, so `dev` stays ahead. Only a PR's merge publishes, on either branch, or a hand-run of `release.yml`: a commit pushed directly publishes nothing, and goes out with the next merge. `branch-flow.yml` holds PRs to that. `main` is not used. See `docs/testing.md` § Branches.
- **Installing:** `install.sh` (POSIX sh: Linux, macOS, the BSDs) and `install.ps1` (Windows) install the platform's binary from the `latest` release (`dev-latest` only when `CONFLUX_VERSION` names it), checked against its `SHA256SUMS` and run once before it goes in place, at a fixed place a terminal finds by name: `/usr/local/bin/conflux` (with a `/usr/bin/conflux` link only where root's PATH under sudo misses it), `%ProgramFiles%\conflux` on the machine's `Path`. Nothing changes where. They do nothing else: `conflux up` is the user's to run, never the script's.
- **Updates:** `conflux update` replaces the installed conflux, at the installers' fixed place, with the newest release for the platform, `latest`, whatever build runs it, once asked where the installed conflux is a dev build (its `version`'s `dev build:` line, or `version.Dev()` where it is the conflux running), since the release's anchor is pinned to the production tree, where a credential from the dev tree does not work; `conflux update --dev` with the newest dev build, the pre-release `dev-latest`, once asked, saying that a dev build's anchor is pinned to the dev tree, so a credential from the production tree does not work with it, its question alone, which `--yes` answers, for scripts and CI. Each asks at a terminal, `[y/N]`, a no changing nothing (exit 2), and is refused off one (exit 1), the plain update's with no flag past it: `--yes` without `--dev` is a usage mistake (exit 2). A plain update asks nothing where nothing is installed, an installed release, or a file that does not run; `--dev` asks of whatever is installed, unless `--yes` answers it. Either is held to the SHA-256 the release document lists, run once for its `version` before it replaces anything, and then moves the boot service onto it (a running anchor restarts; a stopped one stays stopped). Only when typed; nothing checks on a schedule. `--check` changes nothing and asks nothing.
- **Public repository:** conflux is public, anchor is private. Nothing from anchor's source, no token, no private material is ever committed. CI refuses fork PRs on self-hosted runners.
- **Anchor relationship:** anchor is the source of truth for `anchorctl` commands and flags, daemon config and mode rules, manifest/credential format, taint and address rules, proxy spec rules, uplink rules, metrics names, release names, and the format of its releases (`latest` from anchor's `main`, `dev-latest` from its `dev`). Conflux consumes it through the embedded binaries, `internal/anchorctl` (argv builders, output and metrics parsers, argv goldens, flag cross-check), `internal/config` (rules matching anchor's), `internal/enrol` (manifest decoding), `internal/anchorrelease` and `anchor-fetch`, `anchor-bins.sh`, and the CI actions.
- **Traveller relationship:** traveller is live in production at `https://api.veilnet.com.au`, and its `dev` at `https://api-dev.veilnet.com.au`, which conflux's `dev` follows; those deployments are the source of truth for the enrolment, renewal, and guardian manifest/bearer HTTP contracts, each for the branch it serves. The live OpenAPI schema (served at `/docs`) plus real calls to the anonymous alpha routes are the reference. No traveller checkout is needed.

This context is authoritative. Docs describe the design but may be wrong: where code or docs disagree with it, fix them to match. If the right answer is unclear, it is a design question (see Workflow).

## Rules (fixed; change only on the user's explicit instruction)

1. Don't read commit history in any repo. Audit the code as it stands. Reading anchor's current tree and the live schema and diffing them against conflux is required and is not history. The exception is the run's own commits: step 6's audit of the run's own work reads them to check each does what it says, and step 7 traces a regression to one.
2. Scope: the whole conflux repo, including CI/CD and `.claude/skills/conflux-maintenance/`. `anchor` is a read-only reference: never modify, commit to, or push it. Running its build (`make release`, `make dist`) is allowed, but only build output may appear, and its tracked files must be unchanged afterwards. Traveller is referenced only through its two deployments, `https://api.veilnet.com.au` and `https://api-dev.veilnet.com.au`; don't read or change the traveller repo or any other sibling project.
3. No backward-compatibility shims or deprecation paths. `VERSION` moves on every run, by step 9's rule, and nowhere else. Breaking changes (CLI flags, config file and state layout, service definitions, output formats) are allowed and go in the summary. Never keep support for an older anchor or API contract.
4. Don't fix defects in dependencies unless critical (workflow step 4).
5. Do every optimization that can be done, however small, within the performance rules ([standards.md](standards.md)).
6. Never hand-edit generated files or golden fixtures. Regenerate (`make golden`) and review the diff.
7. Docs and comments (`README.md`, `docs/`) change in the same change as the code they describe. No end-of-run docs sweep.
8. No audit or maintenance report files.
9. WireGuard is forbidden anywhere in the project.
10. Live APIs: never mint a genesis, a pin, or guardian credentials. Against `api.veilnet.com.au` and `api-dev.veilnet.com.au` use only the anonymous alpha enrolment and renewal routes, with random taints, and only as much as verification needs (step 2 checks, the baseline, `make integration`, the service suites' observer legs). Never call authenticated, admin, or billing routes; never load-test production.
11. `anchoradmin` never enters conflux: not in `anchor/bin/`, not embedded, not in a release artifact.
12. This repository is public. Never commit anchor source, tokens, keys, manifests (including ones enrolled during the run), or any private material. Never weaken the fork guard on self-hosted jobs.
13. The skill maintains itself to the same standard as the code: accurate, concise, no dead steps, no report files. The Project Context and these Rules change only when the user explicitly says so.

## Workflow

**Plan mode:** change nothing (no checkout, pull, branch, build, enrolment, or edit). Read conflux, anchor's current tree as it is, and the live schema, then produce the plan for steps 2–9.

**Local vs CI:** the two never overlap.
- **Locally, before every push:** the utility checks — formatting, lint, tidy, vulnerability scan, docs links, `actionlint`, `shellcheck` — which CI never runs. Besides them, only a package's tests while that package is being changed, and what no CI job covers: the probe node, the benchmarks and other baseline numbers, the golden review, and the bash 3.2 check.
- **In CI, on the PR (step 9):** the actual code testing — `test`, `race`, `cross`, `dist` and its size gate, `buildcheck`, `service-test`, `integration`, the macOS, Windows and Linux arm64 suites, the launchd, SCM and rc lifecycles, and the no-skip and test-name gates. None of it is run locally as well.

**Design questions are asked when they arise, never saved for the summary.** Anything the Project Context, Rules, code and docs don't settle — a contradiction between them, a fix or breaking change with more than one reasonable shape, a change the Context or Rules would need — goes to the user with `AskUserQuestion` at that point, in plan mode too. Carry on with the work that doesn't depend on the answer, and fold it in before the PR. Defects in anchor or the live API are reports rather than questions: flag them in the summary.

Shell variables used below (set them in each shell):

```bash
A=${ANCHOR_SRC:-../anchor}        # the anchor checkout
API=https://api-dev.veilnet.com.au   # dev's tree, which a build from anchor's dev is pinned to; never a build's default
S=<session scratchpad dir>        # outside both repos; holds the pin, schema, worktree, enrolment output
T=cfx-maint-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n')   # random taint for live nodes
```

### 1. Sync

1. **Conflux.** `git status --porcelain` must be empty; if not, stop and ask (never stash or discard someone's work). Then:
   `git fetch origin && git switch dev && git pull --ff-only origin dev && git switch -c maintenance/$(date +%F)` (add `-2`, `-3` if the name is taken), or the branch the session assigns, started from that same commit. Never `version3`, the release branch, which takes only `dev`, nor `main`, which exists on the remote and is not used.
2. **Anchor.** conflux's `dev` builds against anchor's `dev`, so that is the branch synced. No `$A/.git` means stop and say so. Record `git -C "$A" status --porcelain` (compared again at the end) and `git -C "$A" rev-parse origin/dev` (the synced-from commit). Then `git -C "$A" fetch origin dev`.
   - Clean and on `dev`: `git -C "$A" pull --ff-only origin dev`, and set `AS=$A`.
   - Dirty or on another branch (someone's work in progress): leave that checkout alone. Build from a detached worktree with `git -C "$A" worktree add --detach "$S/anchor" origin/dev`, and set `AS=$S/anchor`.
   - Record `git -C "$AS" rev-parse HEAD` as the synced-to commit.
3. **Live API.** Fetch the schema: `curl -fsS --max-time 15 "$API/docs/swagger-ui-init.js" -o "$S/swagger-ui-init.js"`, then extract `swaggerDoc` into `$S/openapi.json` (snippet in [reference.md § Live API](reference.md#live-traveller-api)). If the API is unreachable, note it, skip the live comparison and every live-API test (`make integration`, the probe node, live baseline numbers), and flag it. Never point conflux at another host to work around it.

### 2. Sync with anchor and the live API (before dependencies)

1. Diff anchor's current surface against what conflux uses, using the map in [reference.md § Anchor surface](reference.md#anchor-surface-map): anchorctl commands, subcommands and flags; output formats and metric names the parsers read; daemon config, mode and exit rules; manifest/credential format and version; taint, IPv4 prefix, proxy spec and uplink rules; `make release`/`make dist` output names and targets; the layout of anchor's `latest` release and its digest manifest; the Go version. Note any major new feature: it decides step 9's version.
2. Diff the live schema's alpha enrolment, alpha renewal and guardian manifest/bearer contracts (routes, methods, payloads, status codes, error shapes, window lengths) against `internal/enrol`, its `httptest` fixtures, `config.DefaultAPIBaseURL`, and `docs/credentials.md`, `docs/config.md`, `docs/commands.md`.
3. Confirm the alpha flow for real with **one** anonymous enrolment. The checks are in [reference.md § Live API](reference.md#live-traveller-api). The enrolment response is a live identity: keep it only under `$S` and delete it at the end. The one renewal needs an AnchorID, which only a started anchor reports, so it happens as `conflux renew` on the step 3 probe node.
4. Adapt code, tests, `httptest` fixtures, scripts, CI and docs to match. Adopt breaking changes directly. Regenerate argv goldens with `make golden`, then review `git diff internal/anchorctl/testdata/` so every change is intended.
5. If anchor or the live API looks wrong, don't work around it in conflux; flag it. If either contradicts the context above, that is a design question.

The checks that need the real binaries (flag cross-check, shadowing, collisions) are tests CI runs on the PR, with the binaries from anchor's `dev-latest` pre-release, since the PR goes into `dev`.

### 3. Build and copy the binaries from anchor

1. **Pin.** `make release` reads `$(GENESIS_DIR)/genesis.pin` (default `genesis/`) and **mints a brand-new genesis if that file is missing**, so it must never run without the pin in place.
   - The pin is the realm the dev API's genesis derives to, computed from the step 2 enrolment's `genesis` (snippet in [reference.md § Live API](reference.md#live-traveller-api)). It starts with `realm`. It is not production's, on purpose: production's pins `latest`, and a build of `dev` is pinned to dev's.
   - It must equal what anchor publishes from its `GENESIS_PIN_DEV` variable: the `pin` in the manifest of anchor's `dev-latest` pre-release (the `realm:` line of `anchor-fetch -tag dev-latest`, [reference.md § Live API](reference.md#live-traveller-api)), or `gh variable get GENESIS_PIN_DEV --repo veil-net/anchor` where that is readable. A mismatch means the dev realm moved past anchor's pin: stop the binary step, leave `anchor/bin/` alone, and ask.
   - `$A/genesis/` may hold a locally minted development root (a `genesis.key` beside the pin). Never build from it.
   - Without the enrolment, go to the fallback. Never mint or invent a pin.
   ```bash
   mkdir -p "$S/genesis" && printf '%s' "$PIN" > "$S/genesis/genesis.pin"
   make -C "$AS" release GENESIS_DIR="$S/genesis"
   test ! -e "$S/genesis/genesis.key"   # present = the mint rule fired: discard $AS/release, stop, flag
   ```
   Never substitute anchor's unpinned `make dist` for a shippable run. If the build fails, stop and report it. Never copy partial output, and never patch anchor.
2. **Copy.** Run `make anchor-bins ANCHOR_SRC="$AS"`. It must end with `14/14 copied from …/release (release)`.
3. **Verify.**
   ```bash
   ls anchor/bin                                                    # exactly anchord-/anchorctl-<os>-<arch>[.exe] for each TARGETS entry
   ! ls anchor/bin/anchoradmin* 2>/dev/null                         # none
   "$AS/scripts/client-is-locked.sh" anchor/bin "$AS/release"       # anchorctl is the lockdown build
   for f in anchor/bin/*; do cmp "$f" "$AS/release/${f##*/}" || echo "DIFFERS $f"; done   # from the synced build
   make image                                                       # the probe node's image (it builds `dist` on the way; CI owns that gate)
   ```
   Then bring up the probe node ([reference.md § Probe node](reference.md#probe-node)): `conflux up --api "$API"` (or `conflux proxy --api "$API"` where Docker has no IPv6) against the dev realm with `--taint "$T"`, then `conflux status`, then the one `conflux renew`. A pinned `anchord` refuses at start any realm whose root isn't its pin, so a successful `up` proves the pin. The join between peers is proven by CI's `integration` job on the PR (step 9).
4. **Fallback.** Use this only when the pin or `make release` is unavailable. Fetch anchor's `dev-latest` pre-release into scratch first, so `anchor/bin/` stays untouched unless it qualifies:
   `DEST="$S/release" make anchor-bins FETCH=1 ANCHOR_TAG=dev-latest ANCHOR_SRC=/nonexistent` (`ANCHOR_RELEASE_TOKEN` in the environment, never argv). Accept it only if the `commit:` line equals the synced-to commit. Then copy the 14 files into `anchor/bin/` and run the same verification, except: `"$AS/scripts/client-is-locked.sh" anchor/bin` (no admin directory to compare against), and no `cmp`, since the fetcher already checked every digest. If the release is at a different commit, stop the binary step, leave `anchor/bin/` untouched, and flag it. Never test or ship against placeholders or stale binaries without saying so.
5. `for p in anchor/bin/x dist/x test/systemd/conflux; do git check-ignore -q "$p" || echo "NOT IGNORED $p"; done` must print nothing (`-q` takes one path). Binaries are never committed.

### 4. Update dependencies

1. Update the `go` line to the latest stable Go (`go mod edit -go=<version>`, never older than anchor's `go.mod`), then run `go get -u ./... && go mod tidy`. Update every external `uses:` in `.github/` to its latest stable release, pinned to that release's commit with the tag in a trailing comment (`uses: owner/repo@<40-hex> # vX.Y.Z`; commands in [reference.md § Tools](reference.md#tools)). Install the latest `staticcheck` and `govulncheck` ([reference.md § Tools](reference.md#tools)).
2. `make build vulncheck`. If the newest version of a dependency fails, revert it to the most recent stable version that passes, and repeat until clean or until only findings with no passing stable version remain. Flag those.
3. If an update breaks the build or tests, adapt conflux to the new API. Don't patch or work around defects inside dependencies unless critical (security, crash, or data corruption on a main path).

### 5. Baseline

Record the before numbers with the commands in [reference.md § Baseline](reference.md#baseline): `dist` sizes per target, extraction time, `conflux up` → ready overlay against the live API, enrolment and renewal round-trips, `conflux status` latency, goroutines and allocations in the supervisor, renewal and link-watcher paths, and the CI suite durations (taken from CI, not run locally). The benchmarks are `internal/daemon/bench_test.go`; add one first for any of those paths that lacks it.

### 6. Audit every area, sweep for redundancy, fix, then audit the run's own work

The areas are [standards.md § Audit areas](standards.md#audit-areas). Auditors are sub-agents handed no conclusion ([reference.md § Sub-agents](reference.md#sub-agents)).

1. **Audit every area, changing nothing.** Read each whole against every audit goal, the performance rules, threat model, CI/CD rules and test rules ([standards.md](standards.md)), the Project Context, the current anchor and the live API. Class each finding: an issue, an optimisation, a consolidation, a docs or comments alignment, or a design question, asked as the Workflow says. The audits change nothing, so they run side by side.
2. **Then audit the whole tree for redundancy** (standards.md, goal 3), with every area's findings in hand: every mechanism, whoever wrote it, against all the others across every area, and every mechanism a finding would add against what the tree already has. An area's own audit sees no copy in another, and a finding can rebuild what exists elsewhere. Each redundancy found becomes a finding of the area it falls in; one that spans areas goes to the later of them, and both areas' tests are run; a finding that would add a mechanism the tree already has is remade to reuse it.
3. **Then make the findings, one area at a time.** One finding per commit, with its docs, comments and tests (rule 7). A fix's test runs red against the unchanged code first, and its failing output goes in the commit message. A redundancy goes only on goal 3's proof. Run only the affected tests (`go test [-race] ./internal/<pkg>/…`). A change touching goroutine lifecycle, child-process supervision, renewal timing or the watcher must pass its tests under `-race` now and CI's `integration` on the PR, with no leaked processes or goroutines.
4. **Then audit what the run changed, as an area is audited.** Once every change in hand has been made (the last area's findings, the answers to the design questions asked, and whatever the user asked for during the run, a new design or feature among them), the run's own diff from where its branch was cut, and its commits (rule 1's exception), against every audit goal and the Project Context, by auditors who wrote none of it: one for each area the diff touches, and one across the areas for goal 3. The first audits read the tree before the run changed it; this one reads the run's own work, which nobody has read whole. For each change, it looks for:
   - issues the change brought in, a performance regression among them (a step 5 number made worse, measured where a change touches extraction, bring-up, status, renewal or the watcher), and a change that does not do what its commit says;
   - optimisation: a goroutine, copy, allocation or syscall the change added that its job does not need;
   - consolidation: repeated code and redundant mechanisms, such as one a fix added that the tree already had, a copy a later change wrote of an earlier one, and an older mechanism a change left redundant; and every consolidation the run made, proven again by goal 3's bar, and restored where it cannot be;
   - docs and comments that no longer say what the change made the code do, and tests that no longer test it.

   What it finds is made as point 3 makes a finding, a design question among them asked. Once all of it is made, the audit runs again over what that changed, and only if it changed what the code does: what the build, the tests or CI run, which is the source with its tests, the scripts, the workflows with the actions they use, and the Makefile, changed so that any of them does or checks something it did not, or no longer does or checks something it did; a consolidation is such a change, its outcomes the same only once goal 3's bar has proven them so. A round whose findings changed wording alone, in comments, docs, this skill or a commit's message, or the code's form alone, its formatting, a name, a constant given one, with every outcome as it was, is the last, as one that finds nothing is. What such a round changed is still checked once, for accuracy alone: what it says of the code against the code, what it changed in this skill against the skill's purpose, and a change of form against the outcomes it was to leave as they were. That check is not a round of audit and starts none: what it corrects is checked as it is written, and no more. A change made after the audit has ended is held to the same rule before it is pushed, audited where it changes what the code does and checked once for accuracy where it changes wording or form alone: a fix for a local check or a CI failure, a regression step 7's after numbers show, an answer to a design question, a design or feature the user asked for, and step 8's skill updates.

   Changes come first and the audit after, every round: no audit starts while a change is still being made, and one the user asks for while an audit runs is made with that audit's findings, before the next round.

### 7. Final local checks

Nothing CI runs is run locally here: `test`, `race`, `cross`, `dist`, `buildcheck`, `service-test`, `integration` and the platform suites are verified by the PR in step 9. Locally, before pushing, only what CI does not run:

```bash
make fmtcheck lint tidycheck vulncheck docscheck       # the utility checks (see reference.md § Local checks)
actionlint && shellcheck install.sh scripts/*.sh test/*.sh   # workflows, the actions they use, and the scripts
```

plus what no CI job runs: the `make golden` diff review, `docker run bash:3.2` over `anchor-bins.sh` (given `TARGETS`, as make gives it), `test/service-host.sh` and `scripts/fips-check.sh` (which `make buildcheck` runs with `sh`, on macOS a bash 3.2) if any of them changed, and the after numbers (sizes, extraction, benchmarks, the probe node). A check that prints `not installed; skipping` counts as a failure. An after number worse than step 5's, and worse again when run a second time, is a regression (goal 1): it is traced to its commit and made as step 6 makes a finding.

### 8. Maintain this skill

Check every file in `.claude/skills/conflux-maintenance/` against conflux, anchor and the live API as they now stand: Make targets, scripts and paths, the target list and binary names, CI job and action names, the anchor surface map and API routes, the invariants and audit areas, and the trigger description. Fix whatever is stale, missing or dead, including what this run changed. Keep SKILL.md concise. The Project Context and Rules change only on the user's answer to a design question. Commit skill updates on the same branch.

### 9. Finish

Move `VERSION` on, in its own commit: a new major (`1.4.0` → `2.0.0`) if step 2 found a major new feature in anchor that conflux now carries, otherwise a new minor (`1.4.0` → `1.5.0`). It is `MAJOR.MINOR.PATCH`, with no suffix, and `internal/version`'s default `Version` changes with it (`TestVersionMatchesFile`).

Commit on the branch, push it, and open a PR with `--base dev` (`version3` is the default branch, so the base is always named; `branch-flow` fails a PR into `version3` from anything but `dev`). Then watch its CI (`gh pr checks <n> --watch`) until every check is green. Where `gh` is not authenticated, the GitHub MCP tools do the same: `create_pull_request`, `actions_list`/`get_job_logs`, `merge_pull_request`.

- A failure is read from the job's log (`gh run view <run> --log-failed`), fixed on the branch, and re-checked locally with the fixed package's tests. Re-run only the failed job to learn whether a failure repeats; never push for a fresh result. Batch the fixes, audit them as step 6's last point says, run the utility checks, and push once. The loop ends when both hold for one tree: every check green on it, and every change since the audit last ended held to step 6's last point, audited to its end where it changes what the code does and checked for accuracy where it changes wording or form alone. Never weaken a test, a gate or the fork guard to get green.
- A run that failed for the Actions budget, a runner outage or an unreachable API rather than the code is not a failure to fix: say so and do not merge.
- With every check green, confirm from the `integration` log that `service-test` and `integration` booted systemd containers and that `integration` enrolled against api-dev (`enrolling at https://api-dev.veilnet.com.au`), then `gh pr merge <n> --merge`. The merge publishes the pre-release `dev-latest` (`release.yml`); don't trigger one by hand. Never open or merge the PR from `dev` into `version3`: that is the release, and the user's.

Clean up: `docker rm -f cfx-probe`, `git -C "$A" worktree remove --force "$S/anchor"` if one was made, and delete the enrolment output under `$S`. `git -C "$A" status --porcelain` must match the step 1 snapshot. Don't write a report file. End with a brief summary covering:

- the anchor commit synced from and to, and what changed as a result
- live API contract changes found, and what changed as a result
- binaries built and copied, from which source (a local `make release` from anchor's `dev`, or its `dev-latest` pre-release), and anything skipped, with the reason
- the new `VERSION`, and why it is a major or a minor
- before/after numbers, including artifact sizes
- the PR, what its CI caught and how it was fixed, and the merge
- CI/CD changes, and any (such as `release.yml`) a PR run cannot exercise
- breaking changes (CLI, config file, state layout, service)
- dependencies held back for vulnerabilities, and non-critical dependency defects found
- anchor and live API issues flagged, including whether the API was reachable
- guardian flows that couldn't be exercised live
- changes to this skill, including any to its Project Context or Rules and the answer that allowed them
- the design questions asked during the run, and how each was answered
