# conflux: the maintenance workflow

conflux's own steps, numbered as they run. They are the shared maintenance skill's
(`veilnet:maintenance`) with conflux's additions: steps 1 and 2 are its sync, with anchor and the
live API besides; step 3 rebuilds the embedded binaries; steps 4 to 6 are its dependencies,
baseline and audit; step 7 its local checks; step 8 its rule 8; step 9 its final verification
and finish. Where this file and the shared skill differ, this file holds; the audit's rounds are
the shared skill's `audit-rounds.md`.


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
   `git fetch origin && git switch version3 && git pull --ff-only origin version3 && git switch -c maintenance/$(date +%F)` (add `-2`, `-3` if the name is taken), or the branch the session assigns, started from that same commit. Never `version3`, the release branch, which takes only `dev`, nor `main`, which exists on the remote and is not used.
2. **Anchor.** conflux's release embeds anchor's `latest`, so the commit synced is the one anchor's `latest` release was built from. No `$A/.git` means stop and say so. Record `git -C "$A" status --porcelain` (compared again at the end) and the commit `anchor/bin`'s binaries name (the synced-from commit). Then `git -C "$A" fetch origin --tags --force`, and build from a detached worktree, so anchor's checkout is never moved: `git -C "$A" worktree add --detach "$S/anchor" 'refs/tags/latest^{commit}'`, and set `AS=$S/anchor`.
   - Record `git -C "$AS" rev-parse HEAD` as the synced-to commit.
3. **Live API.** Fetch the schema: `curl -fsS --max-time 15 "$API/docs/swagger-ui-init.js" -o "$S/swagger-ui-init.js"`, then extract `swaggerDoc` into `$S/openapi.json` (snippet in [reference.md § Live API](reference.md#live-traveller-api)). If the API is unreachable, note it, skip the live comparison and every live-API test (`make integration`, the probe node, live baseline numbers), and flag it. Never point conflux at another host to work around it.

### 2. Sync with anchor and the live API (before dependencies)

1. Diff anchor's current surface against what conflux uses, using the map in [reference.md § Anchor surface](reference.md#anchor-surface-map): anchorctl commands, subcommands and flags; output formats and metric names the parsers read; daemon config, mode and exit rules; manifest/credential format and version; taint, IPv4 prefix, proxy spec and uplink rules; `make release`/`make dist` output names and targets; the layout of anchor's `latest` release and its digest manifest; the Go version. Note any major new feature: it decides step 9's version.
2. Diff the live schema's alpha enrolment, alpha renewal and guardian manifest/bearer contracts (routes, methods, payloads, status codes, error shapes, window lengths) against `internal/enrol`, its `httptest` fixtures, `config.DefaultAPIBaseURL`, and `docs/credentials.md`, `docs/config.md`, `docs/commands.md`.
3. Confirm the alpha flow for real with **one** anonymous enrolment. The checks are in [reference.md § Live API](reference.md#live-traveller-api). The enrolment response is a live identity: keep it only under `$S` and delete it at the end. The one renewal needs an AnchorID, which only a started anchor reports, so it happens as `conflux renew` on the step 3 probe node.
4. Adapt code, tests, `httptest` fixtures, scripts, CI and docs to match. Adopt breaking changes directly. Regenerate argv goldens with `make golden`, then review `git diff internal/anchorctl/testdata/` so every change is intended.
5. If anchor or the live API looks wrong, don't work around it in conflux; flag it. If either contradicts the context above, that is a design question.

The checks that need the real binaries (flag cross-check, shadowing, collisions) are tests CI runs on the PR, with the binaries from anchor's `latest` release, since the PR goes into `version3`.

### 3. Build and copy the binaries from anchor

1. **Pin.** `make release` reads `$(GENESIS_DIR)/genesis.pin` (default `genesis/`) and **mints a brand-new genesis if that file is missing**, so it must never run without the pin in place.
   - The pin is the realm the dev API's genesis derives to, computed from the step 2 enrolment's `genesis` (snippet in [reference.md § Live API](reference.md#live-traveller-api)). It starts with `realm`. It is not production's, on purpose: the pass's own build is pinned to the dev tree, so its probe node enrols at the dev API and never in production.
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
4. **Fallback.** Use this only when the pin or `make release` is unavailable, and only where anchor's `dev-latest` is a build of the synced commit. Fetch anchor's `dev-latest` pre-release into scratch first, so `anchor/bin/` stays untouched unless it qualifies:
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

Check CLAUDE.md and every file in `.claude/project/` against conflux, anchor and the live API as they now stand: Make targets, scripts and paths, the target list and binary names, CI job and action names, the anchor surface map and API routes, the invariants and audit areas, and the trigger description. Fix whatever is stale, missing or dead, including what this run changed. Keep them concise; a change the shared skills need is proposed to veil-net/claude-skills by pull request. The Project Context and Rules change only on the user's answer to a design question. Commit skill updates on the same branch.

### 9. Finish

Move `VERSION` on, in its own commit: a new major (`1.4.0` → `2.0.0`) if step 2 found a major new feature in anchor that conflux now carries, otherwise a new minor (`1.4.0` → `1.5.0`). It is `MAJOR.MINOR.PATCH`, with no suffix, and `internal/version`'s default `Version` changes with it (`TestVersionMatchesFile`).

Commit on the branch, push it, and open a PR with `--base version3` (`branch-flow` fails a PR into any other base). Then watch its CI (`gh pr checks <n> --watch`) until every check is green. Where `gh` is not authenticated, the GitHub MCP tools do the same: `create_pull_request`, `actions_list`/`get_job_logs`.

- A failure is read from the job's log (`gh run view <run> --log-failed`), fixed on the branch, and re-checked locally with the fixed package's tests. Re-run only the failed job to learn whether a failure repeats; never push for a fresh result. Batch the fixes, audit them as step 6's last point says, run the utility checks, and push once. The loop ends when both hold for one tree: every check green on it, and every change since the audit last ended held to step 6's last point, audited to its end where it changes what the code does and checked for accuracy where it changes wording or form alone. Never weaken a test, a gate or the fork guard to get green.
- A run that failed for the Actions budget, a runner outage or an unreachable API rather than the code is not a failure to fix: say so and do not merge.
- With every check green, confirm from the `integration` log that `service-test` and `integration` booted systemd containers and that `integration` enrolled against the production API (`enrolling at https://api.veilnet.com.au`), then mark the PR ready. Its merge is the release (`release.yml`), and the user's: never merge it, and ask for no dev build of the branch unless the user does (`.claude/project/release.md`).

Clean up: `docker rm -f cfx-probe`, `git -C "$A" worktree remove --force "$S/anchor"` if one was made, and delete the enrolment output under `$S`. `git -C "$A" status --porcelain` must match the step 1 snapshot. Don't write a report file. End with a brief summary covering:

- the anchor commit synced from and to, and what changed as a result
- live API contract changes found, and what changed as a result
- binaries built and copied, from which source (a local `make release` of the commit anchor's `latest` names, or its `dev-latest` pre-release), and anything skipped, with the reason
- the new `VERSION`, and why it is a major or a minor
- before/after numbers, including artifact sizes
- the PR, what its CI caught and how it was fixed
- CI/CD changes, and any (such as `release.yml`) a PR run cannot exercise
- breaking changes (CLI, config file, state layout, service)
- dependencies held back for vulnerabilities, and non-critical dependency defects found
- anchor and live API issues flagged, including whether the API was reachable
- guardian flows that couldn't be exercised live
- changes to this skill, including any to its Project Context or Rules and the answer that allowed them
- the design questions asked during the run, and how each was answered
