# conflux: branches and releases

These hold for every change, by anyone, and the skills follow them too. docs/testing.md,
"Branches", has the why.

**Skills.** The maintenance, feature and release skills are shared by every VeilNet repository:
`veilnet:maintenance`, `veilnet:feature` and `veilnet:release`, from the `veilnet` plugin in
veil-net/claude-skills, which `.claude/settings.json` enables. What is conflux's own is in
`.claude/project/`: `context.md` (the project context and rules), `standards.md` (the audit
goals, CI/CD rules and invariants), `reference.md` (layout, commands, the anchor surface, CI, the
live API, the probe node), `workflow.md` (conflux's maintenance steps, which hold where they say
more than the shared skill) and `release.md` (builds and releases). Where they say more than a
shared skill, or otherwise, they hold. A change a shared skill needs goes to
veil-net/claude-skills by pull request.

- **`main` is the one long-lived branch.** Every other branch is cut from an up-to-date
  `main` (`git switch main && git pull --ff-only origin main`) and ends at its pull
  request.
- **Open the pull request against `main`** (`gh pr create --base main`). `ci.yml` and
  `branch-flow` run on it; `branch-flow` fails one into any other base. Community fork PRs
  targeting `main` are accepted and run the offline hosted `fork-check` job (no secrets, no
  live API); full self-hosted and live-API CI stays maintainer-run on a branch of this
  repository.
- **CI green before a merge, and the merge is the owner's.** A merge publishes nothing.
- **Build only when asked**, through the release skill with `.claude/project/release.md`. A
  release of `main`'s tip (`VERSION`'s tag and `latest`, with anchor's `latest` embedded)
  only on the owner's word; a dev build of any other branch, with or without a pull request (the
  pre-release `dev-latest`, with anchor's `dev-latest` embedded, which nothing installs unless
  asked for it by name) only when the owner asks. Either only of a commit CI has passed.
- **Nothing is pushed to `main` directly.**
- **Name refs in full** where a command could take a branch or a tag: `refs/heads/main`,
  `refs/tags/latest`. `latest` and `dev-latest` are releases, here and in anchor, not branches.
- **Dependencies move in the maintenance pass**, on a branch from `main`, like any other
  change. No bot proposes them.
