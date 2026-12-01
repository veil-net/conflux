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

- **`version3` is the one long-lived branch.** Every other branch is cut from an up-to-date
  `version3` (`git switch version3 && git pull --ff-only origin version3`) and ends at its pull
  request. `main` exists on the remote and is not used.
- **Open the pull request against `version3`** (`gh pr create --base version3`). `ci.yml` and
  `branch-flow` run on it; `branch-flow` fails one into any other base, and one from a fork.
- **CI green before a merge, and the merge is the owner's.** The merge is the release:
  `VERSION`'s tag and `latest`, with anchor's `latest` embedded.
- **A dev build only when asked.** Of any branch but `version3`, with or without a pull request,
  once CI has passed on its head: the pre-release `dev-latest`, with anchor's `dev-latest`
  embedded, which nothing installs unless asked for it by name. `.claude/project/release.md` has
  how.
- **Nothing is pushed to `version3` directly.** A pushed commit publishes nothing, and goes out
  with the next merge.
- **Name refs in full** where a command could take a branch or a tag: `refs/heads/version3`,
  `refs/tags/latest`. `latest` and `dev-latest` are releases, here and in anchor, not branches.
- **Dependencies move in the maintenance pass**, on a branch from `version3`, like any other
  change. No bot proposes them.
