# conflux: builds and releases

What the shared release skill (`veilnet:release`) needs here. `docs/testing.md`, "Branches", has
the why.

| | dev build | release |
|---|---|---|
| Of | the head of any branch but `version3`, with or without a pull request | `version3`'s tip |
| Published at | the pre-release `dev-latest` | `VERSION`'s tag and `latest` |
| Embeds anchor's | `dev-latest` | `latest` |
| Asked for by | `gh workflow run release.yml -f branch=<name>`, when the owner asks | `gh workflow run release.yml --ref version3 -f release=true`, on the owner's word |

## Before asking

- **A dev build:** the branch holds `version3`'s tip (merge `version3` into it first if not), and
  a run of `ci.yml` passed on its head. With a pull request into `version3`, that is the pull
  request's run. Without one, run it by hand, against the anchor the build embeds:
  `gh workflow run ci.yml --ref <name> -f channel=dev-latest`, and wait for green.
- **A release** is of `version3`'s tip, once a run of `ci.yml` passed on that commit (where none
  has, `gh workflow run ci.yml --ref version3`, and wait for green). A merge publishes nothing.
  `VERSION` moves in the pull request (the maintenance pass's step 9); a release that leaves it
  alone replaces what is at that tag. What goes out: the pull requests merged into `version3`
  since the previous version's tag.
- **Order:** conflux embeds anchor's build. A release embeds anchor's `latest` and a dev build its
  `dev-latest`, as they are when the run fetches them, so anchor's is made first.

## The refusals (`release.yml`'s `asked` job)

| Says | Do |
|---|---|
| both or neither of `release` and `branch` | ask for one |
| `release=true` on a ref other than `version3` | run it with `--ref version3` |
| no successful `ci.yml` run on `version3`'s tip | run CI on it (above), wait for green, ask again |
| the branch is `version3`, or does not exist | name another branch |
| the branch is behind `version3` | merge `version3` into it, let CI pass, ask again |
| no successful `ci.yml` run on the head | run CI on it (above), wait for green, ask again |

## Watch and check

`gh api -X GET repos/veil-net/conflux/actions/workflows/release.yml/runs -f per_page=3`, then the
run's jobs to their end. Then: the release at the tag (`dev-latest`, or `VERSION`'s and `latest`)
targets the commit asked for and has every `conflux-*` asset and `SHA256SUMS`;
`./conflux-linux-amd64 version` from it names that commit, and `channel: dev` for a dev build;
`latest` is the repository's Latest release.
