# conflux: builds and releases

What the shared release skill (`veilnet:release`) needs here. `docs/testing.md`, "Branches", has
the why.

| | dev build | release |
|---|---|---|
| Of | the head of any branch but `version3`, with or without a pull request | `version3`'s tip |
| Published at | the pre-release `dev-latest` | `VERSION`'s tag and `latest` |
| Embeds anchor's | `dev-latest` | `latest` |
| Made by | `gh workflow run release.yml -f branch=<name>`, on the owner's word | the owner's merge of a pull request into `version3` |

## Before asking

- **A dev build:** the branch holds `version3`'s tip (merge `version3` into it first if not), and
  a run of `ci.yml` passed on its head. With a pull request into `version3`, that is the pull
  request's run. Without one, run it by hand, against the anchor the build embeds:
  `gh workflow run ci.yml --ref <name> -f channel=dev-latest`, and wait for green.
- **A release** is the merge itself: nothing is asked for. `VERSION` moves in the pull request
  (the maintenance pass's step 9), since the release replaces whatever is at that tag. A hand-run
  on `version3` naming no branch republishes its tip, and only on the owner's word.
- **Order:** conflux embeds anchor's build. A release embeds anchor's `latest` and a dev build its
  `dev-latest`, as they are when the run fetches them, so anchor's is made first.

## The refusals (`release.yml`'s `asked` job)

| Says | Do |
|---|---|
| a direct push, not a merged pull request | nothing: it goes out with the next merge |
| a hand-run with no branch off `version3` | run it on `version3`, or name the branch |
| the branch is `version3`, or does not exist | name another branch |
| the branch is behind `version3` | merge `version3` into it, let CI pass, ask again |
| no successful `ci.yml` run on the head | run CI on it (above), wait for green, ask again |

## Watch and check

`gh api -X GET repos/veil-net/conflux/actions/workflows/release.yml/runs -f per_page=3`, then the
run's jobs to their end. Then: the release at the tag (`dev-latest`, or `VERSION`'s and `latest`)
targets the commit asked for and has every `conflux-*` asset and `SHA256SUMS`;
`./conflux-linux-amd64 version` from it names that commit, and `channel: dev` for a dev build;
`latest` is the repository's Latest release.
