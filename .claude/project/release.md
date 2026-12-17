# conflux: builds and releases

What the shared release skill (`veilnet:release`) needs here. `docs/testing.md`, "Branches", has
the why.

| | dev build | release |
|---|---|---|
| Of | the head of any branch but `main`, with or without a pull request | `main`'s tip |
| Published at | the pre-release `dev-latest` | `VERSION`'s tag and `latest` |
| Embeds anchor's | `dev-latest` | `latest` |
| Image (`ghcr.io/veil-net/conflux`, by `image.yml`) | `dev-latest` | `VERSION`'s and `latest` |
| Asked for by | `gh workflow run release.yml --ref main -f branch=<name>`, when the owner asks | `gh workflow run release.yml --ref main -f release=true`, on the owner's word |

## Before asking

- **A dev build:** the branch holds `main`'s tip (merge `main` into it first if not), and
  a run of `ci.yml` passed on its head. With a pull request into `main`, that is the pull
  request's run. Without one, run it by hand, against the anchor the build embeds:
  `gh workflow run ci.yml --ref <name> -f channel=dev-latest`, and wait for green.
- **A release** is of `main`'s tip, once a run of `ci.yml` passed on that commit (where none
  has, `gh workflow run ci.yml --ref main`, and wait for green). For a breaking-protocol
  bootstrap release where `genesis` itself needs the new conflux release before `integration`
  can pass, the owner may explicitly ask for `-f release=true -f force=true` on `main` to skip
  the passed-CI gate. A merge publishes nothing.
  `VERSION` moves in the pull request (the maintenance pass's step 9); a release that leaves it
  alone replaces what is at that tag. What goes out: the pull requests merged into `main`
  since the previous version's tag.
- **Order:** conflux embeds anchor's build. A release embeds anchor's `latest` and a dev build its
  `dev-latest`, as they are when the run fetches them, so anchor's is made first.

## The refusals (`release.yml`'s `asked` job)

| Says | Do |
|---|---|
| both or neither of `release` and `branch` | ask for one |
| `force=true` without `release=true` | only valid with `-f release=true` on `main` |
| `release=true` on a ref other than `main` | run it with `--ref main` |
| no successful `ci.yml` run on `main`'s tip | run CI on it (above), wait for green, ask again |
| a dev build asked on a ref other than `main` | run it with `--ref main` |
| the branch is `main`, or does not exist | name another branch |
| the branch is behind `main` | merge `main` into it, let CI pass, ask again |
| no successful `ci.yml` run on the head | run CI on it (above), wait for green, ask again |

## The container image

`release.yml`'s last job calls `image.yml`, which makes `ghcr.io/veil-net/conflux` from the
release it just published: the release's own Linux builds, held to `SHA256SUMS` and their
attestation, nothing compiled. A failure there leaves the release published; to make the image
of a release already out without building it again, `gh workflow run image.yml --ref main -f
release=latest` (or `dev-latest`), on the owner's word as any build is. It takes only builds that `release.yml` made on `main`: a
release or dev build made before that rule (1.2.1 as first released, from `version3`; the
`dev-latest` of 1.2.0) is refused, and needs building again before its image can be made. A run of `image.yml` that waits
behind another is cancelled by a third; run it again the same way. The package's
visibility is the owner's, set once in its settings on GitHub.

## Watch and check

`gh api -X GET repos/veil-net/conflux/actions/workflows/release.yml/runs -f per_page=3`, then the
run's jobs to their end. Then: the release at the tag (`dev-latest`, or `VERSION`'s and `latest`)
targets the commit asked for and has every `conflux-*` asset and `SHA256SUMS`;
`./conflux-linux-amd64 version` from it names that commit, with a `dev build:` line for a dev build;
`latest` is the repository's Latest release; the `image` job is green and the image's tags
(`VERSION`'s and `latest`, or `dev-latest`) name the digest its summary gives, whose `conflux
version` names that commit.
