#!/usr/bin/env bash
#
# Say whether a pull request goes where this repository's branches allow, from where it may.
#
#   BASE=version3 HEAD_REF=feature/x HEAD_REPO=veil-net/conflux REPO=veil-net/conflux \
#     RELEASE=version3 ./scripts/branch-flow.sh
#
# Run by branch-flow.yml on pull_request_target, in a checkout of the base branch: this is the
# base's own copy, and nothing of the pull request is checked out, built or run. The branch
# (docs/testing.md, "Branches"):
#
#   - RELEASE is the one long-lived branch: a feature or maintenance branch is cut from it and
#     its pull request is opened against it, from this repository, never from a fork.
#
# Each refusal names what to do instead. Fails, rather than skips, on every other base: a skipped
# required check counts as passing.
set -euo pipefail

: "${BASE:?}" "${HEAD_REF:?}" "${HEAD_REPO:?}" "${REPO:?}" "${RELEASE:?}"

die() { echo "::error::branch-flow: $*" >&2; exit 1; }

[ "$HEAD_REPO" = "$REPO" ] ||
  die "this pull request is from $HEAD_REPO, a fork. A change reaches $REPO from a branch of $REPO itself, cut from $RELEASE."
[ "$BASE" = "$RELEASE" ] ||
  die "a pull request goes into $RELEASE, and this one goes into $BASE. Retarget it to $RELEASE."
echo "branch-flow: $HEAD_REF into $RELEASE"
