#!/usr/bin/env bash
# Put the anchor binaries where //go:embed can find them.
#
# They are not in git: fourteen release builds are about 370 MB, and committing that
# costs it permanently, on every clone, for every refresh. So a build populates
# anchor/bin/ from a local anchor checkout instead.
#
#   make anchor-bins                      from ../anchor
#   make anchor-bins ANCHOR_SRC=/path     from somewhere else
#   make anchor-bins FETCH=1              from anchor's `latest` release, needs ANCHOR_RELEASE_TOKEN
#
# Three sources, in that order of preference. A local release/ is the pinned build and
# wins outright. A local dist/ is the unpinned development cross-build and is taken
# loudly. With neither, FETCH=1 downloads the pinned binaries from anchor's `latest`
# release and verifies every digest -- which is what lets CI, and a fresh
# clone, have the real ones without a checkout of anchor.
#
# That last one needs a credential, because anchor is private and GitHub has no
# releases-only read scope. See internal/anchorrelease for why holding that token in a public
# repository is nonetheless contained.
#
# With no source at all it writes placeholders, which is what lets gofmt, vet,
# staticcheck and the unit tests run on a machine with no access to any of the above. A
# conflux built from placeholders compiles, reports that it carries no anchor binaries,
# and is caught by the size gate in `make dist` -- it cannot be mistaken for a
# shippable build.
set -euo pipefail

# Bash 3.2 as well as newer, because that is the bash a Mac has: no mapfile, and an
# empty array expanded under -u is an error there, hence the ${a[@]+...} forms.

ANCHOR_SRC=${ANCHOR_SRC:-../anchor}
DEST=${DEST:-anchor/bin}

# FETCH=1 asks for anchor's release. Opt-in, because it needs a token that a clone with no
# anchor access does not have.
FETCH=${FETCH:-0}

# Where the release lives. Empty means the fetcher's own defaults, so the values are
# stated once in internal/anchorrelease rather than twice. ANCHOR_API exists so this path
# can be pointed at a stand-in and actually exercised.
ANCHOR_API=${ANCHOR_API:-}
ANCHOR_REPO=${ANCHOR_REPO:-}
ANCHOR_TAG=${ANCHOR_TAG:-}

# Every target conflux embeds a pair for: the Makefile's TARGETS, which `make anchor-bins` hands
# over in this spelling, so the list is written in one place. Run through make, which is the
# only thing that gives it.
read -r -a targets <<<"${TARGETS:?anchor-bins.sh is run by make anchor-bins, which gives it TARGETS}"

# ONLY narrows this run to some of them -- the pairs one platform's build needs, which is
# all a macOS or Windows CI job compiles. Empty means all of them.
read -r -a only <<<"${ONLY:-}"
[ "${#only[@]}" -gt 0 ] || only=("${targets[@]}")

for t in "${only[@]}"; do
  case " ${targets[*]} " in
    *" $t "*) ;;
    *) echo "anchor-bins: ONLY names $t, which is not a target: ${targets[*]}" >&2; exit 1 ;;
  esac
done

# names lists the two binaries each of the given targets embeds.
names() {
  local t ext p
  for t in "$@"; do
    ext=""; case "$t" in windows-*) ext=".exe" ;; esac
    for p in anchord anchorctl; do
      echo "$p-$t$ext"
    done
  done
}

every=()
while IFS= read -r n; do every+=("$n"); done < <(names "${targets[@]}")
want=()
while IFS= read -r n; do want+=("$n"); done < <(names "${only[@]}")
TOTAL=${#want[@]}

mkdir -p "$DEST"

# Clear anything that is not one of the fourteen before writing. Dropping a target
# otherwise leaves its binaries behind in a directory every file of which is a
# candidate for being embedded -- and a stale one is a real binary of the right size,
# so neither the size gate nor the header check would say a word about it. This is
# also what keeps anchoradmin out: it can mint realm roots, it lives beside the other
# two in release/, and nothing below copies a name that is not one of the fourteen.
for f in "$DEST"/*; do
  [ -e "$f" ] || [ -L "$f" ] || continue
  case " ${every[*]} " in
    *" $(basename "$f") "*) ;;
    *) echo "anchor-bins: removing $(basename "$f") -- not a target" >&2; rm -rf "$f" ;;
  esac
done

# And what a fetch that was killed part way left: its temporary files are dotfiles,
# which the glob above does not see, and on the persistent runner nothing else would.
# Only stale ones: a job beside this one sharing the cache may be fetching into it now.
find "$DEST" -maxdepth 1 -name '.anchor-fetch-*' -mmin +60 -exec rm -f {} +

# release/ is the pinned, garbled build users get. dist/ is the unpinned development
# cross-build, which joins any tree and is wrong for anything shipped -- so it is
# accepted, and loudly.
src=""
kind=""
for candidate in release dist; do
  if [ -d "$ANCHOR_SRC/$candidate" ] && [ -n "$(ls -A "$ANCHOR_SRC/$candidate" 2>/dev/null)" ]; then
    src="$ANCHOR_SRC/$candidate"
    kind="$candidate"
    break
  fi
done

placeholder() {
  cat <<'EOF'
conflux: no anchor binaries, and this file is a placeholder so the module compiles.
Run `make anchor-bins ANCHOR_SRC=/path/to/anchor` with a real checkout to replace it.
EOF
}

# No local build, so try anchor's release before giving up. `go run` rather than curl: this
# repository's one stated dependency is Go, and a fresh clone should not have to acquire
# a JSON parser to become buildable. The fetcher imports nothing that embeds anything,
# so it still runs when anchor/bin is empty -- which is the only moment it is wanted.
if [ -z "$src" ] && [ "$FETCH" = 1 ]; then
  echo "anchor-bins: no local anchor build; fetching the pinned binaries from anchor's release" >&2

  # Said here rather than left to the fetcher, because this is the one failure whose
  # remedy is a person setting something up rather than a thing being retried, and it
  # should not arrive looking like a network error.
  if [ -z "${ANCHOR_RELEASE_TOKEN:-}" ]; then
    echo "anchor-bins: ANCHOR_RELEASE_TOKEN is not set, and anchor is a private repository." >&2
    echo "anchor-bins: it needs a GitHub token with Contents: read on veil-net/anchor." >&2
    echo "anchor-bins: CI mints one per job from a GitHub App; locally, export your own." >&2
    echo "anchor-bins: see docs/build.md." >&2
    exit 1
  fi

  args=()
  [ -n "$ANCHOR_API" ] && args+=(-api "$ANCHOR_API")
  [ -n "$ANCHOR_REPO" ] && args+=(-repo "$ANCHOR_REPO")
  [ -n "$ANCHOR_TAG" ] && args+=(-tag "$ANCHOR_TAG")

  wanted=$(IFS=,; echo "${want[*]}")

  if go run ./cmd/anchor-fetch ${args[@]+"${args[@]}"} -dest "$DEST" -want "$wanted"; then
    echo "anchor-bins: $TOTAL/$TOTAL fetched from anchor's release (pinned build)"
    exit 0
  fi

  # No fallback. FETCH=1 is somebody asking for the real binaries, so quietly writing
  # placeholders instead would answer a different question -- and it buries the useful
  # error: the fetcher has just printed which binaries the release is missing, and a
  # fallback puts "anchor/bin holds placeholders" underneath it as the last word.
  echo "anchor-bins: the fetch failed and FETCH=1 asked for real binaries, so this is fatal" >&2
  echo "anchor-bins: drop FETCH=1 to build against placeholders instead" >&2
  exit 1
fi

if [ -z "$src" ]; then
  echo "anchor-bins: no anchor build found under $ANCHOR_SRC (looked for release/ and dist/)" >&2
  echo "anchor-bins: writing placeholders -- this build will NOT produce a working conflux" >&2
  for n in "${want[@]}"; do
    placeholder > "$DEST/$n"
  done
  echo "anchor-bins: $TOTAL placeholders written to $DEST"
  exit 0
fi

if [ "$kind" = dist ]; then
  echo "anchor-bins: using $src, which is an UNPINNED development build." >&2
  echo "anchor-bins: it will join any realm tree. Do not ship a conflux built from it." >&2
fi

# Every file checked before any is copied: a release/ that is half built would otherwise
# leave one build's anchord beside another's anchorctl, which the next make build embeds.
missing=0

for n in "${want[@]}"; do
  if [ ! -f "$src/$n" ]; then
    echo "anchor-bins: missing $src/$n" >&2
    missing=$((missing + 1))
  fi
done

if [ "$missing" != 0 ]; then
  echo "anchor-bins: $missing of $TOTAL are missing from $src, so nothing was copied" >&2
  echo "anchor-bins: build them with 'make release' (pinned) or 'make dist' in the anchor repo" >&2
  exit 1
fi

copied=0

for n in "${want[@]}"; do
  cp -f "$src/$n" "$DEST/$n"
  chmod 0755 "$DEST/$n"
  copied=$((copied + 1))
done

echo "anchor-bins: $copied/$TOTAL copied from $src ($kind)"
