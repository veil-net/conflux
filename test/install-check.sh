#!/bin/sh
# Run install.sh on stdin (as `curl ... | sh` gives it) against the published release of
# ${CONFLUX_VERSION:-latest}, retrying while the release is still being published ("could not
# download"), then verify /usr/local/bin/conflux is on PATH, runs `conflux version`, and that
# running install.sh a second time finds the release already installed. POSIX sh.
set -eu

installer=${1:-$(dirname "$0")/../install.sh}
tag=${CONFLUX_VERSION:-latest}

fail() { echo "$*" >&2; exit 1; }

# Asked again while it says it could not download the release, which may be being published
# (a dev build deletes dev-latest and publishes it again): twenty tries at most, fifteen
# seconds apart. Any other refusal fails at once.
tries=0
until out=$(sh < "$installer" 2>&1); do
  printf '%s\n' "$out" >&2
  tries=$((tries + 1))
  case $out in
    *'could not download'*) [ "$tries" -lt 20 ] || fail "install.sh could not download the $tag release in twenty tries" ;;
    *) fail "install.sh did not install the $tag release" ;;
  esac
  sleep 15
done
printf '%s\n' "$out"

[ "$(command -v conflux)" = /usr/local/bin/conflux ] ||
  fail "conflux is $(command -v conflux || echo nowhere) on PATH, not /usr/local/bin/conflux"

conflux version || fail "the conflux install.sh installed does not run"

again=$(sh < "$installer") || fail "install.sh, run again, failed"
printf '%s\n' "$again"
case $again in
  *"is already the $tag release"*) ;;
  *) fail "install.sh, run again, did not find the $tag release already installed" ;;
esac
