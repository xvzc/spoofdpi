#!/bin/sh
# Deletes all but the newest numbered docs versions from the gh-pages branch
# with mike. Versions that are not numbers, such as dev, and the version that
# holds the "latest" alias are never deleted.
#
# usage: docs-prune.sh [-n] [-L] [KEEP]
#   KEEP  how many numbered versions to keep, newest first (default 10).
#   -n    only print the versions that would be deleted.
#   -L    commit to the local gh-pages branch only, without pushing. Without
#         it, docs-publish.sh runs the deletion and pushes it, starting over
#         when another job pushed to gh-pages in the meantime.
#
# Run it from the repository root with mike and python3 on PATH.
set -eu

usage() {
  echo "usage: $0 [-n] [-L] [KEEP]" >&2
  exit 2
}

dry_run=0
local_only=0
while getopts nL opt; do
  case $opt in
    n) dry_run=1 ;;
    L) local_only=1 ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))
[ $# -le 1 ] || usage
keep=${1:-10}
case $keep in
  '' | *[!0-9]*) usage ;;
esac

if [ "$dry_run" = 0 ] && [ "$local_only" = 0 ]; then
  exec "$(dirname "$0")/docs-publish.sh" "$0" -L "$keep"
fi

versions=$(mike list --json)
# Sort numerically by each component, so 1.10 is newer than 1.9.
old=$(printf '%s' "$versions" | python3 -c '
import json, re, sys
keep = int(sys.argv[1])
versions = json.load(sys.stdin)
numbered = [v["version"] for v in versions
            if re.fullmatch(r"\d+(\.\d+)*", v["version"])]
numbered.sort(key=lambda v: tuple(int(p) for p in v.split(".")), reverse=True)
latest = {v["version"] for v in versions if "latest" in v["aliases"]}
print(" ".join(v for v in numbered[keep:] if v not in latest))
' "$keep")

if [ -z "$old" ]; then
  echo "nothing to delete (keeping $keep)"
  exit 0
fi
if [ "$dry_run" = 1 ]; then
  echo "would delete: $old"
  exit 0
fi
echo "deleting: $old"
# $old holds version names without spaces; split it into one argument each.
# shellcheck disable=SC2086
mike delete $old
