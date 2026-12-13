#!/bin/sh
# Deploys the docs of a release to the gh-pages branch with mike.
#
# usage: docs-release.sh [-L] TAG
#   TAG  release tag vX.Y.Z. The docs are deployed as version X.Y titled X.Y.Z,
#        so each minor keeps the docs of its newest patch.
#   -L   commit to the local gh-pages branch only, without pushing. Without
#        it, docs-publish.sh runs the deploy and pushes it, starting over when
#        another job pushed to gh-pages in the meantime.
#
# The "latest" alias and the default version move to X.Y unless a newer minor
# holds "latest", so a patch release of an older minor does not take them.
# Run it from the repository root with mike and python3 on PATH.
set -eu

usage() {
  echo "usage: $0 [-L] TAG" >&2
  exit 2
}

local_only=0
while getopts L opt; do
  case $opt in
    L) local_only=1 ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] || usage

tag=$1
if ! printf '%s\n' "$tag" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+'; then
  echo "not a release tag vX.Y.Z: $tag" >&2
  exit 2
fi
title=${tag#v}
minor=${title%.*}

if [ "$local_only" = 0 ]; then
  exec "$(dirname "$0")/docs-publish.sh" "$0" -L "$tag"
fi

mike deploy --title "$title" "$minor"

versions=$(mike list --json)
latest=$(printf '%s' "$versions" | python3 -c '
import json, sys
print(next((v["version"] for v in json.load(sys.stdin) if "latest" in v["aliases"]), ""))
')

# Compare numerically by each component, so 1.10 is newer than 1.9.
if [ -z "$latest" ] || python3 -c '
import sys
a, b = (tuple(int(p) for p in v.split(".")) for v in sys.argv[1:])
sys.exit(0 if a >= b else 1)
' "$minor" "$latest"; then
  echo "moving latest from ${latest:-nothing} to $minor"
  mike alias --update-aliases "$minor" latest
  mike set-default latest
else
  echo "keeping latest on $latest, newer than $minor"
fi
