#!/bin/sh
# Runs a command that commits to the local gh-pages branch, then pushes it.
#
# usage: docs-publish.sh COMMAND [ARG...]
#
# The local gh-pages branch starts from the remote one. When the push is
# rejected because another job pushed to gh-pages in the meantime, it starts
# over from the new remote branch and runs COMMAND again, up to 3 attempts.
# Run it from the repository root with remote "origin".
set -eu

if [ $# -eq 0 ]; then
  echo "usage: $0 COMMAND [ARG...]" >&2
  exit 2
fi

max_attempts=3
attempt=1
while :; do
  git fetch --depth=1 origin +gh-pages:refs/remotes/origin/gh-pages
  git branch -f gh-pages origin/gh-pages
  "$@"
  if git push origin gh-pages; then
    exit 0
  fi
  if [ "$attempt" -ge "$max_attempts" ]; then
    echo "pushing gh-pages failed $max_attempts times" >&2
    exit 1
  fi
  attempt=$((attempt + 1))
  echo "push rejected; starting over from origin/gh-pages (attempt $attempt of $max_attempts)" >&2
done
