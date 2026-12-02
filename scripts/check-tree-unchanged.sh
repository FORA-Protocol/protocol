#!/usr/bin/env bash
#
# Run a command, and fail when it leaves the working tree different from how it
# found it: a file that git does not ignore changed, created or removed.
#
# scripts/ci-local.sh runs the Go tests through it, with -count=1 so that no result
# comes from the test cache, and a test that leaves a committed file changed, a
# corpus included, fails the build whatever it writes through. A write the test
# undoes before it ends leaves nothing to see, and neither does a write to a file
# that matches .gitignore and was staged with git add -f but never committed: the
# index starts from HEAD, which does not hold it. An emitter only compares (ADR-002
# rule 7): on a mismatch vectorio leaves the rendering as a .got file, which git
# ignores, and the test fails on its own.
#
# It records the tree as git sees it, before and after the command, in a temporary
# index read from HEAD (git read-tree, git add -A, then git write-tree), so edits made
# before the run do not count, git diff-tree names each path the command changed, and
# the real index, with any assume-unchanged or skip-worktree flags in it, is neither
# read nor written.
#
# Usage:  scripts/check-tree-unchanged.sh COMMAND [ARG...]
# Exit:   2 on a usage error or when git cannot record the tree; 1 when the command
#         changed the tree; otherwise the command's own status.

set -uo pipefail
cd "$(dirname "$0")/.."

if [ "$#" -eq 0 ]; then
  echo "usage: $0 COMMAND [ARG...]" >&2
  exit 2
fi

dir=$(mktemp -d) || exit 2
trap 'rm -rf "$dir"' EXIT

# tree prints the id of a tree object holding every path git does not ignore, as it
# is in the working tree.
tree() {
  local base=HEAD
  git rev-parse -q --verify HEAD >/dev/null || base=--empty
  GIT_INDEX_FILE="$dir/index" git read-tree "$base" &&
    GIT_INDEX_FILE="$dir/index" git add -A . &&
    GIT_INDEX_FILE="$dir/index" git write-tree
}

refuse() {
  echo "::error:: check-tree-unchanged: git cannot record the working tree" >&2
  exit 2
}

before=$(tree) || refuse
status=0
"$@" || status=$?
after=$(tree) || refuse

if [ "$before" != "$after" ]; then
  echo "::error:: '$*' changed the working tree; a test must leave every file as it found it:" >&2
  git diff-tree -r --name-status "$before" "$after" >&2
  exit 1
fi
exit "$status"
