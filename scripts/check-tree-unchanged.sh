#!/usr/bin/env bash
#
# Run a command, and fail when it leaves the working tree different from how it
# found it: a tracked file changed, or a file created that git does not ignore.
#
# scripts/ci-local.sh runs the Go tests through it, so a test that writes a
# committed file fails the build whatever API or helper it writes through. An
# emitter only compares (ADR-002 rule 7): on a mismatch vectorio leaves the
# rendering as a .got file, which git ignores, and the test fails on its own.
#
# It compares the tree before and after the command, so edits made before the run
# do not count.
#
# Usage:  scripts/check-tree-unchanged.sh COMMAND [ARG...]
# Exit:   1 when the command changed the tree; otherwise the command's own status.

set -uo pipefail
cd "$(dirname "$0")/.."

if [ "$#" -eq 0 ]; then
  echo "usage: $0 COMMAND [ARG...]" >&2
  exit 2
fi

# paths prints the status of every path git does not ignore.
paths() { git status --porcelain=v1 --untracked-files=all; }

# content prints a hash of the content of every changed or untracked path.
content() {
  { git diff HEAD --binary; git ls-files -z --others --exclude-standard | xargs -0 cat; } |
    git hash-object --stdin
}

before_paths=$(paths)
before_content=$(content)
status=0
"$@" || status=$?
after_paths=$(paths)
after_content=$(content)

if [ "$before_paths" != "$after_paths" ] || [ "$before_content" != "$after_content" ]; then
  echo "::error:: '$*' changed the working tree; a test must leave every file as it found it." >&2
  changed=$(comm -13 <(printf '%s\n' "$before_paths" | sort) <(printf '%s\n' "$after_paths" | sort))
  if [ -n "$changed" ]; then
    printf '%s\n' "$changed" >&2
  else
    echo "a file that was already changed before the run changed again; see git diff HEAD" >&2
  fi
  exit 1
fi
exit "$status"
