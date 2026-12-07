#!/usr/bin/env bash
#
# The Go lint and format gates' tool, golangci-lint, and the Make lint gate's,
# checkmake, which the go command installs too, each pinned here, and the steps the
# Go gates share. golangci-lint carries its own formatters, so this one pin covers the
# formatters .golangci.yml enables as well as its linters. The Go API gate's tool,
# scripts/gates/goapi, is pinned by its own go.mod; the inline-suppression gate's Go
# comment reader, scripts/gates/gocomments, needs only the standard library.
#
# The repository has three Go modules, listed once, in GO_MODULES below: the
# published module at the root, and two commands of the gates, each a module of its
# own so that nothing of theirs is a requirement of the published one: the Go API
# gate's (scripts/gates/goapi) and the inline-suppression gate's comment reader
# (scripts/gates/gocomments). The go command's `./...` stops at a module's edge, so
# the lint gate runs golangci-lint in each module, with the root's .golangci.yml; the
# format gate's `golangci-lint fmt ./...` walks the directories and reads all three.
#
# Usage:
#   scripts/gates/go-tools.sh modules
#       Print the directory of each Go module, one per line.
#   scripts/gates/go-tools.sh each-module CMD...
#       Run CMD in the directory of each Go module, in turn, and exit with the
#       highest exit code a run had.
#   scripts/gates/go-tools.sh check
#       Exit 1 and print the install command unless the pinned golangci-lint
#       is on PATH.
#   scripts/gates/go-tools.sh install
#       Install the pinned golangci-lint and checkmake (.github/workflows/gates.yml
#       runs this).
#   scripts/gates/go-tools.sh ratchet GATE FORMAT BASELINE [record] [ARG...] -- CMD...
#       Run `check`, then CMD through ratchet.py for the gate script GATE, with
#       FORMAT and BASELINE, and the toolchain's TOOL_FILES. A first ARG of
#       `record` shrinks the baseline; the other ARGs, such as --base-ref REF and
#       the gate's own --tool-file FILE, go to ratchet.py.
#       gate-go-format.sh and gate-go-lint.sh run this.
#   scripts/gates/go-tools.sh ratchet-api GATE FORMAT BASELINE [record] [ARG...] -- CMD...
#       The same without the golangci-lint check: gate-api-go.sh runs goapi, which
#       the go command builds with the pins of goapi's own go.mod.
#   scripts/gates/go-tools.sh ratchet-make GATE FORMAT BASELINE [record] [ARG...] -- CMD...
#       The same with the check of the pinned checkmake instead, and the hand-written
#       Make files appended to CMD: gate-make-lint.sh runs this.

set -euo pipefail
cd "$(dirname "$0")/../.."
source scripts/gates/tool-helper.sh

GOLANGCI_LINT_VERSION=2.12.2
GOLANGCI_LINT_MODULE=github.com/golangci/golangci-lint/v2/cmd/golangci-lint
CHECKMAKE_VERSION=0.3.2
CHECKMAKE_MODULE=github.com/checkmake/checkmake/cmd/checkmake
# The tool files of the Go toolchain, which gate_ratchet passes for every Go gate:
# this script, which holds the pins.
TOOL_FILES=(
  --tool-file scripts/gates/go-tools.sh
)
GO_MODULES=(. scripts/gates/goapi scripts/gates/gocomments)

check() {
  local have
  have=$(golangci-lint version --short 2>/dev/null || echo 'not installed')
  if [ "$have" != "$GOLANGCI_LINT_VERSION" ]; then
    gate_refuse go-tools.sh "golangci-lint is ${have}, the Go gates pin ${GOLANGCI_LINT_VERSION}"
  fi
}

# checkmake's --version is empty in a `go install` build, so the version is the one
# the go command recorded in the binary.
check_make() {
  local path have='not installed'
  if path=$(command -v checkmake); then
    have=$(go version -m "$path" | while read -r kind _ version _; do
      if [ "$kind" = mod ]; then echo "${version#v}"; fi
    done)
  fi
  if [ "$have" != "$CHECKMAKE_VERSION" ]; then
    gate_refuse go-tools.sh "checkmake is ${have}, the Make gate pins ${CHECKMAKE_VERSION}"
  fi
}

usage="usage: $0 modules|each-module CMD...|check|install|ratchet|ratchet-api|ratchet-make GATE FORMAT BASELINE [record] [ARG...] -- CMD..."
case "${1:-}" in
  modules)
    printf '%s\n' "${GO_MODULES[@]}"
    ;;
  each-module)
    [ "$#" -ge 2 ] || { echo "$usage" >&2; exit 2; }
    shift
    worst=0
    for module in "${GO_MODULES[@]}"; do
      code=0
      (cd "$module" && "$@") || code=$?
      [ "$code" -le "$worst" ] || worst=$code
    done
    exit "$worst"
    ;;
  check)
    check
    ;;
  install)
    go install "${GOLANGCI_LINT_MODULE}@v${GOLANGCI_LINT_VERSION}"
    go install "${CHECKMAKE_MODULE}@v${CHECKMAKE_VERSION}"
    ;;
  ratchet)
    [ "$#" -ge 4 ] || { echo "$usage" >&2; exit 2; }
    check
    GOLANGCI_LINT_CACHE=$(golangci_lint_cache)
    export GOLANGCI_LINT_CACHE
    shift
    gate_ratchet "$@"
    ;;
  ratchet-api)
    [ "$#" -ge 4 ] || { echo "$usage" >&2; exit 2; }
    shift
    gate_ratchet "$@"
    ;;
  ratchet-make)
    [ "$#" -ge 4 ] || { echo "$usage" >&2; exit 2; }
    check_make
    # With no file, checkmake prints its help and exits 0, which would read as clean.
    # Read line by line rather than with mapfile, which the bash 3.2 of macOS lacks.
    files=()
    listed=$(python3 scripts/gates/scope.py files --language make)
    [ -n "$listed" ] || { echo "go-tools.sh: scope.py listed no Make file" >&2; exit 1; }
    while IFS= read -r f; do files+=("$f"); done <<<"$listed"
    shift
    gate_ratchet "$@" "${files[@]}"
    ;;
  *)
    echo "$usage" >&2
    exit 2
    ;;
esac
