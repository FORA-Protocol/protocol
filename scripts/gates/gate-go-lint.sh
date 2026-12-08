#!/usr/bin/env bash
#
# Go lint gate: the linters in .golangci.yml over every hand-written Go package
# of each Go module (scripts/gates/go-tools.sh lists them) and its tests, the corpus
# emitters included, against the
# shrink-only baseline scripts/gates/baselines/go-lint.json. Formatting findings
# are left to gate-go-format.sh.
#
# Usage:  scripts/gates/gate-go-lint.sh [--base-ref REF]          check the tree
#         scripts/gates/gate-go-lint.sh record [--base-ref REF]   shrink the baseline
# record carries the entry of a finding that moved; with --base-ref, also across a
# renamed or copied file, and across a change of the gate's tool alone: a file passed
# with --tool-file below, a pin that go-tools.sh passes, or its format's reader (see formats.py).

set -euo pipefail
cd "$(dirname "$0")/../.."
exec scripts/gates/go-tools.sh ratchet "scripts/gates/${0##*/}" golangci-lint scripts/gates/baselines/go-lint.json \
  "$@" --tool-file .golangci.yml \
  -- scripts/gates/go-tools.sh each-module \
  golangci-lint run --config "$PWD/.golangci.yml" --output.json.path=stdout --show-stats=false ./...
