#!/usr/bin/env bash
#
# Make lint gate: checkmake over every hand-written Makefile and *.mk file, with its
# default rules and limits, against scripts/gates/baselines/make-lint.json. checkmake
# reads checkmake.ini from the working or the home directory, which can disable a rule
# or raise a limit, so the gate gives it an empty config. checkmake reads a .PHONY list
# only on one line, not continued with backslashes. A finding about no line (checkmake
# numbers it below 1) is printed as one about the file.
#
# Usage:  scripts/gates/gate-make-lint.sh [--base-ref REF]          check the tree
#         scripts/gates/gate-make-lint.sh record [--base-ref REF]   shrink the baseline
# record carries the entry of a finding that moved; with --base-ref, also across a
# renamed or copied file, and across a change of the gate's tool alone: the pin that
# go-tools.sh passes, or its format's reader (see formats.py).

set -euo pipefail
cd "$(dirname "$0")/../.."
row=$'{{.FileName}}\t{{if gt .LineNumber 0}}{{.LineNumber}}{{else}}-{{end}}\t{{.Rule}}\t-\t{{.Violation}}'
exec scripts/gates/go-tools.sh ratchet-make "scripts/gates/${0##*/}" checkmake scripts/gates/baselines/make-lint.json \
  "$@" -- checkmake --config /dev/null --format "$row"
