#!/usr/bin/env bash
#
# Go API gate: gorelease over every package of the module but the internal and main
# ones, comparing the tree with the last release (scripts/gates/api_rules.py), against
# the shrink-only baseline scripts/gates/baselines/api-go.json. Each incompatible
# change gorelease reports is a finding, and so is each reason it refuses the release;
# docs/architecture/adr-004-sdk-api-gates.md states what is allowed. A major release
# is not compared, and gorelease refuses one whose module path lacks its major's
# suffix. scripts/gates/api_diff.py runs gorelease; the pinned gorelease is checked by
# scripts/gates/go-tools.sh. --base-ref reaches only the baseline's own shrink check:
# the API is always compared with the release.
#
# Usage:  scripts/gates/gate-api-go.sh [--base-ref REF]          check the tree
#         scripts/gates/gate-api-go.sh record [--base-ref REF]   shrink the baseline
# A finding names a package, not a line, so an edit elsewhere never moves it. Its
# tool files are the gorelease pin, which go-tools.sh passes, its reader, which
# ratchet.py adds, and the scripts passed with --tool-file below, which run it.

set -euo pipefail
cd "$(dirname "$0")/../.."
exec scripts/gates/go-tools.sh ratchet "scripts/gates/${0##*/}" gorelease scripts/gates/baselines/api-go.json \
  "$@" --tool-file scripts/gates/api_diff.py --tool-file scripts/gates/api_rules.py \
  -- python3 scripts/gates/api_diff.py go
