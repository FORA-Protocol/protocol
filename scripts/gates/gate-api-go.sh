#!/usr/bin/env bash
#
# Go API gate: golang.org/x/exp/apidiff over every package of the module but the
# internal, main and generated ones, comparing the tree with the last release
# (scripts/gates/api_rules.py), against the shrink-only baseline
# scripts/gates/baselines/api-go.json. Each incompatible change apidiff reports is a
# finding, and so is a module path that does not fit the major of the version in
# the release manifest; docs/architecture/adr-004-sdk-api-gates.md states what is
# allowed, a break that sdk/go/CHANGELOG.md lists among it. A major release is not
# compared. scripts/gates/api_diff.py builds and runs
# scripts/gates/goapi, a Go module of its own whose go.mod pins its libraries, so
# they are not requirements of the published module. --base-ref reaches
# only the baseline's own shrink check: the API is always compared with the release.
#
# Usage:  scripts/gates/gate-api-go.sh [--base-ref REF]          check the tree
#         scripts/gates/gate-api-go.sh record [--base-ref REF]   shrink the baseline
# A finding names a package, not a line, so an edit elsewhere never moves it. Its
# tool files are the command and its pins, its reader, which ratchet.py adds, and the
# scripts that run it, each passed with --tool-file below.

set -euo pipefail
cd "$(dirname "$0")/../.."
exec scripts/gates/go-tools.sh ratchet-api "scripts/gates/${0##*/}" goapi scripts/gates/baselines/api-go.json \
  "$@" --tool-file scripts/gates/goapi/main.go --tool-file scripts/gates/goapi/packages.go \
  --tool-file scripts/gates/goapi/go.mod --tool-file scripts/gates/goapi/go.sum \
  --tool-file scripts/gates/api_diff.py --tool-file scripts/gates/api_rules.py \
  -- python3 scripts/gates/api_diff.py go
