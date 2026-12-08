#!/usr/bin/env bash
#
# Python SDK API gate: griffe check over the public API of fora_sdk, comparing the tree
# with the last release (scripts/gates/api_rules.py), against the shrink-only baseline
# scripts/gates/baselines/api-python.json. Each breakage griffe reports is a finding;
# docs/architecture/adr-004-sdk-api-gates.md states what griffe compares and what it
# does not, and which breaks it allows, one that sdk/python/CHANGELOG.md lists among
# them. A major release is not compared. scripts/gates/api_diff.py runs griffe;
# the pinned griffe is checked by scripts/gates/python-tools.sh. --base-ref reaches
# only the baseline's own shrink check: the API is always compared with the release.
#
# Usage:  scripts/gates/gate-api-python.sh [--base-ref REF]          check the tree
#         scripts/gates/gate-api-python.sh record [--base-ref REF]   shrink the baseline
# A finding names an object, not a line, so an edit elsewhere never moves it. Its
# tool files are the toolchain's, which python-tools.sh passes, griffe's package in
# the lock, its reader, which ratchet.py adds, and the scripts that run it.

set -euo pipefail
cd "$(dirname "$0")/../.."
exec scripts/gates/python-tools.sh ratchet-package "scripts/gates/${0##*/}" griffe \
  scripts/gates/baselines/api-python.json "$@" \
  --tool-file sdk/python/uv.lock#package.griffe \
  --tool-file scripts/gates/api_diff.py --tool-file scripts/gates/api_rules.py \
  -- python3 scripts/gates/api_diff.py python
