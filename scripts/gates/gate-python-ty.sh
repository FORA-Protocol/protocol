#!/usr/bin/env bash
#
# Python ty gate: ty (a second type checker beside mypy, gate-python-types.sh) over the hand-written Python, against
# scripts/gates/baselines/python-ty.json. The files are the ones
# scripts/gates/scope.py lists, the pinned ty is checked by
# scripts/gates/python-tools.sh, and the settings are in ty.toml.
#
# Usage:  scripts/gates/gate-python-ty.sh [--base-ref REF]          check the tree
#         scripts/gates/gate-python-ty.sh record [--base-ref REF]   shrink the baseline
# record carries the entry of a finding that moved; with --base-ref, also across a
# renamed or copied file, and across a change of the gate's tool alone: a file passed
# with --tool-file below, a pin that python-tools.sh passes, or its format's reader (see formats.py).

set -euo pipefail
cd "$(dirname "$0")/../.."
exec scripts/gates/python-tools.sh ratchet "scripts/gates/${0##*/}" ty scripts/gates/baselines/python-ty.json \
  "$@" --tool-file ty.toml \
  -- ty check --config-file ty.toml --output-format gitlab --no-progress
