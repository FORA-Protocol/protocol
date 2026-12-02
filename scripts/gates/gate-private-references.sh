#!/usr/bin/env bash
#
# Private-reference gate: every tracked text file and path, the documentation site
# and the generated code included, against
# scripts/gates/baselines/private-references.json. This repository is public, so no
# tracked file may point at something a reader cannot open. The kinds of reference
# it refuses are listed, once, in the docstring of scripts/gates/private_references.py.
# There is no exception list: the baseline is empty, and CI refuses a baseline that
# gains an entry.
#
# Usage:  scripts/gates/gate-private-references.sh [--base-ref REF]   check the tree
#         scripts/gates/gate-private-references.sh record [--base-ref REF]
#                                                    record the (empty) baseline

set -euo pipefail
cd "$(dirname "$0")/../.."
exec python3 scripts/gates/ratchet.py --format lines --gate "scripts/gates/${0##*/}" \
  --baseline scripts/gates/baselines/private-references.json "$@" \
  --tool-file scripts/gates/private_references.py -- \
  python3 scripts/gates/private_references.py
