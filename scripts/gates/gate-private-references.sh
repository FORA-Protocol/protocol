#!/usr/bin/env bash
#
# Private-reference gate: every tracked text file, the documentation site and the
# generated code included, against scripts/gates/baselines/private-references.json.
# This repository is public, so no tracked file may name a private tracker or its
# keys, a private repository, a developer's home directory, a path into the
# services' repository, a decision a reader cannot open (an ADR number that
# docs/architecture neither holds nor links at a release tag), or a link into the
# reference implementation at anything but a release tag.
# scripts/gates/private_references.py holds the kinds. There is no exception list:
# the baseline is empty, and CI refuses a baseline that gains an entry.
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
