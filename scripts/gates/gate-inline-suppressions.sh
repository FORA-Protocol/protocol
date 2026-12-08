#!/usr/bin/env bash
#
# Inline-suppression gate: every inline suppression in the hand-written code, in each
# form scripts/gates/inline_suppressions.py recognizes, against
# scripts/gates/baselines/inline-suppressions.json. AGENTS.md forbids adding one: an
# exclusion goes in the tool's config, with its reason.
#
# Usage:  scripts/gates/gate-inline-suppressions.sh [--base-ref REF]          check the tree
#         scripts/gates/gate-inline-suppressions.sh record [--base-ref REF]   shrink the baseline
# A suppression's entry moves with its line within its file, never to another file;
# with --base-ref, record carries it to its file's new name when git sees the file
# renamed, and across a change of the gate's tool alone: the scanner and the comment
# readers it runs (lexers.py, gocomments, ts-comments.mjs, and the pins of typescript
# and @astrojs/compiler),
# each passed with --tool-file below, or its format's reader (see formats.py).

set -euo pipefail
cd "$(dirname "$0")/../.."
# The comment readers run the TypeScript and Astro compilers that scripts/gates pins:
# refuse to run with an install that does not match the lockfile, as the npm gates do.
scripts/gates/node-tools.sh check scripts/gates
exec python3 scripts/gates/ratchet.py --format suppressions --gate "scripts/gates/${0##*/}" \
  --baseline scripts/gates/baselines/inline-suppressions.json "$@" \
  --tool-file scripts/gates/inline_suppressions.py --tool-file scripts/gates/lexers.py \
  --tool-file scripts/gates/gocomments/main.go --tool-file scripts/gates/gocomments/go.mod \
  --tool-file scripts/gates/ts-comments.mjs \
  --tool-file scripts/gates/package.json#devDependencies.typescript \
  --tool-file scripts/gates/package-lock.json#packages.node_modules/typescript \
  --tool-file scripts/gates/package.json#devDependencies.@astrojs/compiler \
  --tool-file scripts/gates/package-lock.json#packages.node_modules/@astrojs/compiler -- \
  python3 scripts/gates/inline_suppressions.py
