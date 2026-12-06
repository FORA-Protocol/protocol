#!/usr/bin/env bash
#
# TypeScript SDK API gate: API Extractor over every hand-written entry point of the
# published package, checking each entry point's report against the one committed
# under sdk/ts/api, and comparing the committed reports with those of the last release
# (scripts/gates/api_rules.py and api_diff.report_base), against the shrink-only baseline
# scripts/gates/baselines/api-ts.json. A committed report that is missing, differs
# from the code, cannot be read as API Extractor's exports, or belongs to no entry
# point is a finding, and so is a forgotten export and each line a report had in a declaration at the last release and no
# longer has there; docs/architecture/adr-004-sdk-api-gates.md states what is
# allowed, a break that sdk/ts/CHANGELOG.md lists among it. A major release is not
# compared. `python3 scripts/gates/api_diff.py ts
# --update` rewrites the reports. scripts/gates/api_diff.py runs tsc and API
# Extractor; the pinned API Extractor is checked by scripts/gates/node-tools.sh.
# Until a release carries the reports, those of the commit where HEAD left --base-ref
# stand for the release's, or, when that is HEAD itself, as on a release's run, those
# of the first commit that changed them on --base-ref's first-parent history. ratchet.py
# passes --base-ref on to api_diff.py (--base-ref-to-tool); without one the comparison
# is refused.
#
# Usage:  scripts/gates/gate-api-ts.sh [--base-ref REF]          check the tree
#         scripts/gates/gate-api-ts.sh record [--base-ref REF]   shrink the baseline
# A finding names a report, not a line, so an edit elsewhere never moves it. Its tool
# files are the API Extractor and TypeScript pins, which node-tools.sh passes, its
# reader, which ratchet.py adds, the scripts passed with --tool-file below, which run
# tsc and API Extractor, and the configs that decide what tsc writes.

set -euo pipefail
cd "$(dirname "$0")/../.."
exec scripts/gates/node-tools.sh ratchet "scripts/gates/${0##*/}" api-extractor scripts/gates/baselines/api-ts.json \
  "$@" --base-ref-to-tool --tool-file scripts/gates/api-extractor.mjs --tool-file scripts/gates/api_diff.py \
  --tool-file scripts/gates/api_rules.py --tool-file sdk/ts/tsconfig.json \
  --tool-file tsconfig.strict.json --tool-file sdk/ts/package.json#devDependencies.@types/node \
  --tool-file sdk/ts/package-lock.json#packages.node_modules/@types/node \
  -- python3 scripts/gates/api_diff.py ts
