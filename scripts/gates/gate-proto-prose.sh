#!/usr/bin/env bash
#
# Reference-page prose gate: a section of a proto reference page
# (website/src/content/docs/reference/proto-*.mdx) whose directive renders the
# element's proto comment holds nothing beside it but "See ..." pointers, against
# scripts/gates/baselines/proto-prose.json. website/scripts/proto-prose.mjs reports
# each section that holds other prose, with the decision the site plugin itself
# takes (website/plugins/proto-section.mjs), and prints the report shape
# website/scripts/astro-check.mjs prints, so the gate reads it with that format.
# The baseline holds the sections that kept prose from before the rule, and it only
# shrinks. The parser's packages are pinned by website/package-lock.json, which
# scripts/gates/node-tools.sh checks.
#
# Usage:  scripts/gates/gate-proto-prose.sh [--base-ref REF]          check the tree
#         scripts/gates/gate-proto-prose.sh record [--base-ref REF]   shrink the baseline
# record carries the entry of a finding that moved; with --base-ref, also across a
# renamed or copied file, and across a change of the gate's tool alone: a file passed
# with --tool-file below, a pin that node-tools.sh passes, or its format's reader
# (see formats.py).

set -euo pipefail
cd "$(dirname "$0")/../.."
exec scripts/gates/node-tools.sh ratchet "scripts/gates/${0##*/}" astro-check \
  scripts/gates/baselines/proto-prose.json \
  "$@" --tool-file website/scripts/proto-prose.mjs \
  --tool-file website/plugins/proto-section.mjs \
  --tool-file website/package.json#dependencies.github-slugger \
  --tool-file website/package.json#dependencies.unist-util-visit \
  --tool-file website/package.json#dependencies.mdast-util-from-markdown \
  --tool-file website/package.json#dependencies.mdast-util-directive \
  --tool-file website/package.json#dependencies.micromark-extension-directive \
  --tool-file website/package-lock.json#packages.node_modules/github-slugger \
  --tool-file website/package-lock.json#packages.node_modules/unist-util-visit \
  --tool-file website/package-lock.json#packages.node_modules/mdast-util-from-markdown \
  --tool-file website/package-lock.json#packages.node_modules/mdast-util-directive \
  --tool-file website/package-lock.json#packages.node_modules/micromark-extension-directive \
  -- node website/scripts/proto-prose.mjs
