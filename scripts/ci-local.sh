#!/usr/bin/env bash
#
# The single source of the local gating sequence — runs the full set in ONE
# command so the "I only ran a subset of the checks" failure mode cannot recur.
# .github/workflows/proto-ci.yml invokes THIS script (it does not re-list the
# steps), so CI and local cannot drift.
#
# Coverage: the proto gate (lint/generate/drift/build/test/docs, including the docs
# site build that docs-ci.yml and the Amplify deploy run) AND the SDK types
# export gate (regenerate gen-sdk-types + drift of the Pydantic/Zod models and the
# published JSON Schemas + their parity with the Go oracle + canonical round-trip). The two run as SEPARATE CI workflows (proto-ci.yml + sdk-types-ci.yml,
# path-filtered); locally they are one command. proto-ci.yml sets
# FORA_CI_SKIP_SDK_TYPES=1 so it keeps mirroring proto-ci only (sdk-types-ci.yml owns
# the sdk-types gate in CI); the block also self-skips if python3/npm are absent.
#
# Non-destructive: it does not modify your git index or working tree (the drift
# check compares the regenerated output against HEAD rather than `git add -A`).
#
# Usage:  ./scripts/ci-local.sh [--base-ref REF]
#         REF is the branch the quality gates' baselines may not exceed: the base
#         of your pull request (default origin/main; use the name your remote for
#         this repository has, for example upstream/main in a fork). Each baseline
#         is compared with the one where your branch left REF (their merge base).
#         The SDK API gates compare against the last release, the newest vX.Y.Z
#         tag merged into HEAD other than a tag on HEAD (scripts/gates/api_rules.py),
#         so the clone needs the release tags: run `git fetch --tags REMOTE` with
#         the remote of this repository.
# Exit:   0 = all gating steps pass; 1 = at least one failed.

set -uo pipefail
cd "$(dirname "$0")/.."

base_ref=origin/main
case "${1:-}" in
  "") ;;
  --base-ref)
    [ -n "${2:-}" ] || { echo "usage: $0 [--base-ref REF]" >&2; exit 2; }
    base_ref=$2
    ;;
  *)
    echo "usage: $0 [--base-ref REF]" >&2
    exit 2
    ;;
esac

fail=0
step() { printf '\n\033[1m==> %s\033[0m\n' "$1"; }
note() { printf '    %s\n' "$1"; }

# Pin buf so the committed gen/descriptor.binpb (a byte-exact, drift-gated
# artifact) is reproducible. A newer buf re-encodes the descriptor with no
# schema change and fails the drift gate. CI pins the same
# version in proto-ci.yml; keep the two in lockstep.
want_buf=1.66.1
have_buf=$(buf --version 2>/dev/null || echo 'not-found')
if [ "$have_buf" != "$want_buf" ]; then
  echo "::error:: buf ${have_buf} != pinned ${want_buf} — the committed gen/ is built with ${want_buf}; install it (the drift gate compares bytes, so a different buf fails)."
  fail=1
fi

step "buf lint"
(cd proto && buf lint) || fail=1

step "buf generate"
(cd proto && buf generate) || fail=1
# The docs site reads the schema from the compiler's descriptor (comments + custom
# options included), not from hand-written tables. Emit it as a committed, drift-gated
# artifact so the Amplify build needs only the file, never buf. See docs/design-history.md.
(cd proto && buf build -o ../gen/descriptor.binpb) || fail=1

step "assert no generated drift"
# gen/ is generated output; after `buf generate` it MUST match the committed
# tree. This is the load-bearing gate (CI's git-add-A + diff). We compare
# against HEAD and also flag untracked generated files (e.g. a new vocab axis
# whose gen/.../<axis>/ was generated but never committed).
if ! git diff --quiet HEAD -- gen/ || [ -n "$(git ls-files --others --exclude-standard -- gen/)" ]; then
  echo "::error:: generated code is out of sync with the proto/plugin. Run 'cd proto && buf generate && buf build -o ../gen/descriptor.binpb' (descriptor.binpb comes from buf build, not buf generate) and commit gen/."
  git status --short -- gen/
  fail=1
else
  note "no drift"
fi

step "regenerate validation corpus"
# conformance/corpus/cases.json is the generated cross-language oracle (proto-JSON
# instances + Go protovalidate's verdict). Regenerate and gate on drift, exactly
# like gen/: a proto change that shifts a constraint must reflow into the corpus.
go run ./conformance/corpusgen || fail=1
if ! git diff --quiet HEAD -- conformance/corpus/ || [ -n "$(git ls-files --others --exclude-standard -- conformance/corpus/)" ]; then
  echo "::error:: validation corpus out of sync — run 'go run ./conformance/corpusgen' and commit conformance/corpus/."
  git status --short -- conformance/corpus/
  fail=1
else
  note "no drift"
fi

step "go build / vet / test"
go build ./... || fail=1
go vet ./... || fail=1
# A test leaves every file as it found it: one that leaves a committed file
# changed, a corpus included, fails here whatever it writes through. -count=1, so
# that no package's result comes from the test cache without running.
# The Go SDK's packages (sdk/go) are not run here: a test of theirs that sends a request
# fails outside the peer network, and none is skipped, so the whole of them runs in the
# peer suites below.
./scripts/check-tree-unchanged.sh go test -count=1 \
  $(go list ./... | grep -v '^github.com/FORA-Protocol/protocol/sdk/go\(/\|$\)') || fail=1

step "Go golden vectors on the host (mirrors sdk-types-ci.yml)"
# An emitter that sends a request is named TestPeerGenerate... and this selector leaves
# it out; one named TestGenerate... fails here outside the peer network.
go test -count=1 ./sdk/go/... -run 'TestGenerate' || fail=1

step "SDK peer suites (Docker)"
# The tests that need a live peer: each SDK reaches a TLS server on an address its
# SSRF guard passes for real, on a Docker network of public address space
# (scripts/peer-suites.sh says how). It runs the whole suite of each SDK, Go's, Python's
# and TypeScript's, so no SDK test runs on the host. They fail without Docker; nothing
# skips them.
./scripts/check-tree-unchanged.sh scripts/peer-suites.sh || fail=1

step "doc conformance"
./scripts/check-doc-conformance.sh || fail=1

step "SDK parity matrix drift"
# docs/sdk-parity-matrix.md is generated from sdk/parity/symbol-map.json (gated by
# sdk/python/tests) and the corpora the registry sdk/parity/corpora.json lists (gated by
# scripts/gates/gate-corpus-contract.sh). Regenerate-and-diff so the doc cannot
# drift from the real surface. Needs only python3; CI also runs this via the pytest gate
# in sdk/python/tests/test_parity_matrix_generated.py (sdk-types-ci.yml).
if command -v python3 >/dev/null 2>&1; then
  python3 scripts/gen-parity-matrix.py --check || {
    echo "::error:: parity matrix out of sync — run 'python3 scripts/gen-parity-matrix.py' and commit docs/sdk-parity-matrix.md."
    fail=1
  }
else
  note "skipped — needs python3"
fi

step "docs guards (remark-proto fail-path) + site build"
# Proves the build-gating doc guard still bites (throws on an unknown proto
# reference), then builds the site the way docs-ci.yml and the Amplify deploy of
# main do: the build runs remark-proto over every page and the link validator, so a
# page naming a renamed symbol or a dead anchor fails here, not after merge. The
# build writes only website/dist and website/.astro, both gitignored. Skipped only
# if the docs deps aren't installed locally (proto-ci.yml, which runs this script,
# installs none; docs-ci.yml builds the site there).
if [ -d website/node_modules ]; then
  (cd website && npm test --silent) || fail=1
  (cd website && npm run build --silent) || fail=1
else
  note "skipped — run 'npm install' in website/ to enable"
fi

# --- SDK types export gate (mirrors .github/workflows/sdk-types-ci.yml) ---
# The generated Pydantic/Zod types export + its cross-language parity and canonical
# round-trip. CI runs this as a SEPARATE, path-filtered workflow; locally it belongs in
# the one command so a developer gets full coverage in a single run. proto-ci.yml sets
# FORA_CI_SKIP_SDK_TYPES=1 (sdk-types-ci.yml owns it there), and it self-skips if the
# python3/npm toolchain is absent.
if [ "${FORA_CI_SKIP_SDK_TYPES:-0}" = "1" ]; then
  step "sdk-types export gate"
  note "skipped (FORA_CI_SKIP_SDK_TYPES=1 — covered by sdk-types-ci.yml)"
elif ! command -v python3 >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  step "sdk-types export gate"
  note "skipped — needs python3 + npm"
else
  step "regenerate SDK types export (Pydantic + Zod) + published JSON Schemas + drift"
  ./scripts/gen-sdk-types.sh || fail=1
  # Whole directories, not a file list: a NEW generated file (e.g. wire/unique.py, or the
  # schema of a new message) is then gated the day it is emitted. The untracked sweep is
  # load-bearing — `git diff` cannot see a file that was generated but never committed,
  # so a file list alone would pass green. gen/jsonschema/ is gated exactly like the
  # generated code: the generator deletes every *.json there before writing, so a schema
  # for a removed message shows up as a deletion. base.py / base.ts / schemas.py and
  # gen/jsonschema/{jsonschema.go,README.md} are hand-written and never regenerated, so
  # they cannot drift.
  if ! git diff --quiet HEAD -- gen/python/wire gen/ts/wire gen/ts/strict gen/jsonschema \
     || [ -n "$(git ls-files --others --exclude-standard -- gen/python/wire gen/ts/wire gen/ts/strict gen/jsonschema)" ]; then
    echo "::error:: SDK types export out of sync — run scripts/gen-sdk-types.sh and commit gen/python/wire/ + gen/ts/wire/ + gen/ts/strict/ + gen/jsonschema/."
    git status --short -- gen/python/wire gen/ts/wire gen/ts/strict gen/jsonschema
    fail=1
  else
    note "no drift"
  fi

  step "SDK types + JSON Schema parity (Pydantic, Zod, jsonschema vs the Go oracle)"
  ".sdk-types-work/venv/bin/pip" install -q --disable-pip-version-check --require-hashes -r scripts/sdk-types/requirements-test.txt || fail=1
  PYTHONPATH=gen/python ".sdk-types-work/venv/bin/python" -m pytest gen/python/tests -q || fail=1
  (cd gen/ts && npm ci --no-audit --no-fund && npm test --silent) || fail=1
  # The peer range is zod ^3.23.0 || ^4.0.0 and the lockfile pins Zod 3; the last
  # npm ci puts Zod 3 back.
  (cd gen/ts && npm install --no-save --no-audit --no-fund zod@4 && npm test --silent &&
    npm ci --no-audit --no-fund) || fail=1

  step "TypeScript SDK package build (the NodeNext compile that the release ships)"
  # tsconfig.json resolves modules the way a bundler does, so the typecheck cannot see a
  # type that fails under the package's own NodeNext compile; only the build does.
  (cd sdk/ts && npm ci --no-audit --no-fund && npm run build) || fail=1

  step "canonical proto-JSON round-trip"
  ./scripts/check-canonical.sh || fail=1
fi

# --- Quality gates (mirrors .github/workflows/gates.yml) ---
# Every scripts/gates/gate-*.sh, each against its shrink-only baseline. A gate whose
# tool is missing fails; it is never skipped. FORA_CI_SKIP_GATES=1 leaves the whole
# block out, and only proto-ci.yml sets it, because gates.yml runs the same gates on
# the same commit and proto-ci installs none of their tools. Locally the shrink check
# compares each baseline with the one where this branch left the --base-ref branch
# (origin/main unless given), their merge base; ratchet.py fails, and says to fetch
# it, when that ref does not resolve or shares no history with HEAD.
if [ "${FORA_CI_SKIP_GATES:-0}" = "1" ]; then
  step "quality gates"
  note "skipped (FORA_CI_SKIP_GATES=1 — covered by gates.yml)"
else
  step "quality gates"
  scripts/gates/run.sh --base-ref "$base_ref" || fail=1
fi

step "buf breaking (GATING — the v1 wire promise)"
# fora.v1 is released and installed from public registries, so the wire format is
# no longer ours to change freely: within v1 the proto is additive only. This is
# the check that holds that, and it GATES — a README promising compatibility over
# an informational check is a promise nothing keeps.
#
# Compared against the v1.0.0 TAG, not against main. Against main it would only
# catch a break introduced since the last merge, and drift that accumulated across
# several merges would pass every time while the released contract quietly moved.
# The tag is what consumers actually installed, so the tag is what a compatibility
# claim has to be measured from.
(cd proto && buf breaking \
  --against 'https://github.com/FORA-Protocol/protocol.git#tag=v1.0.0,subdir=proto') \
  || fail=1

if [ "$fail" -ne 0 ]; then
  printf '\n\033[31m==> CI-local: FAIL\033[0m\n'
  exit 1
fi
printf '\n\033[32m==> CI-local: PASS\033[0m\n'
