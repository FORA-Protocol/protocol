#!/usr/bin/env bash
#
# Regenerate the committed conformance corpora that Go renders. ADR-002 rule 7 names
# the ones written by hand, which no program renders; this script leaves them as
# they are, and its last run includes the conformance tests' replays of them.
#
# Two kinds of Go program render corpora. conformance/corpusgen, a `go run` program,
# writes the validation corpora under conformance/corpus. Every other rendered corpus
# has an emitter, a test that only compares: when the committed file differs from
# what the emitter renders, vectorio.Require leaves the rendering beside it as
# <corpus>.got, fails the test and goes on, so one run leaves a .got file beside
# every stale corpus (sdk/go/internal/vectorio).
#
# This script runs corpusgen, runs the Go SDK's emitters once (the tests named
# TestGenerate...: a test that sends a request runs only on the peer network, see
# scripts/peer-suites.sh, so the SDK's replays are not run here), moves every .got
# file over its corpus, and runs the emitters again with the conformance tests. A
# .got file left after that last run comes from an emitter whose rendering changes
# from run to run; the script names it and fails, leaving it in place to compare. It
# also fails when the last run fails.
#
# Usage:  scripts/vectors.sh
# Exit:   0 = every rendered corpus matches its renderer; 1 = otherwise.

set -euo pipefail
cd "$(dirname "$0")/.."

# gots runs find over the renderings the emitters leave, with the given action.
gots() { find sdk/go -name '*.json.got' -type f "$@"; }

# move_gots moves every .got file over its corpus and prints how many it moved.
move_gots() {
  local moved=0 got
  while IFS= read -r -d '' got; do
    # Overwrite in place, so the committed file keeps its mode.
    cat "$got" >"${got%.got}"
    rm "$got"
    echo "vectors: updated ${got%.got}" >&2
    moved=$((moved + 1))
  done < <(gots -print0)
  echo "$moved"
}

# A .got file from an earlier run is not this run's rendering.
gots -delete

go run ./conformance/corpusgen >/dev/null
# This run fails when a corpus is stale; the .got files it leaves are the point.
go test -count=1 ./sdk/go/... -run 'TestGenerate' >/dev/null 2>&1 || true
moved=$(move_gots)

status=0
go test -count=1 ./sdk/go/... -run 'TestGenerate' || status=$?
go test -count=1 ./conformance/... || status=$?
if [ -n "$(gots -print -quit)" ]; then
  echo "vectors: these emitters render something new on every run;" \
    "a non-deterministic emitter renders a different corpus each time:" >&2
  gots -print >&2
  exit 1
fi
if [ "$status" -ne 0 ]; then
  echo "vectors: the tests fail and no emitter left a .got file; fix that failure first" >&2
  exit 1
fi
echo "vectors: corpusgen ran and $moved emitter corpus file(s) were updated; every corpus matches"
