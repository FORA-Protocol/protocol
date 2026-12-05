# ADR-003: How the SDK test suites are written

Status: Accepted. This architecture decision record (ADR) covers the tests of the
software development kits (SDKs). The duplication gate enforces rule 5 for textual
copies, and the three checks that rule 5 names (one per language) enforce where
shared test code may be used from. Reviewers enforce the rest.

**Revised 2026-12-02:** Rules 1 and 2 no longer let a test inject a client or a
transport, because every test that sends a request now runs on the peer network
(ADR-005 rule 1). Rule 5 names the harness as a set of modules instead of one
module per language, because each SDK's harness had grown to several modules. The
Python and TypeScript harnesses are the `harness` directory of the test tree.
`scripts/peer-suites.sh <language>` runs a language's whole suite, so no marker
or mode selects or deselects a test.

## Context

The SDK suites are the evidence that the three SDKs behave as specified. Review
found tests that prove less than they claim:

- negative tests that pass for any refusal, including one the code under test did
  not make;
- replays that call a private function, or a copy of one, instead of the public
  API;
- tests that read a captured request without asserting that one was sent;
- the same signer, transport, and resolver written again in each test file, with
  the copies already drifting apart;
- test-only switches in the SDK that let a test relax a check.

## Decision

1. A test drives the public application programming interface (API), the one a
   user calls, and never a private function. It reaches a peer over the peer
   network, through a client that the SDK builds
   ([ADR-005](adr-005-test-vocabulary.md) rule 1), and does not inject a client or
   a transport. It takes its keys, clocks, and answers from the harness.
2. No test-only switch exists in the SDK: no environment variable, package
   variable, build-tag branch, option, or field that exists so a test can relax a
   check, exported or not. A parameter that production code never sets is such a
   switch. A test that needs different behavior supplies it through the harness.
   To test the SDK's option to take the caller's own client, the test uses the
   `own_client` concept (ADR-005 rule 2).
3. Every behavior that can fail has a negative test, and the test asserts the
   refusal reason.
4. A test passes for the right reason. Its author breaks the code in each way the
   test claims to catch and sees the test fail each time.
5. Shared test code lives in the language's test harness
   ([ADR-005](adr-005-test-vocabulary.md) names its concepts and layout):
   - In Python, the harness is the package `sdk/python/tests/harness`.
   - In TypeScript, it is the directory `sdk/ts/tests/harness`.
   - In Go, it is a package under `sdk/go/internal` that only tests and other
     harness packages import (as `harness/stack` imports `harness`), or a
     `_test.go` file that declares no test.

   A test file imports the harness and the SDK's own codecs. It does not define
   its own copy, and no module imports a test module. Biome's
   `noRestrictedImports` rule (`biome.jsonc`) refuses such an import in
   TypeScript, and `sdk/python/tests/test_harness_boundary.py` refuses it in
   Python. The files of a Go package share one scope and never import each other,
   so in Go the rule reads: a helper that more than one file of a package uses
   lives in a `_test.go` file that declares no test, or in a harness package. The
   test in `sdk/go/internal/harnessboundary` enforces one part of the Go rule over
   the whole Go tree. It refuses a `_test.go` file that declares no test and names
   something that a `_test.go` file declaring a test declares. Review enforces the
   rest: a test file that names a helper declared in another test file, and an
   import of a harness package from outside the harness. Helpers written before
   this rule may still sit in a test file and be used from another. Review moves
   one when its file next changes, and every helper written or moved after this
   rule follows it. Split the harness into modules by responsibility when the
   file-length limit requires it.
6. A test asserts each precondition before the step that depends on it, and
   asserts that a step happened before it reads the step's result.
7. A comment or docstring in a test states only what the test checks.
8. A change that moves or rewrites tests loses no assertion.
   `scripts/assertion-counts.py` counts the assertions of every test at two refs,
   per test id, in all three languages. It lists each test that lost an assertion
   or disappeared, and its docstring documents the output and what counts. The pull
   request explains each loss that the script lists: an assertion that moved into a
   helper shows in the file's total, and a deleted test names why it went.

## Consequences

- A test that cannot be written without a switch shows a missing option in the
  public API. The fix is to add that option, or to drop the case and record why.
- The harness grows, and test files shrink.
- In a test that a redirect into a reserved address in the middle of a chain is
  refused, the first hop is the peer and the second is a reserved address of the
  shared address corpus.
