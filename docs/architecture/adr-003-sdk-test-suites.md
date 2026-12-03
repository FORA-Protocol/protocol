# ADR-003: How the SDK test suites are written

Status: Accepted. The duplication gate enforces rule 5 for textual copies, and
the checks rule 5 names enforce where shared test code may be used from;
reviewers enforce the rest.

**Revised 2026-12-02:** rule 5 names the harness by what it is, every module of
an SDK's test tree that is not a test, instead of one module per language; each
SDK's harness had grown to several modules.

## Context

The SDK suites are the evidence that the three SDKs behave as specified. Review
found tests that prove less than they claim:

- negative tests that pass for any refusal, including one the code under test did
  not make;
- replays that call a private function, or a copy of one, instead of the public
  API;
- tests that read a captured request without asserting that one was sent;
- the same signer, transport and resolver written again in each test file, with
  the copies already drifting apart;
- test-only switches in the SDK that let a test relax a check.

## Decision

1. A test drives the public API, the one a user calls. It may observe through an
   injected collaborator (a client, resolver, clock or key), never through a
   private function.
2. No test-only switch exists in the SDK: no environment variable, package
   variable, build-tag branch, option or field that exists so a test can relax a
   check, exported or not. A parameter that production code never sets is such a
   switch. A test that needs different behavior injects its own collaborator
   through the public API.
3. Every behavior that can fail has a negative test, and the test asserts the
   refusal reason.
4. A test is shown to pass for the right reason: its author breaks the code in
   each way the test claims to catch and sees it fail each time.
5. Shared test code lives in the language's test harness: every module of the
   SDK's test tree that is not itself a test. In Python that is a module under
   `sdk/python/tests` whose name does not start with `test_`; in TypeScript, a
   file under `sdk/ts/tests` not named `*.test.ts`; in Go, a package under
   `sdk/go/internal` that only tests and other harness packages import (as
   `peernet` imports `trustlegs`, which imports `loopback`), or a `_test.go`
   file that declares no test. A test file imports the harness and the SDK's
   own codecs; it does not define its own copy, and no module imports a test
   module. Biome's `noRestrictedImports` rule (`biome.jsonc`) refuses such an
   import in TypeScript; in Python, ruff's banned-api list
   (`sdk/python/pyproject.toml`) refuses the test modules it names and
   `sdk/python/tests/test_harness_boundary.py` refuses any. The files of a Go
   package share one scope and never import each other, so in Go the rule
   reads: a helper that more than one file of a package uses lives in a
   `_test.go` file that declares no test, or in a harness package. The test in
   `sdk/go/internal/harnessboundary` enforces one part of it over the whole Go
   tree: it refuses a `_test.go` file that declares no test and names something
   that a `_test.go` file declaring a test declares. Review enforces the rest:
   a test file that names a helper declared in another test file, and an import
   of a harness package from outside the harness. Helpers written before this
   rule may still sit in a test file and be used from another; review moves one
   when its file next changes, and every helper written or moved from now on
   follows the rule.
   The harness is split into modules by responsibility when the file-length
   limit requires it.
6. A test asserts each precondition before the step that depends on it, and
   asserts that a step happened before it reads the step's result.
7. A comment or docstring in a test states only what the test checks.

## Consequences

- A test that cannot be written without a switch shows a missing injection point
  in the public API. The fix is that injection point, or dropping the case and
  recording why.
- The harness grows; test files shrink.
- A case whose first hop must reach a live peer through the address guard is a
  peer test, run on the network `scripts/peer-suites.sh` builds, where the
  peer's address is public address space the guard passes. The Python and
  TypeScript tests that a redirect into a reserved address in the middle of a
  chain is refused are written that way: the first hop is the peer, and the
  second is a reserved address of the shared address corpus.
