# ADR-002: The conformance-corpus contract

Status: Accepted. The corpus-contract gate, `scripts/gates/gate-corpus-contract.sh`,
reads every corpus through the registry and enforces the following parts of the
decision:

- Rule 1, as far as a scan of the source text can. Each software development kit
  (SDK) names the corpus file in a string literal, and names every column the file
  declares, in code. The scan reads each source without its comments and Python
  docstrings, so a mention there is not a replay.
- Rule 2, except two parts that review enforces: no other file lists corpus
  locations by hand, and a corpus outside the file-name convention is registered.
  The gate's baseline holds every fixture, so a fixture added later fails.
- Of rule 3, the outcome format: a case list whose rows all record an outcome
  carries none of the columns the corpora used for it before, and an accepted row
  lists no refusal detail.
- Of rule 4, that every token is in the vocabulary and every vocabulary token is
  used.
- Of rule 5, the pointers in supersession records and expected-failure entries.
- Of rule 6, the expected-failure entries themselves.

Each migrated replay enforces the rest of rules 3, 4, and 6. It compares the token
that the SDK's public application programming interface (API) reports with the
row's outcome, or with the port's expected-failure entry. The one exception is a
fetch-time refusal of the face that rule 4 names, which its Python and TypeScript
replays see as nothing dialled.

Four checks enforce rule 7:

- each emitter's comparison;
- the corpusgen drift step of `make proto`, for the corpora under
  `conformance/corpus`;
- forbidigo in the Go lint gate (`.golangci.yml`);
- `scripts/check-tree-unchanged.sh`, which runs around the Go tests.

Review enforces what those checks miss: a switch read that no forbid entry names
or that sits outside the files forbidigo checks, a write that a test undoes before
it ends, a write to a file that matches `.gitignore` and was staged with
`git add -f` but never committed, and a corpus that no program renders and that
rule 7 does not name. Review also enforces rules 8 and 9, the pointer as a test name in
rule 5, and one operation per row in rule 3.

Every case list states its outcome in the one format, so the gate's baseline holds no finding. A
corpus that someone adds or extends meets rule 3: a row without its `outcome`, or a retired column,
fails the gate.

## Context

Go is the oracle for every behavior the three SDKs share. A Go emitter writes a
corpus (a `*-vectors.json` file under a `testdata/` directory), and the Python
and TypeScript suites replay it. The corpora grew one at a time, and each chose
its own conventions:

- Outcomes are encoded differently: one corpus has a boolean `refused`, another
  a string, and `expected_reason` is present in some, optional in others, and
  ignored by some replays.
- The three SDKs name refusal reasons differently, so each replay carries a
  translation table, and several replays match by substring. A replay that
  matches by substring passes when the port refuses for the wrong reason.
- Row pointers come in two formats.
- Several gates list the directories that hold corpora by hand, so no gate checks
  a corpus in an unlisted directory.
- An expected-failure entry flips on any assertion failure, so it cannot tell
  "the port does not implement this row" from "the port fails this row for
  another reason".

## Decision

1. All three SDKs replay every corpus, and each replay reads every
   column the corpus declares. There is no exemption.
2. One registry file, `sdk/parity/corpora.json`, lists every corpus and its
   location. Every gate that enumerates corpora reads the registry, and no other
   file lists corpus locations by hand.
   - An entry is one case list: `{"file", "list", "row_key"}`, keyed by the corpus
     id. `file` is the path from the repository root, `list` is the top-level key
     that holds the rows (empty when the file is a bare array), and `row_key` is
     the column whose value names each row. A file with several case lists has one
     entry per list, so a row name is unique within its list only.
   - A top-level list that holds data for the cases, not cases, is a fixture. The
     registry's `fixtures` array names it as `<file>#<list>`. Every top-level list
     of rows in a registered file is either an entry or a fixture, and every
     fixture names such a list. So the gate checks a list added to a registered
     file the day it lands. Deleting an entry is a finding that `record` cannot
     remove from the baseline, unless the entry is the last one of a file outside
     the file-name convention below. The gate's baseline holds one finding per
     fixture, so declaring a fixture is a finding that `record` cannot add.
   - The registry also names the vocabulary file (`reasons`) and each port's
     expected-failure file (`expected_failures`).
   - An entry must name every tracked file that matches
     `sdk/go/**/testdata/*-vectors.json`. That is the only use of the file-name
     convention, and it catches a corpus in an unlisted directory. A registered
     file that the convention does not match is checked while an entry names it,
     but dropping its last entry is no finding. Only
     `conformance/corpus/crossfield.json` is such a file. Review catches the drop:
     `scripts/gen-parity-matrix.py --check` fails until someone regenerates the
     parity matrix without the file's row.
3. Every row states its outcome in one format, in its `outcome` column: the
   string `accepted`, or `refused:<token>` with a reason token. One string
   compares the same way in every language and in an expected-failure entry.
   Columns that record a result of the operation, such as a computed digest or
   the key a selection chose, stay beside it. No other column encodes the
   outcome: the accept/refuse decision lives only in `outcome`. A column that
   restated the outcome as a flag or a single token is retired. These columns are
   `valid`, `refused`, `expected_reason`, `strict_malformed`, `structural`, and
   the rest of those listed in `RETIRED_OUTCOME_COLUMNS` in
   `scripts/gates/corpora.py`. A case list on the outcome format carries none of
   them. A list of what a refusal found (rule ids, schema keywords, field paths;
   `REFUSAL_DETAIL_COLUMNS` in the same file lists them) is a result and stays.
   It must be empty on an `accepted` row, so the decision cannot hide in a detail
   column either. A predicate's own result, such as whether a pattern is safe, is
   a result too. A row checks one operation, so it has one outcome. A case that
   checks two operations is two rows.
4. Reason tokens come from one vocabulary, `sdk/parity/reasons.json`, which maps
   each token (`[a-z][a-z0-9_]*`) to its meaning. A token is added in the change
   that first records it in a corpus, and removed when no row records it. All
   three SDKs report the token through their public API, so a replay compares
   tokens directly, with no translation table and no substring match. The
   directory-read corpus (`wba-join`) follows the same rule: the Python and
   TypeScript replays call `CachedOfferKeyResolver.resolve` and
   `createCachedOfferKeyResolver`, and a refused row reports its token in the
   cause chain of the `DirectoryUnavailableError` the read raises, as Go's does
   in its error chain. A function that refuses with an error reports the token
   through one public refusal type,
   under one name: `helpers.RefusalError` with a `Reason` field in Go,
   `fora_sdk.RefusalError` with a `reason` attribute in Python, and `RefusalError`
   with a `reason` property in TypeScript, exported as
   `@fora-protocol/sdk/refusal`. In Go the refusal wraps the error the function
   refused with, so `errors.Is` still matches a sentinel and `errors.As` still finds
   a typed error such as Go's `PoPError`. In Python the refusal is the error itself,
   a subclass of both when it is also another error (an `SsrfError` that is a
   `RefusalError`), or the `__cause__` of the error a face raises; in TypeScript it
   is in the thrown error's `cause` chain. `helpers.RefusalReason`,
   `fora_sdk.refusal_reason` and `refusalReason` read the token from an error
   chain. A function whose public result is a verdict
   reports the token in the verdict's `reason` field instead, as Python's and
   TypeScript's signed-URL and delivery-proof verifiers do. Where a verdict's
   `reason` stays coarse, so that the answer to the caller names no rule, and the
   verdict keeps the token of the rule behind it for the verifier's log, it keeps
   it in a `refusal` field, and the replay compares that field: TypeScript's
   `VerifyVerdict.refusal` behind the reason `signature`, and the Python and
   TypeScript `PopResult.refusal` behind `bad_signature_agent`, which
   `pop-vectors.json` records in its `expected_member_refusal` column and Go
   reports as the `RefusalReason` of the `PoPError`'s `Err`. The change that
   migrates a group of corpora adds the refusals that its SDK functions need. A
   boolean return keeps working, and the function reports the token beside it. In
   Go the refusal wraps an existing error return, so `errors.Is` and `errors.As`
   still match it, but `==` and a type assertion no longer do. That change's
   changelog entry says so.
5. One pointer format, `<corpus>#<row>`, names a row everywhere the row is
   referenced: supersession records (a row's `supersedes` list), expected-failure
   entries, and test names. `<corpus>` is the registry id and `<row>` the value of
   its row key; neither holds a `#`. A supersession pointer names a registered
   corpus; the superseded row itself is usually gone.
6. A port that does not meet a row lists it in its one expected-failure
   file, `sdk/python/tests/expected-failures.json` or
   `sdk/ts/tests/expected-failures.json`, as `{"row", "outcome", "why"}`: the row
   pointer, the outcome the port produces, and why. The replay asserts that
   outcome, so the entry fails when the row starts passing and when the port
   fails differently. The gate refuses an entry whose pointer names no row, whose
   row records no outcome, whose outcome is the row's own, or that lists a row
   twice. A row of a case list that is not on the outcome format records its
   outcome in the list's own words, such as `refused_scheme`, and an entry for it
   records the port's outcome in those words. Go is the oracle and has no such
   file.
7. Go renders every corpus except two that people write by hand:
   `scope-match-vectors.json` and `thumbprint-vectors.json` in
   `sdk/go/helpers/testdata`. No program renders these, so a person changes one
   by hand, and the replays of all three SDKs, Go's included, check it.
   `conformance/corpusgen`, a `go run` program, writes the validation corpora
   under `conformance/corpus`. Every other corpus has a Go emitter, a test that
   only compares. `go test` fails when the committed file differs from what the
   emitter renders. `vectorio.Require` (`sdk/go/internal/vectorio`) then writes
   the rendering beside the corpus as `<corpus>.got`, which git ignores, and goes
   on to the emitter's next corpus. Regeneration is its own command,
   `scripts/vectors.sh`. It runs corpusgen, runs the emitters once, moves every
   `.got` file over its corpus, and runs the tests again. Nothing a test reads
   chooses between comparing and writing, as the no-test-switch rule (ADR-003
   decision 2) requires. No Go emitter reads a variable
   that chooses between them. Two checks hold this:
   - forbidigo in the Go lint gate refuses the switch reads that its forbid
     entries in `.golangci.yml` name, also under a renamed import or as a function
     value. It checks every test under `sdk/go` and every Go file of `vectorio`.
     Review catches a switch read in other files, or of another shape.
   - `make proto` and `make sdk` run the tests through
     `scripts/check-tree-unchanged.sh`. That script fails when the tests leave a
     file that git does not ignore changed, created, or removed. So a test that
     leaves a committed corpus changed fails, whatever it writes through. The
     script does not see a write that the test undoes before it ends, or a write
     to a file that matches `.gitignore` and was staged with `git add -f` but never
     committed.
   An emitter that needs a live peer is a peer test
   (`gen_*_vectors_peer_test.go`). Its comparison runs, and fails, in
   `scripts/peer-suites.sh go`, which `scripts/vectors.sh` runs for it.
8. A replay drives the SDK's public API, the same entry point a user calls.
9. A row whose operation answers with one refusal carries one fault. The
   protocol states what is checked, not in what order, so an input that breaks
   two rules may get either refusal, and a row with two faults would pin a
   choice each implementation makes for itself. A row whose operation reports
   every fault it finds may carry several, and expects all of them. The
   one exception is a dependency the protocol states, where one check needs
   another check's result: such a row pins that dependency, and its emitter says
   which one and why. For example, `signedurl#expired_and_tampered` pins that
   `expired` is decided only for a URL whose signature verifies. The rule holds
   for every row in every corpus.

## Consequences

- A refusal for the wrong reason fails the replay in every language, except a
  fetch-time refusal of the face that rule 4 names. Its Python and TypeScript
  replays see only that nothing was dialled, and Go's replay compares its token.
- Adding a corpus means adding it to the registry, and every gate then checks it.
- Migrating the corpora to one outcome format and one vocabulary changes the
  corpus files, their replays, and the SDK errors behind them, one group of
  corpora at a time. `scripts/vectors.sh` regenerates the files that Go renders.
  A person edits by hand the files that rule 7 names, and each group's change
  shrinks the gate's baseline.
