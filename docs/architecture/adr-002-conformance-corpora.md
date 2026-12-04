# ADR-002: The conformance-corpus contract

Status: Accepted. The corpus-contract gate, `scripts/gates/gate-corpus-contract.sh`,
reads every corpus through the registry and enforces:

- rule 1 as far as a scan of the source text can: each SDK names the corpus file in
  a string literal, and names every column the file declares. A quoted mention in a
  comment still counts;
- rule 2, except that no other file lists corpus locations by hand and that a corpus
  outside the file-name convention is registered, which review enforces; every
  fixture is held by the gate's baseline, so a new one fails;
- of rule 3, the outcome format, that a case list whose rows all record an outcome
  carries none of the columns the corpora used for it before, and that an accepted
  row lists no refusal detail;
- of rule 4, that every token is in the vocabulary and every vocabulary token is
  used;
- of rule 5, the pointers in supersession records and expected-failure entries;
- of rule 6, the expected-failure entries themselves.

Each migrated replay enforces the rest of rules 3, 4 and 6: it compares the token
the SDK's public API reports with the row's outcome, or with the port's
expected-failure entry, except a fetch-time refusal of the one face rule 4 names,
which its Python and TypeScript replays see as nothing dialled. Rule 7 is
enforced by each emitter's comparison, by the corpusgen drift step in `scripts/ci-local.sh` for the corpora under
`conformance/corpus`, by forbidigo in the Go lint gate (`.golangci.yml`), and by
`scripts/check-tree-unchanged.sh` around the Go tests, except a switch read that no
forbid entry names or that sits outside the files forbidigo checks, a write a test
undoes before it ends, a write to a file that matches `.gitignore` and was staged
with `git add -f` but never committed, and a corpus no program renders that rule 7
does not name, which review enforces. Rules 8 and 9, the
pointer as a test name in rule 5, and one operation per row in rule 3 are enforced
by review.

The gate's baseline holds the case lists that do not state their outcomes in the
one format yet, each at its number of such rows. Like every gate baseline it only
shrinks: a corpus added or extended from now on meets rule 3, and a case list
leaves the baseline when its corpus, its replays and its SDK errors are migrated.

## Context

Go is the oracle for every behavior the three SDKs share. A Go emitter writes a
corpus (a `*-vectors.json` file under a `testdata/` directory), and the Python
and TypeScript suites replay it. The corpora grew one at a time, and each chose
its own conventions:

- Outcomes are encoded differently: one corpus has a boolean `refused`, another
  a string, and `expected_reason` is present in some, optional in others, and
  ignored by some replays.
- The three SDKs name refusal reasons differently, so each replay carries a
  translation table and several match loosely, by substring. A replay that
  matches loosely passes when the port refuses for the wrong reason.
- Row pointers come in two formats.
- The directories that hold corpora are listed by hand in several gates, so a
  corpus in a new directory is never checked.
- An expected-failure entry flips on any assertion failure, so it cannot tell
  "the port does not implement this row" from "the port fails this row for
  another reason".

## Decision

1. Every corpus is replayed by all three SDKs, and each replay reads every
   column the corpus declares. There is no exemption.
2. One registry file, `sdk/parity/corpora.json`, lists every corpus and its
   location. Every gate that enumerates corpora reads the registry; nothing lists
   corpus locations by hand.
   - An entry is one case list: `{"file", "list", "row_key"}`, keyed by the corpus
     id. `file` is the path from the repository root, `list` the top-level key that
     holds the rows (empty when the file is a bare array), and `row_key` the column
     whose value names each row. A file with several case lists has one entry per
     list, so a row name is unique within its list only.
   - A top-level list that holds data for the cases, not cases, is a fixture: the
     registry's `fixtures` array names it as `<file>#<list>`. Every top-level list
     of rows in a registered file is either an entry or a fixture, and every
     fixture names such a list. So a list added to a registered file is checked
     the day it lands, and deleting an entry is a new finding, not a baseline
     entry that `record` removes, unless it is the last entry of a file outside
     the file-name convention below. The gate's baseline holds one finding per
     fixture, so declaring a new fixture is a finding `record` cannot add.
   - The registry also names the vocabulary file (`reasons`) and each port's
     expected-failure file (`expected_failures`).
   - Every tracked file that matches `sdk/go/**/testdata/*-vectors.json` must be
     named by an entry. That is the only use of the file-name convention; it is
     how a corpus in a new directory is caught. A registered file the convention
     does not match, today only `conformance/corpus/crossfield.json`, is checked
     while an entry names it, but dropping its last entry is no finding. Review
     catches that: `scripts/gen-parity-matrix.py --check` fails until the parity
     matrix is regenerated without the file's row.
3. Every row states its outcome in one format, in its `outcome` column: the
   string `accepted`, or `refused:<token>` with a reason token. One string
   compares the same way in every language and in an expected-failure entry.
   Columns that record a result of the operation, such as a computed digest or
   the key a selection chose, stay beside it; the outcome is never encoded in
   another column as well: the accept/refuse decision lives only in `outcome`.
   A column that restated it as a flag or a single token (`valid`, `refused`,
   `expected_reason`, `strict_malformed`, `structural` and the rest, listed once in
   `RETIRED_OUTCOME_COLUMNS` in `scripts/gates/corpora.py`) is retired, and a case
   list on the outcome format carries none of them. A list of what a refusal found
   (rule ids, schema keywords, field paths: `REFUSAL_DETAIL_COLUMNS` beside it) is
   a result and stays, but it is a list, and an empty one on an `accepted` row, so
   the decision cannot hide in a detail column either. A predicate's own result, such as whether a pattern is
   safe, is a result too. A row checks one operation, so it has one outcome; a
   case that checks two operations is two rows.
4. Reason tokens come from one vocabulary, `sdk/parity/reasons.json`, which maps
   each token (`[a-z][a-z0-9_]*`) to its meaning. A token is added in the change
   that first records it in a corpus, and removed when no row records it. All
   three SDKs report the token through their public API, so a replay compares
   tokens directly, with no translation table and no substring match. One face
   contains every failure of a fetch behind its public contract: the Python and
   TypeScript offer-directory fetch (`create_wba_offer_directory_fetch`,
   `createWBAOfferDirectoryFetch`) answers `None` or `undefined` when it cannot
   fetch a directory, so a refusal at fetch time reports no token there. Their
   replay of such a refused row asserts what the contract reports: nothing was
   dialled, and the fetch answered `None` or `undefined`. Go's replay compares the
   token. The row is met, not an expected failure. A refused deprecated option is
   not a failure of a fetch: those two SDKs refuse it with its token when the fetch
   is built, and their replays compare it. No other face contains a refusal. A function
   that refuses with an error reports the token through one public refusal type,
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
   TypeScript's signed-URL and delivery-proof verifiers do. The change that
   migrates a group of corpora adds the refusals its SDK functions need. An
   existing boolean return keeps working, and the token is reported beside it.
   In Go the refusal wraps an existing error return, so `errors.Is` and
   `errors.As` still match it, but `==` and a type assertion no longer do; that
   change's changelog entry says so.
5. A row is named by one pointer format, `<corpus>#<row>`, everywhere a row is
   referenced: supersession records (a row's `supersedes` list), expected-failure
   entries and test names. `<corpus>` is the registry id and `<row>` the value of
   its row key; neither holds a `#`. A supersession pointer names a registered
   corpus; the superseded row itself is usually gone.
6. A port that does not meet a row yet lists it in its one expected-failure
   file, `sdk/python/tests/expected-failures.json` or
   `sdk/ts/tests/expected-failures.json`, as `{"row", "outcome", "why"}`: the row
   pointer, the outcome the port produces today, and why. The replay asserts that
   outcome, so the entry fails when the row starts passing and when the port
   fails differently. The gate refuses an entry whose pointer names no row, whose
   row records no outcome, whose outcome is the row's own, or that lists a row
   twice. Go is the oracle and has no such file.
7. Corpora are rendered only by Go, except those written by hand:
   `scope-match-vectors.json` and `thumbprint-vectors.json` in
   `sdk/go/helpers/testdata`. No program renders these, so a change to one is
   made by hand, and the replays of all three SDKs, Go's included, check it.
   The validation corpora under `conformance/corpus` are written by
   `conformance/corpusgen`, a `go run` program. Every other corpus has a Go
   emitter, a test that only compares:
   `go test` fails when the committed file differs from what the emitter renders,
   and `vectorio.Require` (`sdk/go/internal/vectorio`) then writes the rendering
   beside the corpus as `<corpus>.got`, which git ignores, and goes on to the
   emitter's next corpus. Regeneration is its own command, `scripts/vectors.sh`:
   it runs corpusgen, runs the emitters once, moves every `.got` file over its
   corpus, and runs the tests again. Nothing a test reads chooses between
   comparing and writing, which is what the no-test-switch rule (ADR-003 decision
   2) requires; the `FORA_UPDATE_VECTORS` variable that once did is gone. Two
   checks hold this. forbidigo in the Go lint gate refuses, in every test under
   `sdk/go` and in every Go file of `vectorio`, the switch reads its forbid
   entries in `.golangci.yml` name, also under a renamed import or as a function
   value; a switch read in other files, or of another shape, is left to review.
   `scripts/ci-local.sh` runs the Go tests through `scripts/check-tree-unchanged.sh`,
   which fails when they leave a file git does not ignore changed, created or
   removed, so a test that leaves a committed corpus changed fails whatever it
   writes through. A write the test undoes before it ends is not seen, nor one to a
   file that matches `.gitignore` and was staged with `git add -f` but never
   committed.
   An emitter that needs a live peer is a peer test
   (`gen_*_vectors_peer_test.go`): its comparison runs, and fails, in
   `scripts/peer-suites.sh go`.
8. A replay drives the SDK's public API, the same entry point a user calls.
9. A row whose operation answers with one refusal carries one fault. The
   protocol states what is checked, not in what order, so an input that breaks
   two rules may get either refusal, and a row with two faults would pin a
   choice each implementation makes for itself. A row whose operation reports
   every fault it finds may carry several, and expects all of them. The
   one exception is a dependency, where one check needs another check's result:
   such a row pins that dependency, and its emitter says which one and why. For
   example, `signedurl#expired_and_tampered` pins that `expired` is decided only
   for a URL whose signature verifies. The rule holds for every row added from
   now on. Some rows written before it still carry two faults, or pin a
   dependency their emitter does not name; their corpora are brought to the
   rule one at a time, and such a row is no precedent for a new one.

## Consequences

- A refusal for the wrong reason fails the replay in every language, except a
  fetch-time refusal of the face rule 4 names, which its Python and TypeScript
  replays see only as nothing dialled; Go's replay compares its token.
- Adding a corpus means adding it to the registry; every gate then checks it.
- Migrating the existing corpora to one outcome format and one vocabulary changes
  the corpus files, their replays and the SDK errors behind them once, one group
  of corpora at a time. `scripts/vectors.sh` regenerates the files Go renders,
  the ones rule 7 names are edited by hand, and each group's change shrinks the
  gate's baseline.
