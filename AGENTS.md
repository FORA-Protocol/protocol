# Instructions for contributors and coding agents

This file states how code is written in this repository. It applies to every
change, whoever or whatever writes it. `CLAUDE.md` imports this file, so agents
that read either one get the same rules. The decisions behind these rules are in
[`docs/architecture/`](docs/architecture/); the reasoning behind the wire format
is in [`docs/design-history.md`](docs/design-history.md).

Read the rules for the job your change does. Most changes touch more than one.

## The repository

[`README.md`](README.md#whats-in-this-repo) maps the trees. In short:

- `proto/` is the wire format. Within `fora.v1` it is additive only, and
  `buf breaking` holds that.
- `gen/` holds the generated code: buf writes it from `proto/`, and
  `scripts/gen-sdk-types.sh` writes the Pydantic and Zod types and the JSON
  Schemas. Never edit a generated file by hand; regenerate it. The few
  hand-written support files there say so in their first lines (for example
  `gen/jsonschema/jsonschema.go` and `gen/python/wire/base.py`).
- `sdk/go`, `sdk/python` and `sdk/ts` are the hand-written SDKs. Go is the
  oracle: Python and TypeScript implement the behavior Go defines, and the
  conformance corpora prove it.
- `sdk/parity/symbol-map.json` maps every public Go symbol to its Python and
  TypeScript names, or records why one has none.
  [`docs/sdk-parity-matrix.md`](docs/sdk-parity-matrix.md) is generated from it.
- `conformance/` checks the proto, its documentation and its examples.
- `scripts/release/` builds, checks and publishes a release
  ([`RELEASING.md`](RELEASING.md)).
- `website/` is the documentation site.

## Gates

Run `scripts/ci-local.sh` before you push. It runs everything CI runs. Pass
`--base-ref REF` when the base of your pull request is not `origin/main`.

The quality gates live in `scripts/gates/`. Each gate is one file named
`scripts/gates/gate-<name>.sh`, so `ls scripts/gates/gate-*.sh` lists them, and
`scripts/gates/run.sh` runs them all. Each gate runs its tool through
`scripts/gates/ratchet.py`:

- A finding that is not in the gate's baseline fails the build. New code is held
  to zero findings.
- The baseline holds the findings this repository inherited. It only shrinks: an
  entry that no longer occurs also fails the build, and CI refuses a baseline
  that gained an entry, or allows a worse size, than where your change left the
  base branch (their merge base). In CI that base is a pull request's base
  branch, the commit `main` pointed at before a push, or, for a release tag,
  where the tagged commit left `main`. The one entry CI accepts beyond that is a
  finding in a tree that `EXCLUDED` in `scripts/gates/scope.py` declared at the
  merge base and no longer declares, because the gates did not read it there;
  `EXCLUDED` itself only shrinks.
- A finding is identified by its file, rule, message and the text of the line it
  points at, not by its line number, so each function's finding is its own
  entry. Editing that line makes it a new finding. A line that moves to another
  file unedited, in a split or a move, keeps its entry: `record` carries it
  there, and the baseline diff shows the move. Two kinds of finding are the
  exceptions. An inline suppression's entry never moves to another file, and
  follows its file only when git sees the file renamed. A clone the duplication
  gate reports has no line: its entry holds a hash of the fragment jscpd
  reports, which is the text of one of its two copies, picked by the order jscpd
  reads the files in, through the token after it. A rename or a move that
  changes that order, or an edit right after a copy, can change the hash; the
  inherited clone is then new, no `record` carries its entry, and CI refuses a
  baseline that gains one, so remove the copy.
- A finding that measures something (a function's length or complexity, an
  argument count, a file's length) is baselined at its size. It may shrink; the
  build fails if it grows. A maintainability index is held the other way: it
  may rise, and the build fails if it falls.
- After you fix, shrink or move a baselined finding, run the gate's `record`
  command (`scripts/gates/gate-<name>.sh record`) to lower or carry its entry,
  and commit the baseline with the change. Until you do, the gate fails, so the
  baseline always matches the tree. After you rename or split a file, stage the
  change and run `scripts/gates/gate-<name>.sh record --base-ref <base>`: it also
  carries an entry about a whole file, such as its length, to where git sees the
  file renamed or copied. It does not carry a clone whose hash the rename or the
  split changed (see above).
- Change a gate's tool, its version pin or its config in a change of its own
  that edits nothing else. A gate script passes each file that decides what its
  tool reports with `--tool-file`, and the helper it runs passes its toolchain's
  pins the same way. A `FILE#PART` names part of a file: the key of a manifest
  that pins a tool, or a tool's package in a lockfile, which stands for the
  package, the packages only the gate's tools bring (a platform binary, a
  dependency of the tool's own) and the entries that record its pin. A tool a
  lockfile pins is named in the manifest beside it too. The rest of such a file
  is not the tool: the code's own version and dependencies, including a
  dependency the tool shares with the code. When one of the tool files changed
  since the base and your change edits nothing else but baselines (no other
  file, and nothing of a file named in part beyond the tool's part),
  `record --base-ref <base>` re-keys the entries of each file at the sizes the
  tool now measures; a change that also edits anything else re-keys nothing. So
  an upgrade that moves a dependency the tool shares with the code waits until
  that dependency has moved in a change of its own. A finding the new version
  reports beyond those fails like any new one. A formatter that rewrites a line
  makes the findings on that line new: run it in a change of its own and fix
  them there.

Every tracked source file is hand-written and gated, except the generated code.
The generated code is declared in one place, `GENERATED` in
`scripts/gates/scope.py`, and each entry there names the generator that writes
it; a generated file also says so in its first lines (`Code generated ... DO NOT
EDIT.`). The scope gate (`scripts/gates/gate-scope.sh`) fails when a hand-written
file is not read by every gate of its language, or when a gate of a language
reads generated code. The private-reference gate is not a gate of a language: it
reads every tracked text file and path, generated code included, because a
generated file can carry a reference from the proto comment it was made from. So
a new generator adds its output to `GENERATED` in the same change, and
a tool's config never leaves a hand-written file out. No hand-written path is
excluded: `EXCLUDED` in `scope.py` is empty, and it only shrinks. The
documentation site (`website/`) is gated like every other tree: its TypeScript,
JavaScript and Python by the gates of their language, and its Astro components
by biome (format and lint), by the checker `astro check` runs (types, in
`scripts/gates/gate-astro-types.sh`), and by the three gates that read every
source.

The size and complexity limits apply to every file, tests included, because a
test is code that has to be read and kept:

| Language | File | Function | Arguments | Complexity |
|---|---|---|---|---|
| Go | 500 lines | 80 lines, 50 statements | 5 | cyclomatic 10, cognitive 15, nested `if` 5 |
| Python | 500 lines | 50 statements, 12 branches, 6 returns | 6 | cyclomatic 10 |
| TypeScript, JavaScript, Astro | 400 lines | 60 lines | 5 | cognitive 15 |

A line is at most 120 characters in Go and 100 in Python; the TypeScript
formatter wraps at 120. Cyclomatic complexity 10 is McCabe's limit, the one
NIST SP 500-235 recommends; cognitive complexity 15 is the default of the tools
that measure it. Ruff measures no cognitive complexity and biome no cyclomatic
complexity, so each language has the measures its tools provide. When a
limit trips, split the function or the file along its responsibilities; do not
move code around only to get under the number. When a change must grow a file
that sits at its file-length entry, split the file along its responsibilities
first, in a commit of its own; never shorten, reword or restyle text, or change
an import style, to make room. A type or an import spelled differently from its
siblings to save a line (`SSLContext` where the sibling modules write
`ssl.SSLContext`) is the same shortcut.

The gates catch textual copies and limits. They cannot catch a copy that was
rewritten instead of pasted: the same test in two languages, a short helper
written again, data restated in another format. After CI passes, every change
gets a review that looks for exactly those, so search for the existing helper
before you write one.

Never suppress a finding inline. The inline-suppression gate fails on a new one,
in every form the tools read; the ones this repository inherited are in its
baseline. It reads a comment form only in a comment, as the language's own lexer
finds it (Python's tokenize, Go's scanner, the TypeScript parser), so a marker in
a string is not counted and one in a comment always is. The forms are
(`scripts/gates/inline_suppressions.py` holds the exact patterns):

- Go: `//nolint`, `//lint:ignore` and `//lint:file-ignore`, `//revive:disable`
  in each of its forms, `//gocognit:ignore` and `//gocyclo:ignore`, and gosec's
  `#nosec` in a comment and `//gosec:disable` (which `.golangci.yml` also turns
  off).
- Python: `# noqa` in any letter case, the file-wide `# ruff: noqa` and
  `# flake8: noqa`, ruff's `# ruff: ignore[...]`, `# ruff: file-ignore[...]`
  and `# ruff: disable[...]`, `# isort: skip` anywhere in a comment,
  `skip_file` and `off`, `# fmt: off`, `# fmt: skip` and `# yapf: disable`,
  `# type: ignore`, a `# mypy:` inline-config line, and `no_type_check` on any
  line of code that names it (the decorator under any name, and its import).
- TypeScript and JavaScript: `biome-ignore`, `@ts-ignore`, `@ts-expect-error`,
  `@ts-nocheck` in any letter case and `eslint-disable`, in a line or a block
  comment or at the start of any line of one, and the double assertion through
  `unknown` (`as unknown as`, and in TypeScript the `<unknown>` form).
- Astro: the TypeScript forms, and `biome-ignore` in an HTML comment
  (`<!-- biome-ignore ... -->`). The Astro compiler finds the frontmatter and the
  scripts, which the TypeScript parser reads; the template has no lexer, so there
  a form is counted wherever it appears, and a component that names one builds it
  from parts.
- Every language the duplication gate reads, shell included: jscpd's
  `jscpd:ignore-start` and `jscpd:ignore-end`, anywhere on a line, in a string
  too, because jscpd also honors one that a comment quotes. A file that has to
  name them builds them from parts.

If a rule is wrong for a case, add an exclusion to the tool's config with a
comment that gives the reason, and say why in the pull request. "The tool is
noisy" is not a reason. Exclusion lists only shrink.

A gate whose tool is missing fails and prints the install command; it is never
skipped. The one place the gates do not run is the proto-ci workflow, which sets
`FORA_CI_SKIP_GATES=1` for `scripts/ci-local.sh` only because the gates workflow
runs the same gates on the same commit.

## Make the wrong way not exist

Prefer a design in which the wrong form cannot be written over a check that
finds it afterwards. A check written by hand catches the forms its author
listed. A form that cannot be written leaves no form to miss. Take the first of
these that fits:

1. **Types and construction.** One place states a fact, everything else derives
   from it, and construction refuses a second statement.
2. **A static refusal by an existing tool**, where types cannot express the
   rule: a name ban per concern (`depguard` or `forbidigo` in Go, ruff TID251 in
   Python, biome's `noRestrictedImports` or `noRestrictedGlobals` in
   TypeScript), or a structural ban for a call or a composition that a name ban
   cannot see (ast-grep). Where such a rule does not fit some paths, exclude
   them for that rule in the tool's config, as [Gates](#gates) says. A new rule
   also says in its config why it exists.
3. **A check written by hand**, only when a change asks for one. It is a check,
   not a refusal. A new check covers every form that the tool whose input it
   reads accepts, taken from that tool's documentation at its pinned version. A
   check that is a test is proven as [Test suites](#test-suites) says. A form
   such a test does not catch yet is a known limit: record it next to the rule
   the test enforces, in this file or in the rule's ADR, not in the test's
   comment, because a test's comment states only what the test checks
   ([ADR-003](docs/architecture/adr-003-sdk-test-suites.md), decision 7).

When a review finding exists because the wrong way was the easy way, the fix
removes the easy wrong way where that fits the change. When it does not fit, fix
the instance and open an issue for the structural fix.

When you describe how a rule is enforced, name only what the tooling enforces
today. Such a sentence is a claim, and [Every change](#every-change) applies to
it as it does to a comment.

## Every change

- **No test-only switch.** No environment variable, package variable, build-tag
  branch, option or field may exist so that a test can relax a check, exported
  or not. A parameter that production code never sets is such a switch even when
  it is an argument. A test that needs different behavior supplies its own
  client, resolver, clock or key through the public API, never a client that
  gets it past the SSRF guard (see [SDK code](#sdk-code)). This repository
  inherited two such variables, `SKIP_SSRF` and `ALLOW_INSECURE`; both are
  removed (see [SDK code](#sdk-code)). No change may add another.
- **No duplication.** Before you write a helper, fixture or constant, search for
  the one that exists. Shared test code lives in the language's test harness
  (see [Test suites](#test-suites)). Data that several places need, such as a list of
  corpora or a set of labels, is written once and read everywhere else. The
  duplication gate catches textual copies; reviewers catch the rest.
- **A comment is a claim.** A comment, docstring, changelog line or step name
  that states a checkable property must be true of the code. Check it before you
  commit it, and re-check every such sentence your change makes false.
- **This repository is public.** Tracked files never name an issue-tracker key,
  a private repository, a developer's local path or a customer. Describe the
  behavior or the reason instead. The one exception is the private-reference
  gate's own pattern list, `scripts/gates/private_references.py`, and its tests:
  a list that refuses the private repositories has to name them, as a
  `.gitignore` names what it ignores, and the names are already in this
  repository's history. The private-reference gate
  (`scripts/gates/gate-private-references.sh`) fails on such a reference in any
  tracked text file or path. The kinds it refuses are listed once, in the
  docstring of `scripts/gates/private_references.py`. It has no exception list
  and no inline form, and its baseline stays empty, so a reported line is
  rewritten. A customer's name has no pattern, so review
  catches it. Examples use a fictional cast on `.example` domains, never a real
  company as an actor, and `scripts/check-doc-conformance.sh` refuses the hosts
  and identifiers of the companies that cast replaced.
- **Commits** use the subject form `Area: sentence` (for example
  `Go SDK: refuse a Signature-Agent member with parameters`), one change per
  commit.

## SDK code

- Keep the layers apart. The L1 trust core never dials and takes its clock
  as an input; the L2 tier (resolvers, clients, server adapters) does the I/O
  through a vetted client. The design history records both under "SDK
  layering: a dial-free trust core, a vetted-client I/O tier" and "SSRF-guarded
  fetch: two flags, a corpus-locked transport". The second section's two flags
  are superseded by the rule below, as its own note says.
- **A caller may substitute its own networking.** An SDK has two layers: the
  types and primitives, which depend on no networking library, with the parts
  that dial nothing, such as crypto verification; and the network calls, where
  the SDK takes care of all protection, SSRF included. The SDK cannot foresee every
  deployment, so every network leg in all three SDKs also keeps a public way to
  supply the caller's own client or transport, even one without the SDK's SSRF
  protection: in Go a reader's or resolver's client option, `WithHTTPClient`,
  `WithPeerTransport` and `ContentFetchOptions.Transport`; in Python `http=`; in
  TypeScript `fetch`, `send`, `guardedSend` and `contentDispatcher`. The guard
  and the trust parameter apply to the clients the SDK builds. A client the
  caller supplies is used as given and is the caller's responsibility, and each
  option's documentation says so. The checks the protocol requires stay above any
  supplied client, because they are not SSRF protection: on the offer-derived RPC
  legs and the delivery fetch a URL must be https, because those legs carry a
  signature or a proof of possession, which never travels over plaintext,
  whatever client dials it; a face that builds a URL from a host builds an https
  one; and a key-directory read follows no redirect.
- **Our tests never supply a client to get past the guard.** A test that needs
  a live peer is a peer test (see [Test suites](#test-suites)). A test whose
  subject is that a supplied client is used exactly as given may supply an
  in-memory recorder that opens no socket. Suites written before this rule
  still reach a loopback origin through a supplied client that trusts it (the
  harness's `sdk/go/internal/tlsloopback`, `loopback_client` in
  `sdk/python/tests/harness/loopback.py` and `httpsToLoopback` in
  `sdk/ts/tests/harness/origin.ts`); no new test
  may, and moving those tests to the peer suites is separate work.
- Route every outbound fetch through the SSRF-guarded transport by default.
  Never add a way to turn the guard off. The SDK
  library code names no environment reader, and a structural test per SDK fails
  if it starts to (`sdk/go/internal/envguard`,
  `sdk/python/tests/test_guards_no_environment_reads.py`,
  `sdk/ts/tests/no-environment-reads.guard.test.ts`). Each parses every source
  file under its SDK's root except a path its exemption table names with a
  reason, and fails on an exemption that matches no file. A finding is any
  occurrence in code of a name in its language's set of environment readers: as
  an identifier, a member of any receiver, an imported name, or a string literal
  whose whole value is the name. The receiver does not matter, so a reader
  reached through an alias, a reflective lookup or a string key is refused like a
  direct call, and so is an unrelated name that happens to match: rename it.
  Comments are not code, and a name assembled at run time is not caught. Each
  guard's header gives its parser and why its set holds the names it does; the
  set and the exemption table are the code below it. No test overwrites
  the SDK's own module-level state either: a value a test overwrites is a switch
  only the tests reach, and the suite then proves the replacement, not the SDK. A
  second structural test per SDK fails if one starts to (`sdk/go/internal/patchguard`,
  `sdk/python/tests/test_guards_no_sdk_patching.py`,
  `sdk/ts/tests/no-sdk-patching.guard.test.ts`): in Go, an assignment to a
  package-level variable a non-test file of an SDK package declares, or a
  `clear`, `copy` or `append` that writes its elements; in Python, an
  assignment, a `del`, a `setattr`, `delattr`, `setitem` or `delitem`
  (`monkeypatch`'s too) or a `mock.patch` aimed at `fora_sdk`, directly or
  through a name an assignment binds to it; in TypeScript, `vi.mock` or
  `vi.doMock` of an SDK source path, resolved as Vitest resolves it (relative,
  root-relative or absolute), and `vi.spyOn`, an assignment or a reflective set
  aimed at one of its modules. Each has known limits. Go's misses taking a
  variable's address, calling a method on it, passing it to another function
  (`slices.Sort`, for one), and reaching it through a dot import or reflect.
  Python's misses a mutation through a method (`.update`, `.append`), a name
  assembled at run time, and a module reached some other way (a loop variable, a
  function's parameter, a destructured tuple). TypeScript's misses a mutation
  through a method (`.set`, `.push`), a value a harness module re-exports, a
  specifier assembled at run time, and an alias the Vitest config defines
  (`resolve.alias`). Each reads every test file except a path its
  exemption table names with a reason, and fails on an exemption that matches
  no file. Where the language allows, the guard's own state is also out of a
  test's reach. Go's classifier is a function declaration that builds its prefix
  table on each call, so no package variable holds anything a test could replace
  or empty. Python's guarded transports bind their entry functions, the address
  classifier `blocked_address` and the scheme decision `https_allowed`, when the
  client is built, so rebinding either name later does not reach a client
  already made. Those functions read module state, though (the classifier reads
  its prefix table on each call), and Python lets a test rebind any module
  global. TypeScript cannot bind at all: an ES module import is a live binding,
  and `vi.mock` replaces the module before the module that imports it loads, so
  binding at construction would hold the replacement. In Python, as in
  TypeScript, the patch guard is the control.
- Trust comes from one explicit parameter per SDK, applied to every leg the SDK
  builds itself: Go's `RootCAs` fields and `connect.WithRootCAs`, Python's
  `verify=` and TypeScript's `ca`. Without it each leg uses its default store:
  Go's system pool and Node's default store, which may consult their runtime's
  standard variables, and certifi in Python, which reads none. A trust value
  that names no certificate is never read as the default store: Go and
  TypeScript refuse an empty pool or list, and a Python context with no roots
  refuses every peer at the handshake. The
  SDK's code reads no environment variable for trust and takes no proxy from
  the environment.
- Report a refusal with a reason token, in all three languages, so a test and a
  corpus replay can compare the reason: through the language's one refusal error
  type when the function refuses with an error, or in the verdict's `reason` when
  it returns a verdict (ADR-002 rule 4).
- A public symbol added to Go is mapped in `sdk/parity/symbol-map.json` in the
  same change, with its Python and TypeScript names or the reason it has none.
- Within a major version an SDK's public API only grows. The API gates
  (`scripts/gates/gate-api-*.sh`) compare it with the last release, the newest
  `vX.Y.Z` tag merged into HEAD other than a tag on HEAD, and fail on what each
  SDK's tool reports as incompatible: apidiff for the Go module, griffe for the
  Python SDK, and the committed API reports for the TypeScript SDK. The one such
  change they allow is a new value, within its major, of a protocol or manifest
  version constant. To rename a symbol, keep the old name as a deprecated alias
  that calls the new one. Only a major release removes it, and a major release
  is not compared; list what it breaks under `### Breaking` in that SDK's
  `CHANGELOG.md`. Export every hand-written type a public signature names from
  an entry point: the TypeScript gate fails on one that no entry point exports,
  because no report would hold its members.
  [ADR-004](docs/architecture/adr-004-sdk-api-gates.md) records what each tool
  compares. A clone needs the release tags to run these gates
  (`git fetch --tags` from this repository's remote). The TypeScript SDK's API
  reports under `sdk/ts/api` are committed; after a change to its API or its doc
  comments, `python3 scripts/gates/api_diff.py ts --update` rewrites them. Until
  a release carries them, the TypeScript gate needs `--base-ref`, which
  `scripts/ci-local.sh` passes: it compares with the reports where the change
  left that ref, or, when the commit is already on it, as on a release's run,
  with the first reports committed there.

## Conformance corpora

A behavior that more than one SDK implements is pinned by a corpus: a JSON file
of rows that Go renders, or that ADR-002 rule 7 names as written by hand, and
that Python and TypeScript replay. The rules are in
[ADR-002: Conformance corpora](docs/architecture/adr-002-conformance-corpora.md).
In short:

- Go renders corpora in two ways: `conformance/corpusgen` writes the validation
  corpora under `conformance/corpus`, and every other rendered corpus has a Go
  emitter (`gen_*_test.go`) that only compares: `go test` fails when the
  committed file differs from the rendering, and leaves the rendering beside the
  corpus as `<corpus>.got` (gitignored). Never edit a rendered corpus by hand:
  run `scripts/vectors.sh`, which runs corpusgen and the emitters, moves every
  `.got` file over its corpus and runs the tests again, and commit the result.
  `sdk/go/internal/vectorio` holds the comparison. forbidigo refuses, in the Go
  SDK's tests and in every Go file of vectorio, the switch reads its forbid
  entries in `.golangci.yml` name, and `scripts/check-tree-unchanged.sh` fails
  the Go tests when they leave the tree changed.
  An emitter that needs a live peer is a peer test (`gen_*_vectors_peer_test.go`,
  see [Test suites](#test-suites)): its comparison runs in `scripts/peer-suites.sh go`,
  which `scripts/vectors.sh` does not run, so its corpus is regenerated from the
  `.got` file that run leaves.
- List every corpus in the registry, `sdk/parity/corpora.json`, one entry per
  case list. Every gate that enumerates corpora reads it; never list corpus
  locations anywhere else.
- Record every row's outcome in its `outcome` column: `accepted`, or
  `refused:<token>` with a token from the vocabulary, `sdk/parity/reasons.json`.
  Make the replay compare the token the SDK's public API reports, so a row
  that is refused for a different reason fails. ADR-002 rule 4 names the one
  face whose replay cannot, and what that replay asserts instead.
- Name a row by its pointer, `<corpus>#<row>`, wherever you reference it.
- Give every row one fault when its operation answers with one refusal. A row
  with two pins only a dependency the protocol states, where one check needs the
  other's result, and its emitter says which and why.
- Drive the replay through the SDK's public API, the same entry point a user
  calls.
- When a port does not meet a row yet, list the row in that port's one
  expected-failure file, with the outcome the port produces today. Make the
  entry fail both when the row starts passing and when the port fails
  differently.
- The corpus-contract gate (`scripts/gates/gate-corpus-contract.sh`) checks the
  registry, the outcome format, the vocabulary, the pointers and the
  expected-failure entries. ADR-002 records which rules it enforces and which
  reviewers enforce.

## Test suites

The rules are in
[ADR-003: SDK test suites](docs/architecture/adr-003-sdk-test-suites.md). In
short:

- Test through the public API. A test that calls a private function, or copies
  one, proves the copy.
- Every behavior that can fail has a negative test, and the negative test
  asserts the refusal reason, not only that something was refused.
- Prove that a test passes for the right reason: break the code under test in
  each way the test claims to catch, and watch it fail each time. Reverting the
  fix once is not enough.
- Put shared test code in the language's harness: `sdk/python/tests/harness/`,
  `sdk/ts/tests/harness/`, or in Go a test-only package under `sdk/go/internal`
  (`vectorio` for a helper the tests of more than one package share; `peernet`
  and `trustlegs` for the peer and trust-leg harness; `loopback` for every server
  those packages start; `recorder`, `tlsloopback` and `guardscan` for the
  responsibilities the table below gives them). Within one Go package, a helper
  that more than one of its test files uses lives in a `_test.go` file that
  declares no test.
- For each responsibility it names, the table below lists the harness file that
  holds it. Look there before writing a helper, add a row when you give the
  harness a new responsibility, and never write a second copy in a test file.
  Search for the call a helper wraps, not only its name. Import the SDK's own
  codecs, types and functions instead of copying them.
- No module imports a test module. Biome's `noRestrictedImports` (`biome.jsonc`)
  refuses one in TypeScript, and `sdk/python/tests/test_harness_boundary.py` in
  Python. In Go,
  `sdk/go/internal/harnessboundary` refuses a `_test.go` file that declares no
  test and names something a `_test.go` file declaring a test declares. Review
  enforces the rest: a test file that names a helper declared in another test
  file, and an import of a harness package from outside the harness. Helpers
  written before this rule may still sit in a test file and be used from
  another; review moves one when its file next changes.
- A test that needs a live peer is a peer test. `scripts/peer-suites.sh` runs
  it in a container on a Docker network of public address space, so the peer
  has an address the SSRF guard passes and the SDK reaches it through its
  normal guarded path; the test trusts the run's test CA only through the
  SDK's trust parameter. Select it explicitly (the Go build tag `peernet`, a
  test name starting with `TestPeer` and a file named `*_peer_test.go`, the
  pytest marker `peer`, a `*.peer.test.ts` file) and serve the peer with the
  language's peer harness, the harness modules whose names start with `peer`.
  Never route a dial around the guard's address check to reach a peer.
- Assert the precondition before the step that depends on it, and assert that
  the step happened before you read its result.
- A check that asserts an absence (no connection, no failure) carries a
  positive control that shows the step under it happened, and its break-check
  breaks the runner as well as the code.

| Responsibility | Python, under `sdk/python/tests/` | TypeScript, under `sdk/ts/tests/` | Go, under `sdk/go/internal/vectorio/` unless a package is named |
|---|---|---|---|
| Corpus locations and reader, row pointers, outcomes | `harness/corpus.py` | `harness/corpus.ts` | `vectorio.go`, `corpusrows.go` |
| A port's expected failures | `harness/corpus.py`; the Web Bot Auth -01 rows, `harness/wba01_pending.py` | `harness/corpus.ts`; the Web Bot Auth -01 rows, `harness/wba01-pending.ts` | |
| The SSRF corpora's rows: the address rows, the redirect chains and the redirect cap, the schemes and the redirect-scheme hops | `harness/corpus.py` (`RESERVED_ROWS`, `ACCEPTED_ROWS`, `url_host`, `REDIRECT_CHAINS`, `REDIRECT_CAP`, `SCHEME_ROWS`, `REDIRECT_SCHEME_ROWS`) | `harness/corpus.ts` (`RESERVED_ROWS`, `ACCEPTED_ROWS`, `expectReservedRefusal`, `urlHost`, `REDIRECT_CHAINS`, `REDIRECT_CAP`, `REDIRECT_SCHEME_ROWS`, `SCHEME_ROWS`) | `resolvers/corpus_harness_test.go` (`reservedRows`, `reservedURL`) |
| Acceptance-corpus rows as SDK inputs, and a request to accept | `harness/acceptance.py` | `harness/acceptance.ts` | `acceptancerows.go`, `fixtures.go` (`TransactionRequest`) |
| Keys and bytes, and an Ed25519 check of raw bytes | `harness/origin.py` (`make_key`, `ed25519_verifies`); an Exchange's own offer key, `harness/client.py` (`exchange_offer_key`) | `harness/keys.ts`; the check is the SDK's own `ed25519Verify` | `fixtures.go` (`SeedKey`, `SeedBytes` and `KeyFromSeed`, `FreshSigner` and `KeyUnder`, `Thumbprint`, the RFC 8037 and RFC 9421 seeds, the authentication page's example requests) |
| Key resolvers, replay store, header bag | `harness/replay.py` | `harness/requests.ts` | |
| The identity and the key directory URL an accepted verdict names | `harness/replay.py` (`identity_of`, `key_directory_of`) | `harness/requests.ts` (`keyDirectoryOf`) | |
| Test clocks: a fixed instant, an instant the test moves, the poller's clock | `harness/origin.py` (`MutableClock`, `DeterministicClock`) | `harness/requests.ts` (`fixedClock`) | |
| A signed URL verified under one key, and a signed-URL row | `harness/replay.py` (`verify_signedurl_under`, `verify_signedurl_row`) | `harness/requests.ts` (`verifySignedUrlUnder`, `verifySignedUrlRow`) | |
| Reason check | `harness/replay.py` | `harness/corpus.ts` | `fixtures.go` |
| Client faces, agent, config, signed offer, the test Exchange's host and URL | `harness/client.py` (`ASYNC_FACE`, `SYNC_FACE`; `Face.build` takes `verify=`; `Face.closing` runs a call and closes the client) | `harness/client.ts` | `fixtures.go` (the agent and its `Requester`, the Exchange's host and URL) |
| What a client face is built over: an answerer's clients, or the loopback ones | `harness/client.py` (`Transports`, `Answerer`), `harness/loopback.py` (`LOOPBACK`) | | |
| A client over a send that records, on its configured leg and its routed one | `harness/client.py` (`Face.client` over a `Recorder`) | `harness/client.ts` (`recordingFace` for any client face, `withoutRequester`, `recordingClient`, `signingClient`) | |
| Sample requests and answers for the client verbs | `harness/verbs.py` | `harness/client.ts` (`samplePush`) | |
| The failure a call ends in, and an error's cause chain | `harness/client.py` (`call_fails`, `discover_fails`, `fetch_fails`, `caused_by`) | `harness/client.ts` (`settle` and its `Settled`, `rejection`, `thrown`, `callError`, `thrownCallError`, `discoverFails`, `causedBy`, `refusedByGuard`); a delivery fetch at a live edge, `harness/peernet.ts` (`fetchFails`) | `connect/testsupport_test.go` (`callErrorFrom`, `refusal.discover`), `connect/support_peer_test.go` (`refusal.fetch`, `edgeReason`) |
| A send that records what a client or signer sent | `harness/client.py` (`Recorder`) | `harness/client.ts` (`recordingSend`), `harness/requests.ts` (`capturingSend`) | the `recorder` package (`sdk/go/internal/recorder`: `Transport`) |
| A server the harness starts: its address (loopback unless given), TLS, host, port, URL, connection count and stop, and a call run while counting its connections | `harness/loopback.py` (`serve`, `server_context`, `CountingServer` and its `counting`); `harness/origin.py` (`Origin.counting`, `with Origin()`) | `harness/loopback.ts` (`listenLoopback`, `listenOn`, `stopServer`, `countConnections`, `requestPath`); `harness/origin.ts` (`atOrigin`) | the `loopback` package (`sdk/go/internal/loopback`: `Start`, `Options`, `Serve`) for the harness packages' servers; a package's support files serve its own documents with `httptest` |
| A client a suite written before the guard rule supplies to reach a loopback origin (see [SDK code](#sdk-code)) | `harness/loopback.py` (`loopback_client`, `loopback_async_client`, `close_loopback_clients`) | `harness/origin.ts` (`loopbackFetch`, `httpsToLoopback`) | the `tlsloopback` package (`sdk/go/internal/tlsloopback`: `Client`) |
| A fixed answer to every request, recording each one, for a resolver's transport or on a server the harness starts | `harness/client.py` (`Recorder`, its `serve`) | `harness/loopback.ts` (`Answer`, `writeAnswer`, `fetchAnswering`, `listenAnswering`, `listenJson`) | the `recorder` package (`Reply`, `Func`) for a transport; `loopback.Answer` on a server the tests start; on a peer, `peernet.Replying` |
| A response body that stalls after its first bytes | | `harness/loopback.ts` (`stalledBody`) | |
| Served well-known documents and their keys | `harness/origin.py` | `harness/origin.ts` | |
| Peer that verifies each request | `harness/signed_peer.py` | `harness/signed-peer.ts` | |
| Peer harness: a live TLS peer on the peer network, its address check and the proxy canary | `harness/peernet.py` (a plaintext peer too: `serve(plaintext=True)`) | `harness/peernet.ts` (a plaintext peer too: `PeerOptions.plaintext`; each request received: `requests`, `paths` derived from it, `received` for the one request; a request's `url` is its target, the path and the query, as Go's `Request.URL`), `harness/peernet-proxy.ts` (the peer run's global setup), `harness/peer-material.ts` | the `peernet` package (`sdk/go/internal/peernet`; each request received, its body included: `Peer.Paths`, `Peer.Received`; a peer giving one fixed answer: `Replying`) |
| Every leg the SDK builds that takes a trust parameter, driven in process and against the peer, and its contract (a leg, its target, its outcome) | `harness/trust_legs.py` (`Leg`, `Target`, `Outcome`, `drive`) | `harness/trust-legs.ts` (`Leg`, `Target`); the peer harness imports it | the `trustlegs` package (`sdk/go/internal/trustlegs`), with each package's `root_cas_legs_test.go` |
| The guarded factories by name, each with the face its client is driven on, and one GET through a client each builds, sent the same way whichever factory built it | `harness/trust_legs.py` (`FACTORIES`, `GETS`) | | `resolvers/corpus_harness_test.go` (`guardedGet`) |
| The resolver faces that read a host another party named, by the name the corpora give each | `harness/trust_legs.py` (`HOST_FACES`) | `harness/trust-legs.ts` (`HOST_FACES`, `FaceOptions`) | `resolvers/faces_test.go` (`hostFaces`, `faceOptions`) |
| In-process Exchange | `harness/exchange.py` | | |
| The proxy variables a client the suite itself builds must not inherit | `harness/ssrf_env.py` (`SSRF_ENV`, which a test sets on purpose); the loopback clients take none (`harness/loopback.py`, `trust_env=False`) | `harness/ssrf-env.ts` (`SSRF_ENV`, which a test sets on purpose); the loopback fetches take none (`harness/origin.ts`, an undici `Agent` as their dispatcher) | |
| The system resolver's answer for a name, as a test chooses it | `harness/ssrf_env.py` (`answer_dns`, `NO_ADDRESS`, `NO_ANSWER`) | `harness/ssrf-env.ts` (`dnsModule`, `dnsAnswers`, `dnsAsked`, `resetDns`) | |
| Edge runtime sandbox | | `harness/edge-sandbox.ts` | |
| Paths in the repository and the SDK tree | `harness/paths.py` (`REPO_ROOT`, `PY_SDK`, `PY_TESTS`, `TS_SDK`, `TS_PACKAGE`, `SYMBOL_MAP`, `PARITY_MATRIX`) | `harness/paths.ts` (`here`, `REPO_ROOT`, `repoJson`, `sourceText`, `sourcesUnder`) | the `guardscan` package (`sdk/go/internal/guardscan`: `Root`) |
| The walk the structural guards share: the files a guard reads, its exemption table, and the exemptions that match no file | `harness/paths.py` (`scan`) | `harness/paths.ts` (`scan`, `Exemption`, `exemptionOf`, `SOURCE`) | the `guardscan` package (`Walk`, `Table`, `Exemption`, `New`) |

## Release scripts

- A script that publishes takes an explicit `--dry-run` argument, and the real
  publish and the dry run share one invocation. Never run a publishing script to
  see what it does.
- Derive each ecosystem's version spelling (Go, npm, PyPI) in one place, and
  read it from there everywhere; never strip or rewrite a tag by hand in one
  step.
- Every step a release takes, the irreversible ones especially, has a check that
  runs before the irreversible step.

## Documentation

- The site and the proto comments state the protocol as it is. A change to
  behavior updates the page and the proto comment that describe it, and the
  changelog entry (`proto/CHANGELOG.md` and the site changelog). A change to an
  SDK's public API is recorded there too, as one entry that names the SDKs it
  touches, tagged with its scope, for example
  `(SDK API additions; no wire change)`. What a major release breaks is also listed
  in that SDK's `CHANGELOG.md` ([SDK code](#sdk-code)).
- Cite an external specification by its published name and section, at the
  version this repository implements.
