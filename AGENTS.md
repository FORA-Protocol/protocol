# Instructions for contributors and coding agents

This file states how to write code in this repository. It applies to every
change, whoever or whatever writes it. `CLAUDE.md` imports this file, so agents
that read either one get the same rules. The decisions behind these rules are in
[`docs/architecture/`](docs/architecture/); the reasoning behind the wire format
is in [`docs/design-history.md`](docs/design-history.md).

Read the rules for the job your change does. Most changes touch more than one.

## The repository

[`README.md`](README.md#whats-in-this-repo) maps the trees. In short:

- `proto/` is the wire format. Within `fora.v1` it only grows, and
  `buf breaking` enforces that.
- `gen/` holds the generated code: buf writes it from `proto/`, and
  `scripts/gen-sdk-types.sh` writes the Pydantic and Zod types and the JSON
  Schemas. Never edit a generated file by hand; regenerate it. The few
  hand-written support files there say so in their first lines, for example
  `gen/jsonschema/jsonschema.go` and `gen/python/wire/base.py`.
- `sdk/go`, `sdk/python`, and `sdk/ts` are the hand-written software development
  kits (SDKs). Go is the reference implementation: Python and TypeScript
  implement the behavior Go defines, and the conformance corpora prove it.
- `sdk/parity/symbol-map.json` maps every public Go symbol to its Python and
  TypeScript names, or records why one has none. The generator writes
  [`docs/sdk-parity-matrix.md`](docs/sdk-parity-matrix.md) from it.
- `conformance/` checks the proto, its documentation and its examples.
- `scripts/release/` builds, checks, and publishes a release
  ([`RELEASING.md`](RELEASING.md)).
- `website/` is the documentation site.

## Gates

Run `make ci` before you push. The root `Makefile` holds every check that
continuous integration (CI) runs, and each workflow sets up its tools and calls a
target of it. Add a check to a target, never to a workflow. Pass `BASE_REF=REF`
when the base of your pull request is not `origin/main`.

The quality gates live in `scripts/gates/`. Each gate is one file named
`scripts/gates/gate-<name>.sh`, so `ls scripts/gates/gate-*.sh` lists them, and
`scripts/gates/run.sh` runs them all. Each gate runs its tool through
`scripts/gates/ratchet.py`. The gates follow these rules:

- A finding that is not in the gate's baseline fails the build. Hold new code to
  zero findings.
- The baseline holds the findings this repository inherited. It only shrinks. An
  entry that no longer occurs also fails the build. CI refuses a baseline that
  gained an entry, or that allows a worse size, since your change left the base
  branch. CI compares with the baseline at their merge base. In CI, the base is
  a pull request's base branch, the commit `main` pointed at before a push, or,
  for a release tag, the point where the tagged commit left `main`. CI accepts
  one more kind of entry: a finding in a tree that `EXCLUDED` in
  `scripts/gates/scope.py` declared at the merge base and no longer declares,
  because the gates did not read that tree at the merge base. `EXCLUDED` itself
  only shrinks.
- A finding is identified by its file, rule, message, and the text of the line
  it points at, not by its line number, so each function's finding is its own
  entry. Editing that line makes the finding a different entry. A line that
  moves to another file unedited keeps its entry only when git reports the new
  file as a rename or a copy of the old file. `record --base-ref <base>` then
  carries the entry to the new file, and the baseline diff shows the move. Git
  reports a new file as a copy when the new file and a file that the same
  change edits are at least 50% similar. The same line in any other file is a
  new finding, even when the change removes the line from its old file. So a
  function that moves between two files that both existed at the base, or into
  a new file that git does not report as a copy, takes no entry with it. Fix
  its findings in the change that moves it. Two kinds of finding are exceptions:
  - An inline suppression's entry never moves to another file. It follows its
    file only when git sees the file renamed.
  - The duplication gate reports a clone with no line. The clone's entry holds a
    hash of the fragment jscpd reports, which is the text of one of the clone's
    two copies, picked by the order jscpd reads the files in, through the token
    after it. A rename or a move that changes that order, or an edit right after
    a copy, can change the hash. The inherited clone is then a different
    entry, `record` does not carry the old entry, and CI refuses a baseline that
    gains one. Remove the copy. A clone names two files. While jscpd reports
    the same hash, `record --base-ref <base>` carries the clone's entry only
    when git reports each of the two files that changed as a rename or a copy.
- A finding that measures something (a function's length or complexity, an
  argument count, a file's length) is baselined at its size. The size may
  shrink, and the build fails if it grows. A maintainability index works the
  other way: it may rise, and the build fails if it falls.
- After you fix or shrink a baselined finding, run the gate's `record`
  command (`scripts/gates/gate-<name>.sh record`) to remove or lower its entry,
  and commit the baseline with the change. Until you do, the gate fails, so the
  baseline always matches the tree. After you rename or split a file, stage the
  change and run `scripts/gates/gate-<name>.sh record --base-ref <base>`. That
  command carries the file's entries to where git sees the file renamed or
  copied: the entries of the findings on its lines, and an entry about the
  whole file, such as its length. It does not carry a clone whose hash the
  rename or the split changed (see the clone rule earlier in this list).
- Change a gate's tool, its version pin, or its config in a change of its own
  that edits nothing else. A gate script passes each file that decides what its
  tool reports with `--tool-file`, and the helper it runs passes its toolchain's
  pins the same way. A `FILE#PART` names part of a file. For a manifest that
  pins a tool, the part is the tool's key. For a lockfile, the part is the
  tool's package, which stands for the package, the packages only the gate's
  tools bring (a platform binary, or a dependency of the tool's own), and the
  entries that record its pin. A tool that a lockfile pins is named in the
  manifest beside it too. The rest of such a file is not the tool: it is the
  code's own version and dependencies, including a dependency the tool shares
  with the code.
- Suppose a tool file changed since the base, and your change edits nothing else
  but baselines (no other file, and nothing of a file named in part beyond the
  tool's part). Then `record --base-ref <base>` re-keys the entries of each
  file at the sizes the tool measures after the change. A change that also edits
  anything else re-keys nothing. So an upgrade that moves a dependency the tool
  shares with the code waits until that dependency has moved in a change of its
  own. A finding that the upgraded tool reports beyond those fails like any
  other new finding. A formatter that rewrites a line makes the findings on that
  line different entries, so run the formatter in a change of its own and fix
  them there.

Every tracked source file is hand-written and gated, except the generated code.
`GENERATED` in `scripts/gates/scope.py` declares the generated code in one place,
and each entry there names the generator that writes it. A generated file also
says so in its first lines (`Code generated ... DO NOT EDIT.`). The scope gate
(`scripts/gates/gate-scope.sh`) fails when a hand-written file is not read by
every gate of its language, or when a gate of a language reads generated code.
The private-reference gate is not a gate of a language. It reads every tracked
text file and path, generated code included, because a generated file can carry
a reference from the proto comment that it came from. So a generator's change
adds the generator's output to `GENERATED`, and a tool's config never leaves a
hand-written file out. No hand-written path is excluded: `EXCLUDED` in `scope.py`
is empty, and it only shrinks. The documentation site (`website/`) is gated like
every other tree. The gates of their language read its TypeScript, JavaScript,
and Python. Biome (format and lint) reads its Astro components, and so does the
checker that `astro check` runs (types, in `scripts/gates/gate-astro-types.sh`).
The three gates that read every source read the site too. The root `Makefile`,
and any other `Makefile` or `*.mk` file, is read by those three gates and linted
by checkmake with its default rules (`scripts/gates/gate-make-lint.sh`).

The size and complexity limits apply to every file, tests included, because
people have to read and maintain a test as they do other code. The following
table lists the limits:

| Language | File | Function | Arguments | Complexity |
|---|---|---|---|---|
| Go | 500 lines | 80 lines, 50 statements | 5 | cyclomatic 10, cognitive 15, nested `if` 5 |
| Python | 500 lines | 50 statements, 12 branches, 6 returns | 6 | cyclomatic 10 |
| TypeScript, JavaScript, Astro | 400 lines | 60 lines | 5 | cognitive 15 |
| Make | 400 lines | 5 recipe lines per target | none | none |

A line is at most 120 characters in Go and 100 in Python. The TypeScript
formatter wraps at 120. Cyclomatic complexity 10 is McCabe's limit, the one that
NIST SP 500-235 recommends. Cognitive complexity 15 is the default of the tools
that measure it. Ruff measures no cognitive complexity and biome measures no
cyclomatic complexity, so each language has the measures its tools provide. When
a limit is exceeded, split the function or the file along its responsibilities.
Do not move code around only to get under the number. When a change must grow a
file that is at its file-length entry, first split the file along its
responsibilities, in a commit of its own. Never shorten, reword, or restyle
text, or change an import style, to make room. Spelling a type or an import
differently from its siblings to save a line is the same shortcut. For example,
write `ssl.SSLContext` where the sibling modules write it, not `SSLContext`.

The gates catch textual copies and limit violations. They cannot catch a copy
that someone rewrote instead of pasting: the same test in two languages, a short
helper written again, or data restated in another format. After CI passes,
every change gets a review that looks for exactly those, so search for the
existing helper before you write one.

Never suppress a finding inline. The inline-suppression gate fails on a new
suppression, in every form the tools read. The baseline holds the suppressions
this repository inherited. The gate reads a comment form only in a comment, as
the language's own lexer finds it (Python's `tokenize`, Go's scanner, and the
TypeScript parser), so a marker in a string is not counted and a marker in a
comment always is. `scripts/gates/inline_suppressions.py` holds the exact
patterns for the following forms:

- Go: `//nolint`, `//lint:ignore` and `//lint:file-ignore`, `//revive:disable`
  in each of its forms, `//gocognit:ignore` and `//gocyclo:ignore`, and gosec's
  `#nosec` in a comment and `//gosec:disable` (which `.golangci.yml` also turns
  off).
- Python: `# noqa` in any letter case, the file-wide `# ruff: noqa` and
  `# flake8: noqa`, ruff's `# ruff: ignore[...]`, `# ruff: file-ignore[...]`
  and `# ruff: disable[...]`, `# isort: skip` anywhere in a comment,
  `skip_file` and `off`, `# fmt: off`, `# fmt: skip` and `# yapf: disable`,
  `# type: ignore`, `# ty: ignore`, a `# mypy:` inline-config line, and `no_type_check`
  on any line of code that names it (the decorator under any name, and its import).
- TypeScript and JavaScript: `biome-ignore`, `@ts-ignore`, `@ts-expect-error`,
  `@ts-nocheck` in any letter case and `eslint-disable`, in a line or a block
  comment or at the start of any line of one, and the double assertion through
  `unknown` (`as unknown as`, and in TypeScript the `<unknown>` form).
- Astro: the TypeScript forms, and `biome-ignore` in an HTML comment
  (`<!-- biome-ignore ... -->`). The Astro compiler finds the frontmatter and the
  scripts, which the TypeScript parser reads; the template has no lexer, so there
  a form is counted wherever it appears, and a component that names one builds it
  from parts.
- Make: no form of its own. checkmake reads no suppression comment, and the gate
  gives it an empty config, so no `checkmake.ini` turns a rule off.
- Every language the duplication gate reads, shell and Make included: jscpd's
  `jscpd:ignore-start` and `jscpd:ignore-end`, anywhere on a line, in a string
  too, because jscpd also honors one that a comment quotes. A file that names
  them builds them from parts.

If a rule is wrong for a case, add an exclusion to the tool's config with a
comment that gives the reason, and say why in the pull request. "The tool is
noisy" is not a reason. Exclusion lists only shrink.

A gate whose tool is missing fails and prints the install command. It is never
skipped.

## Make the wrong way not exist

Prefer a design in which the wrong form cannot be written over a check that
finds the wrong form afterward. A hand-written check catches the forms its
author listed. A form that cannot be written leaves no form to miss. Take the
first of these options that fits:

1. **Types and construction.** One place states a fact, everything else derives
   from it, and construction refuses a second statement.
2. **A static refusal by an existing tool**, where types cannot express the
   rule. Use a name ban for each concern (`depguard` or `forbidigo` in Go, ruff
   TID251 in Python, biome's `noRestrictedImports` or `noRestrictedGlobals` in
   TypeScript). Use a structural ban (ast-grep) for a call or a composition that
   a name ban cannot see. Where such a rule does not fit some paths, exclude
   those paths for that rule in the tool's config, as [Gates](#gates) says. The
   config of a rule you add also says why the rule exists.
3. **A hand-written check**, only when a change asks for one. It is a check, not
   a refusal. A check you add covers every form that the tool whose input it
   reads accepts, taken from that tool's documentation at its pinned version.
   Prove a check that is a test as [Test suites](#test-suites) says. Some forms
   the test does not catch. Record each such form as a known limit next to the
   rule that the test enforces, in this file or in the rule's ADR (architecture
   decision record). Do not record it in the test's comment, because a test's
   comment states only what the test checks
   ([ADR-003](docs/architecture/adr-003-sdk-test-suites.md), decision 7).

When a review finding exists because the wrong way was the easy way, remove the
easy wrong way in the fix, where that fits the change. When removal does not fit,
fix the instance and open an issue for the structural fix.

When you describe how a rule is enforced, name only what the tooling enforces.
Such a sentence is a claim, and [Every change](#every-change) applies to it as
it does to a comment.

## Every change

- **No test-only switch.** No environment variable, package variable, build-tag
  branch, option, or field may exist so that a test can relax a check, exported
  or not. A parameter that production code never sets is such a switch even when
  it is an argument. A test that needs different behavior supplies its own
  client, resolver, clock, or key through the public API, never a client that
  gets it past the SSRF guard (see [SDK code](#sdk-code)). No SDK reads
  `SKIP_SSRF` or `ALLOW_INSECURE` (see [SDK code](#sdk-code)), and no Go emitter
  reads `FORA_UPDATE_VECTORS` (see
  [Conformance corpora](#conformance-corpora)). No change may add a variable
  like them.
- **No duplication.** Before you write a helper, fixture, or constant, search
  for an existing one. Shared test code lives in the language's test harness
  (see [Test suites](#test-suites)). Write data that several places need, such
  as a list of corpora or a set of labels, once, and read it everywhere else.
  The duplication gate catches textual copies, and reviewers catch the rest.
- **A comment is a claim.** A comment, docstring, changelog line, or step name
  that states a checkable property must be true of the code. Check it before you
  commit it, and re-check every such sentence that your change makes false.
- **This repository is public.** Tracked files never name an issue-tracker key,
  a private repository, a developer's local path, or a customer. Describe the
  behavior or the reason instead. The one exception is the private-reference
  gate's own pattern list, `scripts/gates/private_references.py`, and its tests.
  A list that refuses the private repositories has to name them, as a
  `.gitignore` names what it ignores, and the names are already in this
  repository's history. The private-reference gate
  (`scripts/gates/gate-private-references.sh`) fails on such a reference in any
  tracked text file or path. The docstring of
  `scripts/gates/private_references.py` lists the kinds the gate refuses, once.
  The gate has no exception list and no inline form, and its baseline stays
  empty, so rewrite a reported line. A customer's name has no pattern, so review
  catches it. Examples use a fictional cast on `.example` domains, never a real
  company as an actor. `scripts/check-doc-conformance.sh` refuses the hosts and
  identifiers of the companies that the cast replaced.
- **Commits** use the subject form `Area: sentence` (for example
  `Go SDK: refuse a Signature-Agent member with parameters`), one change per
  commit.

## SDK code

- Keep the layers apart. The L1 trust core never opens a network connection
  and takes its clock as an input. The L2 tier (resolvers, clients, and server
  adapters) does the input and output (I/O) through a vetted client. The design
  history records both under "SDK layering: a dial-free trust core, a vetted-client
  I/O tier" and "SSRF-guarded fetch: two flags, a corpus-locked transport".
  Server-side request forgery (SSRF) is an attack that makes a server fetch an
  address the attacker chooses. The rule that follows supersedes the second
  section's two flags, as that section's own note says.
- **A caller may substitute its own networking.** An SDK has two layers: the
  types and primitives, which depend on no networking library, with the parts
  that dial nothing, such as crypto verification; and the network calls, where
  the SDK takes care of all protection, SSRF included. The SDK cannot foresee every
  deployment, so every network call in all three SDKs also keeps a public way to
  supply the caller's own client or transport, even one without the SDK's SSRF
  protection: in Go a reader's or resolver's client option, `WithHTTPClient`,
  `WithPeerTransport` and `ContentFetchOptions.Transport`; in Python `http=`; in
  TypeScript `fetch`, `send`, `guardedSend` and `contentDispatcher`. The guard
  and the trust parameter apply to the clients the SDK builds. A client the
  caller supplies is used as given for the dial, so its address check and its
  TLS trust are the caller's responsibility, and each option's documentation
  says so. The checks the protocol requires stay above any supplied client,
  because they are not SSRF protection:
  - Every leg a client builds that carries a signature or a proof of possession
    (the home Exchange, the Broker, a catalog, the operator plane and the
    offer-derived RPC calls), and the delivery fetch, refuses a URL that is not
    https, because a signature never travels over plaintext, whatever client
    dials it. In Go and Python those legs also refuse to follow a redirect; in
    TypeScript a supplied `send` or dispatcher must not follow one, and the
    client fails a 3xx answer.
  - Every document read requires https on the first URL and on every redirect,
    follows at most five redirects and none that carries credentials, and a
    key-directory, revocation-list or `/.well-known/fora.json` read follows no
    redirect. Profile 1.1 added the last two; the Python and TypeScript SDKs
    still follow redirects there, as their expected failures of the
    `document-fetch` corpus record.
  - A face that builds a URL from a host builds an https one.

  In Go, a transport the SDK builds over a caller's base transport
  (`WithGuardedBaseTransport`, `ContentFetchOptions.BaseTransport`,
  `NewGuardedTransport`) also resets the TLS settings that would turn
  verification off. The low-level signing transports carry no https check: they
  are the documented way to send a message the SDK would refuse to build.
  A test of that option builds its client with the `own_client` concept
  (ADR-005 rule 2); no other test supplies a client.
- Route every outbound fetch through the SSRF-guarded transport by default.
  Never add a way to turn the guard off. In all three SDKs, the dial-time address
  guard and the https-only scheme guard are always on, and no environment
  variable relaxes either. No SDK has a guarded client or fetch factory that
  reads the environment. Do not add a
  flag that relaxes a guard, and do not write a test that needs one. The SDK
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
- Trust comes from one explicit parameter per SDK. The SDK applies it to every
  request path that the SDK builds itself: Go's `RootCAs` fields and
  `connect.WithRootCAs`, Python's `verify=`, and TypeScript's `ca`. Without the
  parameter, each request path uses its default store: Go's system pool and
  Node's default store, which may consult their runtime's standard variables,
  and certifi in Python, which reads none. A trust value that names no
  certificate is never read as the default store. Go and TypeScript refuse an
  empty pool or list, and a Python context with no roots refuses every peer at
  the handshake. The SDK's code reads no environment variable for trust and
  takes no proxy from the environment.
- Report a refusal with a reason token, in all three languages, so a test and a
  corpus replay can compare the reason. When the function refuses with an error,
  report the token through the language's one refusal error type. When the
  function returns a verdict, report it in the verdict's `reason` (ADR-002
  rule 4).
- When you add a public symbol to Go, map it in `sdk/parity/symbol-map.json` in
  the same change, with its Python and TypeScript names or the reason it has
  none.
- Within a major version, an SDK's public API only grows, except for a break
  the SDK's `CHANGELOG.md` lists. The API gates
  (`scripts/gates/gate-api-*.sh`) compare the API with the last release, which
  is the newest `vX.Y.Z` tag merged into HEAD other than a tag on HEAD. They fail
  on what each SDK's tool reports as incompatible: apidiff for the Go module,
  griffe for the Python SDK, and the committed API reports for the TypeScript
  SDK. They allow two such changes: a new value, within its major version, of
  a protocol or manifest version constant, and a break that the unreleased
  section of that SDK's `CHANGELOG.md` names under `### Breaking`, as the code
  span the gate prints (`sdk/go/helpers.Name`, `fora_sdk.module.name`,
  `./entry.Name`). To rename a symbol without a break, keep the old name as a
  deprecated alias that calls the renamed symbol. The gates do not compare a
  major release; list what it breaks there too. Export
  every hand-written type that a public signature names from an entry point. The
  TypeScript gate fails on a type that no entry point exports, because no report
  would hold its members.
  [ADR-004](docs/architecture/adr-004-sdk-api-gates.md) records what each tool
  compares. A clone needs the release tags to run these gates
  (`git fetch --tags` from this repository's remote). The TypeScript SDK's API
  reports under `sdk/ts/api` are committed. After a change to the SDK's API or
  its doc comments, run `python3 scripts/gates/api_diff.py ts --update` to
  rewrite them. Until a release carries the reports, the TypeScript gate needs
  `--base-ref`, which `make gates` passes. The gate compares with the
  reports where the change left that ref. When the commit is already on that
  ref, as in a release's run, the gate compares with the first reports committed
  there.

## Conformance corpora

A corpus pins a behavior that more than one SDK implements. A corpus is a JSON
file of rows. Go renders the rows, or ADR-002 rule 7 names them as written by
hand, and Python and TypeScript replay them. The rules are in
[ADR-002: Conformance corpora](docs/architecture/adr-002-conformance-corpora.md).
In short:

- Go renders corpora in two ways. `conformance/corpusgen` writes the validation
  corpora under `conformance/corpus`. Every other rendered corpus has a Go
  emitter (`gen_*_test.go`) that only compares: `go test` fails when the
  committed file differs from the rendering, and leaves the rendering beside the
  corpus as `<corpus>.got` (gitignored). Never edit a rendered corpus by hand.
  Instead, run `scripts/vectors.sh`, which runs corpusgen and the emitters,
  moves every `.got` file over its corpus, and runs the tests again, and commit
  the result. `sdk/go/internal/vectorio` holds the comparison. In the Go SDK's
  tests and in every Go file of vectorio, forbidigo refuses the switch that the
  forbid entries in `.golangci.yml` name. `scripts/check-tree-unchanged.sh`
  fails the Go tests when they leave the tree changed.
- List every corpus in the registry, `sdk/parity/corpora.json`, one entry per
  case list. Every gate that enumerates corpora reads the registry. Never list
  corpus locations anywhere else.
- Record every row's outcome in its `outcome` column: `accepted`, or
  `refused:<token>` with a token from the vocabulary, `sdk/parity/reasons.json`.
  Make the replay compare the token that the SDK's public API reports, so a row
  that the SDK refuses for a different reason fails. ADR-002 rule 4 names the one
  face whose replay cannot, and what that replay asserts instead.
- Name a row by its pointer, `<corpus>#<row>`, wherever you reference it.
- Give every row one fault when its operation answers with one refusal. A row
  with two pins only a dependency the protocol states, where one check needs the
  other's result, and its emitter says which and why.
- Drive the replay through the SDK's public API, the same entry point a user
  calls.
- When a port does not pass a row, list the row in that port's one
  expected-failure file, with the outcome the port produces. Make the entry
  fail both when the row starts passing and when the port fails differently.
- The corpus-contract gate (`scripts/gates/gate-corpus-contract.sh`) checks the
  registry, the outcome format, the vocabulary, the pointers and the
  expected-failure entries. ADR-002 records which rules the gate enforces and
  which rules reviewers enforce.

## Test suites

The rules are in
[ADR-003: SDK test suites](docs/architecture/adr-003-sdk-test-suites.md). In
short:

- Test through the public API. A test that calls a private function, or copies
  one, proves the copy.
- Every behavior that can fail has a negative test, and the negative test
  asserts the refusal reason, not only that something was refused.
- Prove that a test passes for the right reason: break the code under test in
  each way the test claims to catch, and watch the test fail each time.
  Reverting the fix once is not enough.
- Put shared test code in the language's test harness. In Python, the harness is
  the package `sdk/python/tests/harness`. In TypeScript, it is the directory
  `sdk/ts/tests/harness`. In Go, it is a package under `sdk/go/internal` that
  only tests and other harness packages import, or a `_test.go` file that
  declares no test.
  [ADR-005](docs/architecture/adr-005-test-vocabulary.md) names the concepts the
  harness provides (peer, answer, keys, agent, client, clock, refusal, corpus
  rows), the same in all three languages. In Go, the part of the harness that
  builds on the SDK (clients, the Exchange and origin peers, `Refused`) is
  `sdk/go/internal/harness/stack`. Search the harness before you write a helper,
  add to the harness, and never write a second copy in a test file. Import the
  SDK's own codecs instead of copying them. No module imports a test module.
  Biome's `noRestrictedImports` (`biome.jsonc`) refuses such an import in
  TypeScript, and `sdk/python/tests/test_harness_boundary.py` refuses it in
  Python. The files of a Go package share one scope and never import each
  other, so in Go the rule reads: a helper that more than one file of a package
  uses lives in a `_test.go` file that declares no test, or in a harness
  package. The tests in `sdk/go/internal/harnessboundary` enforce the Go rule
  over the whole Go tree. They refuse a `_test.go` file that names something
  declared by another `_test.go` file that declares a test, and an import of a
  harness package from a file that is neither a `_test.go` file nor part of a
  harness package. The list of harness packages is in that test; add a new one
  to it.
- The table that follows these rules lists, for each responsibility it names,
  the harness file that holds the responsibility. Add a row when you give the
  harness a new responsibility. Search for the call a helper wraps, not only
  its name.
- A test that sends a request is a peer test. `scripts/peer-suites.sh` runs the
  test in a container on a Docker network of public address space. The peer has
  an address that the SSRF guard passes, and the SDK reaches the peer through
  its normal guarded path. The test trusts the run's test certificate authority
  (CA) only through the SDK's trust parameter. No test injects a client or a
  transport to reach a peer. Get the peer, keys, clocks, and answers from the
  language's harness ([ADR-005](docs/architecture/adr-005-test-vocabulary.md)).
  A fixture that needs a peer fails outside the container and says to run
  `scripts/peer-suites.sh`. A test that sends nothing runs anywhere. Never
  route a connection around the guard's address check to reach a peer.
- A language's tests are not split into peer and non-peer: no marker, mode,
  build tag, or list of fixtures tells them apart.
  `scripts/peer-suites.sh <language>` runs the whole suite of `sdk/go/...`,
  `sdk/python/tests`, or `sdk/ts` in the container. So no test that sends a
  request runs on the host, none is skipped, and `make proto` leaves those
  suites out of its host run. A fixture that needs the peer network fails
  outside it with one sentence, written the same in each harness: `a test that
  sends a request runs only on the peer network; run scripts/peer-suites.sh
  <language>`. `sdk/parity/peer-network.json` holds the hosts of the peer
  network, the cast, the reserved names, the fixture agent's keyid, and the
  requester id. It holds each of them once, and the runner and each harness read
  it.
- Assert the precondition before the step that depends on it, and assert that
  the step happened before you read its result.
- A check that asserts an absence (no connection, no failure) carries a
  positive control that shows the step under it happened. Its break-check
  breaks the runner as well as the code.

The following table maps each harness responsibility to its files in the three
languages.

| Responsibility | Python, under `sdk/python/tests/harness/` | TypeScript, under `sdk/ts/tests/harness/` | Go, under `sdk/go/internal/` unless a path names another package |
|---|---|---|---|
| Peers: the TLS peer, its trust, its counted connections, the `blocked` listener | `peers.py`, `blocked.py` (`Blocked`, `blocked_target`), `loopback.py` (`CountingServer`), `quiet_log.py` | `peers.ts` (`Blocked`), `loopback.ts` | `harness/peers.go`, `port443.go` (`OnPort443`), `blocked.go`, `serverlog.go` |
| The peer network's material, names and proxy contract | `peers.py` (`leaf_names`, `host_name`), `corpus.py` (`peer_network`), `proxy.py` | `peer-material.ts` (`RESERVED_NAMES`, `AGENT_IDENTITY`), `peernet-proxy.ts` | `harness/tls.go`, `network.go` (`ReservedHost`), `proxy.go` |
| A host of the peer network or the cast as the SDK's typed host, which fails the test when it does not parse | | | `harness/stack/host.go` (`Host`) |
| Answers and the requests a peer records, and an answer whose body stalls after its first bytes | `answers.py` (`Answer.stall`) | `answers.ts`, `peers.ts` (`Request`); `origin.ts` (`stalledBody`) | `harness/answers.go` (`Stall`), `requests.go`, `requests_replay.go` |
| Keys and bytes, and an Ed25519 check of raw bytes | `keys.py`; `origin.py` (`ed25519_verifies`) | `keys.ts` (`ed25519Verifies`, which uses WebCrypto and no SDK verifier) | `harness/keys.go`, `jwk.go` (`JWK`, `Instant`); `harness/stack/signers.go` (`Thumbprint`) |
| The agent, and a peer that serves its key directory, or a directory of the keys a test lists | `agent.py` (`directory_on`) | `agent.ts` (`directoryOn`) | `harness/agent.go`; `harness/stack/agentdirectory.go` (`AgentDirectory`, `DirectoryOf`) |
| Test clocks | `clocks.py` | `clocks.ts`; `requests.ts` (`fixedClock`) | `harness/clocks.go` |
| The Exchange, signed offers, and the verbs' sample requests and answers | `exchange.py`, `verbs.py` | `exchange.ts` (`verbMembers`, `verbAnswer`), `client.ts` (`samplePush`), `discovery.ts` (`discoveryClient`, `offerDiscovery`) | `harness/stack/origin.go` (`NewExchange`), `queries.go` (`ValidQuery`, `ValidPush`, `Discovery`) |
| The fixed Exchange host and URL, the RFC 8037 and RFC 9421 seeds, and the documentation's example requests | `exchange.py` (`EXCHANGE_HOST`, `EXCHANGE_URL`) | `client.ts` (`EXCHANGE_HOST`, `EXCHANGE_URL`) | `vectorio/fixtures.go` (`ExchangeHost`, `ExchangeURL`, `RFC8037SeedHex`, `RFC9421SeedHex`) |
| Served well-known documents and their keys, and a document rendered as the protocol serves it | `origin.py` | `origin.ts` | `harness/stack/origin.go` (`NewOrigin`); `harness/protojson.go` (`ProtoJSON`) |
| A Web Bot Auth key directory, served as given (a document unsigned, an answer as it is), an issuer's entitlement key directory, a key as the latter lists one (kid is the key's thumbprint), and the key revocation list an origin serves, each with a fetch count | | | `harness/stack/origin_keys.go` (`Directory`, `EntitlementKeys`, `ListEntitlementKeys`, `EntitlementKey`, `Revocations`, `RevocationList`) |
| A key directory's response signed by the listed keys a test registered, for the authority, window and media type a test chooses; in Go, a response that carries one named fault (unsigned, stale, signed for another authority, a wrong digest, another media type), checked to carry it | `keys.py` (`sign_listed_directory`); `origin.py` (`signed_directory`, `Origin.directory`) | `origin.ts` (`registerKey`, `signedDirectoryHeaders`, `Origin.directory`) | `harness/stack/directory_response.go` (`RegisterDirectoryKey`, `NewDirectoryResponse`, `DirectoryAnswer`, `DirectoryFault`, `DirectoryResponse.SignedBy`) |
| An issuer of entitlements: an origin on port 443 that holds its key, lists it in its entitlement key directory over one window, serves an empty revocation list, and grants and mints entitlements with defaults; the entitlement a test grants by default, with or without an issuer; an entitlement minted with any key; a publisher's fora.json, under the publisher role | | | `harness/stack/issuer.go` (`Issuer`, `NewIssuer`, `Issuer.Grant`, `Grant`, `Mint`, `PublisherManifest`) |
| A gate that holds a peer's requests for a path until the test opens it, and signals when the first one arrives (Go and Python also the n-th); the check that a call is still waiting for the read a gate holds, and a call made twice that way | `peers.py` (`Gate`, `Peer.hold`); `bursts.py` (`call_twice`, `Burst.waiting`, `JOIN_WINDOW`) | `gate.ts` (`Gate`, `Gate.callTwice`, `waiting`, `JOIN_WINDOW_MS`); `peers.ts` (`Peer.hold`) | `harness/gate.go` (`Gate`, `NewGate`, `Gate.Reached`, `Gate.Arrived`, `Gate.CallTwice`, `RequireWaiting`, `JoinWindow`); `harness/peers.go` (`Peer.Hold`) |
| The scenarios of a read that concurrent calls through one face share, written once and run on every such face: a burst makes one read, the first caller's end does not end the read, a caller's own deadline ends its wait | | | `harness/sharedread.go` (`SharedRead`, `RunSharedReadScenarios`) |
| Clients, their roles and configs | `clients.py`, `faces.py` (`Face`; `Face.closing` runs a call and closes the client), `plugin.py` (`client`, `face`) | `clients.ts`, `client.ts` | `harness/stack/clients.go` |
| A client the user supplies, and the guard's own transport | `plugin.py` (`own_client`, `guard_client`) | `clients.ts` (`ownClientFor`) | `harness/peers.go` (`OwnClient`, `OwnTransport`), `ownoptions.go`, `clientover.go`, `basetransport.go`, `globaltransport.go` |
| The trust cases, one for each request path that the SDK builds (`trust_legs`, `trust-legs`, and `trustlegs` name this code) | `trust_legs.py` | `trust-legs.ts`, `peernet.ts` | `harness/trustlegs.go`, `roots.go`; `harness/stack/keepguard.go`, `guardrefusal.go` (`RequireGuardRefusal`) |
| The guarded factories by name, each with the face its client is driven on, and one GET through a client each builds, sent the same way whichever factory built it | `trust_legs.py` (`FACTORIES`, `GETS`) | | `sdk/go/resolvers/corpus_harness_test.go` (`guardedGet`); `harness/fetch.go` (`Doer`, `Status`, `StatusOver`, `DialingBase`) |
| The resolver faces that read a host another party named, by the name the corpora give each | `trust_legs.py` (`HOST_FACES`) | `trust-legs.ts` (`HOST_FACES`, `FaceOptions`) | `sdk/go/resolvers/faces_test.go` (`hostFaces`, `faceOptions`) |
| Bytes a test sends that no SDK client would, and the reply read in full | | | `harness/send.go` (`Send`, `Sender`, `Reply`) |
| A compact JWS signed over the exact header and payload bytes a test writes, which no SDK signer emits | | | `harness/jws.go` (`SignCompactRaw`) |
| Reason check, the failure a call ends in, and an error's cause chain | `refusals.py`; `origin.py` (`caused_by`) | `refusals.ts`, `corpus.ts` (`expectRecordedReason`), `client.ts` (`rejection`, `thrown`, `callError`); `origin.ts` (`causedBy`, `refusedByGuard`) | `harness/stack/refusal.go`; `vectorio/vectorio.go` (`RefusalOf`) |
| Corpus locations and reader, row pointers, outcomes, and the outcome of one call, where any failure is a refusal and one that carries no token matches no row | `corpus.py` (`call_outcome`, `refusal_outcome`) | `corpus.ts` (`callOutcome`, `refusalOutcome`, `runOutcome`) | `vectorio/vectorio.go` (`OutcomeOf`), `corpusrows.go` |
| A port's expected failures | `corpus.py`; the Web Bot Auth -01 rows, `wba01_pending.py` | `corpus.ts`; the Web Bot Auth -01 rows, `wba01-pending.ts` | |
| The SSRF corpora's rows: the address rows, the redirect chains and the redirect cap, the schemes and the redirect-scheme hops | `corpus.py` (`RESERVED_ROWS`, `ACCEPTED_ROWS`, `url_host`, `REDIRECT_CHAINS`, `REDIRECT_CAP`, `SCHEME_ROWS`, `REDIRECT_SCHEME_ROWS`) | `corpus-ssrf.ts` (`RESERVED_ROWS`, `ACCEPTED_ROWS`, `expectReservedRefusal`, `urlHost`, `REDIRECT_CHAINS`, `REDIRECT_CAP`, `REDIRECT_SCHEME_ROWS`, `SCHEME_ROWS`) | `sdk/go/resolvers/corpus_harness_test.go` (`reservedRows`, `reservedURL`) |
| The multisig-chain rows, and the Ed25519 corpora's verdicts that a runtime with no WebCrypto Ed25519 is compared on | | `corpus-multisig.ts` (`multisigChainVectors`, `multisigChainRow`), `corpus-verdicts.ts` (`Verdicts`, `allVerdicts`) | |
| Acceptance-corpus rows as SDK inputs, and a request to accept | `acceptance.py` | `acceptance.ts` | `vectorio/acceptancerows.go`, `fixtures.go` (`TransactionRequest`) |
| The signers of an acceptance that names an empty requester, which the SDK refuses to make | `acceptance.py` (`sign_any_requester`) | `acceptance.ts` (`acceptancePayloadAnyRequester`, `requestAcceptancePayloadAnyRequester`) | `harness/stack/anyrequester.go` (`SignOfferAcceptanceAnyRequester`, `SignRequestAcceptanceAnyRequester`) |
| Key resolvers, replay store, signed-URL and signature replays, the identity and key directory an accepted verdict names | `replay.py` | `requests.ts` | `harness/replaystore.go` (`ReplayStore`, `NewReplayStore`, `ReplayAll`) |
| The resolver face a directory-reading corpus row names, one resolver of it that a test resolves through again after moving the clock, the outcome of resolving a listed key through it, and those corpora's emit and replay | `origin.py` (`face_outcome`, `face_resolver`, `face_verdict`) | `resolver-faces.ts` (`faceOutcome`, `faceResolver`, `faceVerdict`) | `sdk/go/resolvers/resolver_face_rows_test.go` (`faceOutcome`, `faceResolver`, `faceVerdict`, `emitFaceRows`, `replayFaceRows`) |
| A key source over the keys a test lists, with lookup counts, an unreadable directory and revoked keys, for the entitlement checks, which never dial | | | `harness/stack/keybook.go` (`KeyBook`, `NewKeyBook`) |
| An entitlement endpoint on its own site's host, for a client of an issuer the test serves | | | `harness/stack/endpoint.go` (`EntitlementEndpoint`) |
| A peer that verifies each request with the SDK's server-side verifier | `peers.py` (`verify_with`, `server_verdict`) | `peers.ts` (`verifyWith`); `signed-peer.ts` | |
| The check, in an origin handler served behind the SDK's server face, that the face verified the caller | | | `harness/stack/verifiedcaller.go` (`RequireVerified`) |
| A signer that names a key id and an algorithm and holds no key, for the algorithm refusals | | | `harness/stack/algorithmsigner.go` (`AlgorithmSigner`) |
| Concurrent callers released together, for the single-flight tests | `bursts.py` | | |
| Case data of the cross-field replay | | `crossfield-instances.ts` | |
| Transport doubles for the document reads | | `doubles.ts` | |
| Values that are no bound (zero, a negative number, NaN, an infinity), for the tests that a limit refuses them | | `bounds.ts` (`NOT_A_BOUND`) | |
| What the SDK writes to the console, or to the logger a test gives it | | `logs.ts` (`captureWarnings`) | `harness/logs.go` (`Logs`) |
| A shape a test states that its input's type does not carry, and a value checked to be present | | `view.ts` (`viewAs`, `present`) | |
| The proxy variables a client the suite itself builds must not inherit | `plugin.py` (`own_client`), whose plain clients take `trust_env=False` | `clients.ts` (`ownClientFor`), whose dispatcher is an undici `Agent` | `harness/peers.go` (`OwnClient`), which takes no proxy |
| A name the run's DNS server answers (`scripts/peer-dns.py`), and how often it was asked | `dns.py` (`dns_name`, `times_asked`, `NO_ADDRESS`, `NO_ANSWER`) | `dns.ts` (`dnsName`, `timesAsked`, `NO_ADDRESS`, `NO_ANSWER`) | |
| Edge runtime sandbox | | `edge-sandbox.ts` | |
| The fixtures each test receives, and the refusal matcher | `plugin.py` | `test.ts` (`test`, `expect`, `Fixtures`) | the harness constructors, which take a `testing.TB` and register `t.Cleanup` |
| A check that a harness check refuses what it claims to | | | `harness/failing.go` (`FailureOf`) |
| The three SDKs' public API read against the symbol map | `api_surface.py` | | |
| Paths in the repository and the SDK tree | `paths.py` (`REPO_ROOT`, `PY_SDK`, `PY_TESTS`, `TS_SDK`, `TS_PACKAGE`, `SYMBOL_MAP`, `PARITY_MATRIX`) | `paths.ts` (`here`, `REPO_ROOT`, `repoJson`, `sourceText`, `sourcesUnder`) | the `guardscan` package (`sdk/go/internal/guardscan`: `Root`, the `sdk/go` tree seen from a guard package); other tests name a repository path relative to their package |
| The walk the structural guards share: the files a guard reads, its exemption table, and the exemptions that match no file | `paths.py` (`scan`) | `paths.ts` (`scan`, `Scan`, `SiteGuard`, `siteViolations`, `Exemption`, `exemptionOf`, `SOURCE`) | the `guardscan` package (`sdk/go/internal/guardscan`: `Walk`, `Table`, `Exemption`, `New`, `Site`, `Check`, `Violations`, `Parse`, `StubImporter`) |
| The import closure of a package, for the guards that hold a tier to its imports | | | the `importclosure` package (`sdk/go/internal/importclosure`: `ModulePath`, `Walk`, `SourceFiles`, `ImportsUnder`) |

## Release scripts

- A script that publishes takes an explicit `--dry-run` argument, and the real
  publish and the dry run share one invocation. Never run a publishing script to
  see what it does.
- Derive each ecosystem's version spelling (Go, npm, PyPI) in one place, and
  read it from there everywhere. Never strip or rewrite a tag by hand in one
  step.
- Every step in a release has a check that runs before the step, the
  irreversible steps especially.

## Documentation

- The site and the proto comments state the protocol as it is. A change to
  behavior updates the one statement of the rule it changes (see the next item),
  and the changelog entry (`proto/CHANGELOG.md` and the site changelog). Record a
  change to an SDK's public API there too, as one entry that names the SDKs it touches
  and carries a scope tag, for example `(SDK API additions; no wire change)`.
  List what a major release breaks in that SDK's `CHANGELOG.md`
  ([SDK code](#sdk-code)).
- State each rule once in the whole protocol: one statement across the proto
  and the protocol pages, never one on each. A rule about one wire element (a
  field, a message, an enum value or an RPC) is stated in its proto comment, and
  a page links to the reference entry instead of restating it. In the proto, a
  field's content is on its field comment, and a message comment lists its parts
  and points to them; a rule that spans several fields of one message is on the
  message comment. A wire rule that applies to several messages lives in a
  section of the proto file header, and a page points to it. A wire rule says
  what a field, a value or an envelope means or must hold, for example
  "Protocol version", "Critical extensions" or "Request recipient". A procedure
  (what a verifier or a party does, step by step) lives in a section of a
  protocol page, even when it reads several messages, for example signature
  verification, key lookup, directory reading and revocation; the proto points
  to it (`see "<section>" on the authentication page`). A rule that could read
  as either goes on the page when it states an outcome a verifier computes, and
  in the proto when it states what the bytes mean. The outcome of breaking a
  wire rule (the refusal a field's or an envelope's rule triggers) is part of
  that wire rule and stays with it; the tie-break above sends to the page only
  a check that is itself a procedure across elements. The claim tables of the JWTs,
  which are not wire elements, live on the page. On
  a page, a table row (a claim table, a check table, a denial table) is the home
  of the rule it states only when no proto comment states the same rule: the
  prose around it explains and links to the row, and a rule that no table
  states has one prose home. Reviewers enforce these rules. The reference pages
  are not a second statement: they render each message's, enum's and service's
  proto comment above its table (`website/plugins/proto-section.mjs`), and a
  section that holds prose beside it, other than a "See ..." pointer (one
  sentence that starts with "See" and holds a link), renders the table alone. The reference-page prose gate
  (`scripts/gates/gate-proto-prose.sh`) reports each such section, and its baseline
  holds the sections that kept prose from before that rule, so the set only shrinks.
- Cite an external specification by its published name and section, at the
  version this repository implements.
