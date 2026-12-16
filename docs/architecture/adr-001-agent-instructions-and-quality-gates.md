# ADR-001: Written instructions and shrink-only quality gates

Status: Accepted

## Context

Much of this repository's code is written by coding agents. An agent follows the
rules it can read and the checks that fail its build; it does not know a
convention that exists only in reviewers' heads. A review of seven branches found
73 defects. Most of them fell into four groups:

- copies of a helper, fixture or data list that already existed;
- tests that passed for the wrong reason;
- comments and changelog lines the code contradicted;
- lint findings no check reported.

The repository had no written instructions for contributors. Its continuous
integration (CI) ran `go vet`, `buf lint`, and the test suites, but no format,
lint, type, or duplication check over the software development kit (SDK) code,
the tests, or the scripts. A first
measurement of the tree found 69 ruff findings, 38 Python files to reformat, 27
golangci-lint findings, about 690 type-checker errors, 207 biome errors and 502
duplicated blocks.

## Decision

1. `AGENTS.md` at the repository root states the rules for each job: SDK code,
   conformance corpora, test suites, release scripts and documentation.
   `CLAUDE.md` imports it, so every agent reads the same text.
2. The hand-written code of every language is gated for format, lint, types,
   duplication, file length and inline suppressions: the SDK code, its tests,
   the corpus emitters, the scripts and the documentation site. Go has no type
   gate of its own, because its compiler and `go vet` check its types. The
   `Makefile`, which holds every CI check, is gated for lint (checkmake),
   duplication, file length and inline suppressions; it has no format or type
   gate. Generated code is excluded.
3. Every gate runs its tool through `scripts/gates/ratchet.py`, against a
   committed baseline of the findings the repository inherited:
   - a finding that is not in the baseline fails the build;
   - a baseline entry that no longer occurs fails the build;
   - CI fails when a change adds an entry to a baseline, or makes a size that a
     baseline allows worse, since the change left the base branch. The
     comparison uses the baseline at their merge base, so CI does not fail a
     branch behind its base for an entry the base dropped after the branch left
     it. The one exception is a finding in a tree that the merge base excluded
     from the gates and this change brings inside them. CI also fails when the
     list of excluded trees grows.

   A finding is identified by its path, rule, and message, and by the text of the
   line it points at, not by its line number. So unrelated edits do not change
   the baseline, and two findings of one rule in one file are two entries.
   Editing the line a finding points at makes it a new finding. A line that moves
   to another file unedited keeps its entry only when git reports the new file as
   a rename or a copy of the old file. `record --base-ref` then carries the entry
   to the new file, as long as the findings with that rule, message, and line
   text do not grow in number and none of their sizes gets worse. The same line
   in any other file is a new finding: an identical line does not show that the
   code moved. The duplication gate reports a clone with no line, so a clone is
   identified by its two files and a hash of the fragment jscpd reports: the text
   of one of its two copies, picked by the order jscpd reads the files in,
   through the token after it. `record --base-ref` carries a clone's entry to the
   files jscpd reports the same hash in, when git reports each of the clone's
   files that changed as a rename or a copy. A rename or a move that changes that
   order, or an edit right after the copy, can change the hash. The inherited
   clone is then new, and no rule carries its entry. The decision accepts this
   and does not design around it: the duplication baseline holds inherited clones
   only until someone removes them, and the change that turns a clone new removes
   it.

   Some files decide what a gate's tool reports: the tool's version pin, its
   config, its scanner (each passed by the gate script or the helper it runs),
   and the reader of the gate's format. Suppose one of them changes in a change
   that edits nothing else but baselines. Then the findings of each file take
   that file's entries, whatever their rule, message, or line, at the sizes the
   tool measures after the change, as long as the file has no more findings than
   before. The code did not change, so what changed is how the tool reads it. A
   tool that a manifest and a lockfile pin is named by its part of them: its key
   in the manifest, and its package in the lockfile, with the packages only the
   gate's tools bring and the entries that record its pin. The rest of those
   files is the code's own version and dependencies, so an edit to it is an edit
   to something else.

   A finding that measures a size (a line's, a function's, or a file's length,
   an argument count, or a complexity) keeps that size apart from its message.
   The baseline records the worst size it allows, the build fails when the size
   gets worse, and `record` tightens it when it improves. For most measures a
   larger size is worse; for a maintainability index a smaller one is.
4. When a gate is introduced, a sweep fixes the inherited findings it can fix
   mechanically (formatting, import order, autofixable lint, plain annotation
   gaps). The rest go into the baseline, and contributors remove them package by
   package.
5. No inline suppressions. An exclusion goes in the tool's config with a comment
   giving its reason. Exclusion lists only shrink. An inherited suppression's
   baseline entry never moves to another file, by a move or a copy, where it
   would silence code it was not written for; it follows its file only when git
   sees the file renamed. The inline-suppression gate
   (`scripts/gates/gate-inline-suppressions.sh`) lists every inline form in the
   hand-written code and runs it through the same ratchet, so a new one fails
   the build and the inherited ones can only go down.
6. A gate whose tool is missing fails; it is never skipped.
7. `scripts/gates/run.sh` finds every `scripts/gates/gate-*.sh` and runs it.
   `make gates` runs it, locally and from `.github/workflows/gates.yml`
   in CI, for every pull request, every push to main, and every release. Each CI
   run compares the baselines with a base that a rerun cannot move. The base is
   a pull request's base side; the commit main pointed at before a push; or, for
   a release tag, the point where the tagged commit left main. For a commit on
   main, that point is the commit itself, which passed main's check. For a
   commit off main, the comparison covers every commit since it left main. Any
   other trigger fails until it is given a base (`scripts/gates/ci-base-ref.sh`).
8. Every language has size and complexity limits: file length, function length,
   argument count and complexity (AGENTS.md lists them). Make has the first two
   only, a function being a target's recipe, at checkmake's default limit. The complexity limits
   follow published guidance: cyclomatic complexity 10, McCabe's limit, which
   NIST SP 500-235 recommends, and cognitive complexity 15, the default of the
   tools that measure it. The size limits are this repository's own choice; no
   comparable published evidence exists for them. They apply to test files as
   to any other file. They make an oversized function or file fail the build
   mechanically. They do not find a missing abstraction, which is what review
   is for. File length is checked by one gate for every language,
   `scripts/gates/gate-file-length.sh`, so no tool's config sets a file-length
   rule.
9. The gates find what is textual: a pasted copy, a long function, a new
   suppression. A copy that was rewritten instead of pasted, the same behavior
   tested again in another language, and data restated in another format are
   not textual, and no deterministic check finds them. A review after CI passes
   looks for them, and AGENTS.md tells contributors to search for the existing
   helper first.
10. Generated code is declared in one place, the `GENERATED` list in
    `scripts/gates/scope.py`, each entry naming its generator, and every
    generated file says so in its first lines. Every other tracked source file
    is hand-written and gated by every gate of its language, the documentation
    site (`website/`) included. No path is excluded: the `EXCLUDED` list in
    `scope.py`, which once held the site, is empty and only shrinks. The scope
    gate (`scripts/gates/gate-scope.sh`) asks each gate's tool which files it
    reads and fails on a hand-written file a gate leaves out, or a generated
    file a gate reads. A tool's config cannot leave a hand-written file out unnoticed.
11. A rule is enforced by the strongest means that can express it: first types
    and construction that make the wrong state unrepresentable, then a static
    refusal by an existing tool, and last a check written by hand, only when a
    change asks for one. A check written by hand catches only the forms its
    author listed. AGENTS.md states the three levels and the rules for each.

## Consequences

- New code is held to zero findings from the day its gate is added, while the
  inherited debt is visible in one file per gate and can only go down.
- A rule a tool cannot check lives in `AGENTS.md` and in review. When a rule
  keeps being broken in review, the remedy is to enforce it by the strongest
  means that can express it (decision 11), not more text.
- A baseline entry names a path and a message. An entry moves to another file
  only on git's report that the file was renamed or copied. When git reports a
  file as a rename or a copy, `record --base-ref` carries the entry of each line
  that moved to the new file unedited, and the baseline diff shows the move. An
  identical finding in any other file fails as a new finding, even when the same
  change removes the finding from its old file. So a function that moves between
  two files that both existed at the base, or into a new file that git does not
  report as a copy, takes no entry with it, and the change that moves it fixes
  its findings. Git reports a rename or a copy by how similar two files are. The
  rule accepts that report and does not prove more: it cannot tell a moved block
  from a block someone deleted and wrote again in the file git reports. A
  finding about a whole file has no line to move with: it follows its file when
  git sees the file renamed, and a file git sees as a copy takes its source's
  entry when the source no longer has that finding. A file renamed and rewritten
  until git no longer sees the rename keeps nothing. A clone names two files: a
  rename or a split keeps its entry only while jscpd reports the same hash for
  it, and git reports each of its files that changed as a rename or a copy
  (decision 3).
- A change to a gate's tool re-keys the baseline only when the change edits
  nothing else but baselines. A tool that reads several files at once (a type
  checker, a duplication finder) can report a finding in one file that an edit
  to another caused. The same holds for what the code depends on. A manifest or
  lockfile that pins a tool pins the code's dependencies too, and a different
  dependency version can change what a type checker reports in code nobody
  edited. So an edit to the rest of such a file re-keys nothing. A tool upgrade
  that moves a dependency the tool shares with the code therefore waits until
  that dependency has moved in a change of its own, which fixes any finding it
  causes. Within a file one finding can take the place of another without the
  file's count growing; with no code changed, that is the tool reading the same
  code differently. A tool or config change therefore goes in a change of its
  own, which also keeps it visible in review. A formatter that rewrites lines
  makes the findings on them new, as any edit to a line does, and the change
  that reformats fixes them.

## Amendment: two Python type checkers, mypy and ty

The repository runs two type checkers over the same hand-written Python, each as a
gate with a baseline of its own. Both baselines are empty. The two gates are:

- `scripts/gates/gate-python-types.sh` runs mypy in `--strict` mode with Pydantic's
  mypy plugin (settings in `mypy.ini`, baseline `python-types.json`).
- `scripts/gates/gate-python-ty.sh` runs ty (settings in `ty.toml`, baseline
  `python-ty.json`).

Both versions are pinned in the `gates` group of `sdk/python/pyproject.toml` and
locked in `sdk/python/uv.lock`. The rule that a gate's tool changes in a change of its
own was waived for the change that added ty.

Neither checker covers the other. On the tree before ty was added, mypy reported 302
errors on 271 lines and ty 304 diagnostics on 234 lines, and the two shared 55 lines.
Each checker finds the following that the other does not:

- mypy alone checks what `--strict` adds: an unannotated function (`no-untyped-def`,
  71) and a call into one (`no-untyped-call`, 133), a generic type written without its
  arguments (`type-arg`), a return of `Any` (`no-any-return`, 11, which ty approximates
  with `unsound-return`, `unsound-assignment` and `unsound-yield`, off by default and
  on in `ty.toml`), and an import it cannot resolve (`import-not-found`, 5). Of its
  302 errors, 216 lines were its alone.
- ty alone found 179 lines. They include a method that overrides a base class's
  with an incompatible signature (`incompatible-method-override`, 12), a class passed
  where a protocol or a base class is declared (a `Verifier` given a resolver that was
  not an `OfferKeyResolver`, a `WBAKeyResolver.resolve` narrower than the
  `KeyResolver` protocol), a context manager whose `__enter__` returned the base
  class, and a string passed where an enum is declared. ty reads a Pydantic model's
  constructor, aliases included, from the model's `dataclass_transform`, so it needs
  no plugin, and it reports a keyword argument the model drops.

Because ty has no strict mode, ruff's annotation rules (`ANN001`, `ANN002`, `ANN003`,
`ANN201`, `ANN202`, `ANN204`, `ANN205` and `ANN206`, in `ruff.toml`) require every
parameter, return, and special method to be annotated, and `# type: ignore` and
`# ty: ignore` are both refused by the inline-suppression gate, because both checkers
read them. An explicit `Any` is allowed, as it is under `--strict` (`ANN401` is not
selected). The annotation rules repeat mypy's `no-untyped-def` for a definition that
lacks annotations, so a new one is reported by the lint gate and the mypy gate; with
both baselines empty that costs no baseline entry, so the rules stay.

Each tool's reader, the code that turns its output into findings, is in a module per
language: `golangci_formats.py`, `python_formats.py` (ruff, mypy and ty), `ts_formats.py` and
`scan_formats.py` (jscpd, checkmake and the repository's own scanners). `format_model.py` holds the
finding model they share, and `formats.py` is the registry that lists them. The reader of a
gate's format is a tool file of the gate, together with the part of the model it uses.
