# ADR-004: The SDKs' public API is gated against breaking changes

Status: Accepted. The API gates enforce it: `scripts/gates/gate-api-go.sh` for
the Go module, `scripts/gates/gate-api-python.sh` for the Python SDK and
`scripts/gates/gate-api-ts.sh` for the TypeScript SDK.

## Context

`buf breaking` holds the wire format to additive changes within `fora.v1`, and
fails against the v1.0.0 tag. Nothing held the public application programming
interface (API) of the software development kits (SDKs). A rename or a removed
argument in an SDK reached integrators unnoticed by any check, and the planned
removal of the SDKs' test switches renames and removes exported symbols in exactly
that way.

## Decision

1. Each SDK has an API gate, `scripts/gates/gate-api-<sdk>.sh`, which runs like
   every other gate: through `scripts/gates/ratchet.py`, against a shrink-only
   baseline, from `scripts/gates/run.sh`, `scripts/ci-local.sh` and
   `.github/workflows/gates.yml`. The Go and Python gates leave the comparison to
   their tool; the TypeScript gate compares the committed API reports itself,
   because no tool classifies a change of one (decision 3).
   `scripts/gates/api_diff.py` runs each tool. Each tool, and each library the Go
   gate calls, is pinned to an exact version, at least two weeks old when it was
   pinned. The Go toolchain is the one that continuous integration (CI) sets up
   from the root `go.mod`'s `go` line. The gates use these tools:
   - Go: `golang.org/x/exp/apidiff`, called as a library by `scripts/gates/goapi`
     on the packages `golang.org/x/tools/go/packages` loads, over every package of
     the module (`github.com/FORA-Protocol/protocol`) but the internal, `main` and
     generated ones. A generated package is a directory whose Go files `GENERATED`
     in `scripts/gates/scope.py` all lists, on either side. `buf breaking` holds
     its wire, so a method that an added remote procedure call (RPC) puts on a
     generated Connect interface passes. `scripts/gates/goapi` is a Go module of its own: its `go.mod` pins
     `golang.org/x/exp` and `golang.org/x/tools` (each at a pseudo-version, one
     commit of the module: x/exp has no releases, and x/tools is pinned at the commit
     x/exp requires) and `golang.org/x/mod`, so they are
     not requirements of the published module, and the go command fetches them when
     the gate builds the command. `scripts/gates/go-tools.sh` lists it with the
     repository's other Go modules for the Go gates. The last release is written
     out of git (`git archive`) and loaded beside the tree; no release is downloaded.
   - Python: `griffe check`, over the `fora_sdk` package under `sdk/python`,
     pinned in the `gates` dependency group of `sdk/python/pyproject.toml` and
     locked in `sdk/python/uv.lock` (`scripts/gates/python-tools.sh`). griffe
     checks the release out itself and exits 1 when it reports a breakage. The
     hand-written modules of the generated types distribution (`gen/python/wire`)
     are not compared: unlike the TypeScript ones, they are published in a
     distribution of their own, `fora-protocol`, which this gate does not read.
   - TypeScript: `@microsoft/api-extractor`, pinned in `scripts/gates/package.json`
     and its lockfile (`scripts/gates/node-tools.sh`). It runs over every entry
     point of the published package that is written by hand: the export map of
     `sdk/ts/package.json`, and the entries of the map of `gen/ts/package.json`
     that `GENERATED` in `scripts/gates/scope.py` does not list
     (`gen/ts/wire/base.ts` and `gen/ts/wire/names.ts`). Each entry point's API
     report is committed under `sdk/ts/api`, and the gate fails when a committed
     report is missing or is not, byte for byte, the one API Extractor generates
     (API Extractor's own check ignores whitespace, which the comparison with the
     release reads). `python3 scripts/gates/api_diff.py ts --update` rewrites the
     reports. A report that belongs to no entry point fails too, and so does a
     forgotten export (decision 7).
2. The gate compares the SDK's public API in the tree with the API of the last
   release: the newest final release tag, `vX.Y.Z` as
   `scripts/release/version.py` reads a tag, that is merged into HEAD and is not on
   HEAD (`scripts/gates/api_rules.py`). A release tag is what integrators
   installed, so compatibility is measured from it, not from the base of a pull
   request: against the base, a break made across several merges would pass each
   time. On the run of a release, HEAD carries the tag being released, which is
   compared with the release before it. For Go and Python, `--base-ref` reaches
   only the ratchet's own check that a baseline did not grow; until a release
   carries the API reports, the TypeScript gate also reads it, to choose the reports
   that stand for the release (decision 3). Without such a tag the gate fails and
   says how to fetch the tags. CI's checkouts fetch the whole history with its tags.
3. Within a major version, an incompatible change that the SDK's tool reports
   fails unless decision 5 allows it, and a compatible addition passes. What each
   tool compares:
   - apidiff reports as incompatible a removed object (a rename reads as one), a
     changed signature or type, a method added to an interface, and a changed
     constant value. `goapi` also reports a package that the release has and the
     tree does not.
     A `main` package is not compared, so removing a command passes.
   - griffe reports a removed object, an object that points to a different kind of
     object than in the release, a removed base class, a moved, removed, or newly
     required parameter, a parameter added as required, a changed parameter kind or
     default, and a removed return annotation. The pinned griffe compares no annotation with
     another and no attribute values: its `griffe/_internal/diff.py` marks both
     "TODO: Support annotation breaking changes". So a change of a parameter's, a
     return value's, or an attribute's type alone passes.
   - For TypeScript the gate compares the committed reports with those of the last
     release, as text. A declaration line of a report at the release that the
     tree's report no longer has is a finding. The comparison reads the `.api.md`
     text, not API Extractor's API model; moving it to the model is a separate
     decision. So a changed signature fails even when it is compatible, and within
     a major version a function gains an optional parameter only by keeping its
     old signature as an overload beside the new one. Renaming a parameter fails,
     although no caller can tell. A member added to an interface or to an options
     object type is an addition and passes, although it breaks a caller that
     implements the interface or omits a new required member. A type that API
     Extractor names with a suffix (`Window_2`) carries the suffix in every line
     that names it, so a change of the suffix reads as removed lines. The gate
     compares each line within its declaration, by the name the entry point exports
     it as, so a member that moves to another declaration fails. A member that
     moves between two object types written inside one declaration, at the same
     depth, passes, because the gate counts the lines of a declaration and does not
     compare their order. A declaration that API Extractor renamed in the report
     (`interface Document_2`, exported as `Document`) keeps its own name. The gate
     fails when the declarations it reads from a report, each from its own
     declaration line, are not the names the type checker lists as the entry
     point's exports, so the gate never compares a report format it cannot read. A
     committed report is held to API Extractor's output byte for byte, line endings
     included. Until a release carries the reports, other reports stand for the
     release's: those of the commit where HEAD's history left `--base-ref`. So a
     branch's own commits, and a history merged into it, cannot choose the reports
     the gate compares it with. When that commit is HEAD itself, as on the run of a
     release tagged on main, those are HEAD's own reports. The earliest reports
     then stand for the release instead: those of the first commit that changed
     `sdk/ts/api` on the first-parent history of `--base-ref`. The release runbook
     (`RELEASING.md`) runs the same comparison before the maintainers make the tag.
     Until a release carries the reports, the gate refuses to run without
     `--base-ref`.

   A rename passes when the old name stays, with its old signature, as an alias
   that calls the new one and is marked deprecated in the language's own way (Go: a
   `// Deprecated:` paragraph in its doc comment; Python: a
   `warnings.warn(..., DeprecationWarning, stacklevel=2)` call and a note in the
   docstring; TypeScript: an `@deprecated` tag in its JSDoc). The tool then reports
   no change to the old name, so a deprecation needs no exception in the gate.
4. A major release is not compared, because Go treats a module of a new major
   version as a new module, with no earlier version. A change goes into a major release when
   the major of the version in the SDK's release manifest is above the major of the
   last release. The manifests are the ones the release tooling holds to the tag
   (`scripts/release/check-versions.py`, `RELEASING.md`): the repository's
   `package.json` for the Go module, which has no manifest of its own,
   `sdk/python/pyproject.toml` and `sdk/ts/package.json`. For Go, `goapi` checks
   the manifest's version against the module path on every run, as the go command
   reads a module's major (`golang.org/x/mod/module.CheckPathMajor`): v2 and above
   need the major's suffix (`/v2`), and v0 and v1 need none. A release-preparation change raises the version, so
   every change merged after it, until the tag, goes into that release. The
   changelog of the SDK (`sdk/<sdk>/CHANGELOG.md`) lists what a release breaks.
   Every other change to an SDK's public API is in `proto/CHANGELOG.md` and the
   site changelog, as one entry for all the SDKs it touches. A major release's
   `Breaking against` section there summarizes each SDK's list and links to it.
5. Within a major version two changes are allowed. The first is a new value, with the same
   major and not empty, of a protocol or manifest version constant
   (`ProtocolVersion` and `WellKnownManifestVersion`: in Go, the re-exports in
   `sdk/go/helpers` of the generated package's constants, which are not compared;
   in TypeScript, `sdk/ts/src/wire.ts`). Their value is the version of the protocol, and of the manifest layout,
   that the SDK implements, which a minor release moves within its major. A party
   reads the value instead of depending on an old one, and a manifest reader gates
   only on the major. Any other change to them, a new major included, fails like
   any other. The Python gate needs no entry for it, because its tool compares no
   attribute values.

   The second is a break that the SDK's changelog lists. The gate drops a finding
   when its symbol is written as a code span, exactly, under a `### Breaking`
   heading of a section of `sdk/<sdk>/CHANGELOG.md` that is not released yet: the
   `## Unreleased` section, or the section of the version in the SDK's release
   manifest while that version is not the last release's, so that a release's run
   still reads the section the release preparation renamed. A symbol is:
   - Go: the package directory, a dot and the object as apidiff names it
     (`sdk/go/helpers.Name`, `sdk/go/helpers.Type.Field`,
     `sdk/go/helpers.(*Type).Method`), or the directory alone for a removed package.
   - Python: the dotted module, a dot and the object as griffe names it, without a
     parameter (`fora_sdk.httpsig.sign_request`).
   - TypeScript: the entry point, a dot and the declaration (`./wire.Name`). A
     declaration that several entry points export is listed once for each.

   The name is qualified so that listing a symbol never accepts the break of a
   symbol of the same name elsewhere. A change of a member is accepted by the name
   the tool gives it, so for Go and Python listing a type does not accept a break of
   its members, and for TypeScript, whose finding names the declaration, listing a
   declaration accepts every line it lost. A finding that names no symbol is never
   accepted: a module path that does not fit the major, a committed report that is
   missing, differs or cannot be read, a forgotten export, and a report no entry
   point has. The gate prints the name to write beside each break it keeps. Both
   exceptions are written once, in `api_rules.kept()`.
6. A finding names a package, an object, or a report line, not a line number, so
   its identity does not move with edits elsewhere. The three baselines are empty,
   and every baseline only shrinks, so an incompatible change is never baselined:
   the changelog lists it, or it waits for a major release.
7. A declaration that an entry point's API names, and that no entry point exports,
   is in no report: API Extractor leaves such a forgotten export out. Its members
   would therefore not be compared, so the TypeScript gate fails on each one
   outside the generated code. The forgotten exports are API Extractor's own: its
   ae-forgotten-export message, which the run turns on and keeps out of the
   reports. The run also writes the doc model's forgotten exports, so that the
   message also covers the declarations a forgotten one names. API Extractor
   reports per entry point, so `scripts/gates/api-extractor.mjs` drops a forgotten
   export that another entry point exports. The match is by source file and name:
   the declaration each export resolves to, under any export name, and the
   forgotten one under API Extractor's name for it, without the `_N` suffix that
   API Extractor adds to tell two names apart (`Window_2`). That matching is the
   only rule the driver adds. `api_diff.py` leaves out the generated forgotten
   exports, the Zod schema types: `buf breaking` holds their wire, and no gate
   compares their TypeScript types with the release's.

## Consequences

- Removing or renaming an exported symbol within a major version either keeps the
  old name as a deprecated alias until the next major release, or is a break the
  SDK's changelog lists, which an integrator reads before upgrading.
- A package that leaves the Go module's public API keeps its exported API,
  deprecated, until the next major version: `conformance/docgo/requestflows` is
  one.
- A Go major release above 1 also changes the module path (`/v2`), as Go modules
  require. Changing `go.mod` and the module's imports of its own packages is the
  release's work; the Go gate fails until it is done.
- A clone without the release tags cannot run the API gates; `git fetch --tags`
  from the repository's remote fixes that. The Go gate builds the release's
  packages, so the go command fetches their dependencies when the module cache
  lacks them.
- After a release, the comparison moves to that release's tag automatically; nothing in
  the repository is updated.
