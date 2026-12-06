# Go SDK changelog

What each release of the Go module breaks in its public API (the SDK under
`sdk/go` and the module's other packages that are written by hand), for that release's
reviewers. Every other change to it is in
[`proto/CHANGELOG.md`](../../proto/CHANGELOG.md), as one entry for all the SDKs it
touches.

Within a major version the module's public API only grows: the Go API gate
(`scripts/gates/gate-api-go.sh`) runs apidiff against the last release, and an
incompatible change it reports fails unless the unreleased section below names it,
as the code span the gate prints (`sdk/go/helpers.Name`), under a `### Breaking`
heading. To rename a symbol without a break, keep the old name as a deprecated alias
that calls the new one (`// Deprecated: use NewName.`). A major release, whose module
path ends with its major (`/v2`), is not compared; list what it breaks the same way.
[ADR-004](../../docs/architecture/adr-004-sdk-api-gates.md) records the rule.

## Unreleased

### Breaking

- `sdk/go/helpers.SignDirectoryResponse` takes the signature window as one
  `helpers.DirectoryResponseWindow` value, in place of the `created` and `expires`
  arguments: pass `helpers.DirectoryResponseWindow{Created: created, Expires: expires}`.
