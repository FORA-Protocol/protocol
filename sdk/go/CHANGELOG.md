# Go SDK changelog

The changes to the public API of the Go module, by release: the SDK under `sdk/go`
and the module's other packages that are written by hand. The protocol's own changes are in
[`proto/CHANGELOG.md`](../../proto/CHANGELOG.md).

Within a major version the module's public API only grows: the Go API gate
(`scripts/gates/gate-api-go.sh`) runs apidiff against the last release, and an
incompatible change it reports fails. To rename a symbol, keep the old name as a
deprecated alias that calls the new one (`// Deprecated: use NewName.`), and remove
it in the next major version, whose module path ends with its major (`/v2`). A
major release is not compared; list what it breaks under a `### Breaking` heading
in its section below.
[ADR-004](../../docs/architecture/adr-004-sdk-api-gates.md) records the rule.

## Unreleased

### Deprecated

- `conformance/docgo/requestflows`: its page and example are retired. The package
  keeps its v1.2.1 API, and `DiscoverResources` answers every call with
  `CodeUnimplemented`; the next major version removes it.
