# Go SDK changelog

The changes to the public API of the Go SDK (the packages under `sdk/go`), by
release. The protocol's own changes are in
[`proto/CHANGELOG.md`](../../proto/CHANGELOG.md).

Within a major version the module's public API only grows: the Go API gate
(`scripts/gates/gate-api-go.sh`) runs gorelease against the last release, and an
incompatible change it reports fails. To rename a symbol, keep the old name as a
deprecated alias that calls the new one (`// Deprecated: use NewName.`), and remove
it in the next major version, whose module path ends with its major (`/v2`). A
major release is not compared; list what it breaks under a `### Breaking` heading
in its section below.
[ADR-004](../../docs/architecture/adr-004-sdk-api-gates.md) records the rule.

## Unreleased
