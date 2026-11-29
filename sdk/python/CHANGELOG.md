# Python SDK changelog

The changes to the public API of the Python SDK (the `fora_sdk` package,
published as `fora-protocol-sdk`), by release. The protocol's own changes are in
[`proto/CHANGELOG.md`](../../proto/CHANGELOG.md).

Within a major version the public API only grows: the Python API gate
(`scripts/gates/gate-api-python.sh`) runs griffe against the last release, and a
breakage it reports fails, such as a removed object or a parameter added as
required. griffe compares no type annotations, so a changed type alone is not
caught. To rename a function, keep the old name as a deprecated alias that calls
the new one, warns with `warnings.warn(..., DeprecationWarning, stacklevel=2)` and
says so in its docstring, and remove it in the next major version. A major release
is not compared; list what it breaks under a `### Breaking` heading in its section
below. [ADR-004](../../docs/architecture/adr-004-sdk-api-gates.md) records the rule.

## Unreleased

### Deprecated

- The `scheme=` argument of `read_manifest`, `read_wba_directory`,
  `WellKnownEndpointResolver` and `WellKnownRequirementsReader`: omit it. Passing it warns
  `DeprecationWarning` whatever its value, only `"https"` is accepted, and anything else
  raises `DirectoryUnavailableError`. `read_wba_directory` reads it only to build a bare
  host's URL; given a full URL, it reads the URL as given, and still warns that the
  argument was passed.
- The `scheme=` and `port=` arguments of `create_wba_offer_directory_fetch`: omit them.
  Passing either warns `DeprecationWarning` whatever its value, only `"https"` and `"443"`
  are accepted, and anything else makes every fetch return `None`. The domain an offer
  names carries its own port when it needs one, so a port has nothing left to add.
