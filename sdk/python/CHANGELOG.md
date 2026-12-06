# Python SDK changelog

What each major release of the Python SDK breaks in its public API (the `fora_sdk`
package, published as `fora-protocol-sdk`), for that release's reviewers. Every other
change to it is in [`proto/CHANGELOG.md`](../../proto/CHANGELOG.md), as one entry for
all the SDKs it touches.

Within a major version the public API only grows: the Python API gate
(`scripts/gates/gate-api-python.sh`) runs griffe against the last release, and a
breakage it reports fails, such as a removed object or a parameter added as
required. griffe compares no annotation with another, so a changed type alone is not
caught; a removed return annotation is. To rename a function, keep the old name as a
deprecated alias that calls the new one, warns with
`warnings.warn(..., DeprecationWarning, stacklevel=2)` and says so in its docstring,
and remove it in the next major version. A major release is not compared; list what
it breaks under a `### Breaking` heading in its section below.
[ADR-004](../../docs/architecture/adr-004-sdk-api-gates.md) records the rule.

## Unreleased

### Breaking

- `sign_directory_response` takes the signature window as one `DirectoryResponseWindow`,
  in place of the `created` and `expires` arguments: pass
  `DirectoryResponseWindow(created, expires)`.
