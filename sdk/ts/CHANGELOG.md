# TypeScript SDK changelog

What each major release of the TypeScript SDK breaks in its public API (the entry
points of `sdk/ts/package.json`, and the hand-written ones of `gen/ts/package.json`,
published together as `@fora-protocol/sdk`), for that release's reviewers. Every other
change to it is in [`proto/CHANGELOG.md`](../../proto/CHANGELOG.md), as one entry for
all the SDKs it touches.

Within a major version the public API only grows: the TypeScript API gate
(`scripts/gates/gate-api-ts.sh`) fails when a line that an entry point's API report
had in a declaration at the last release is no longer in it, so a changed signature
fails even when it is compatible. To rename a function, keep the old name as a
deprecated alias that calls the new one, with an `@deprecated` tag in its JSDoc, and
remove it in the next major version. A major release is not compared; list what it
breaks under a `### Breaking` heading in its section below. The API report of each
entry point is committed under `sdk/ts/api`;
`python3 scripts/gates/api_diff.py ts --update` rewrites them after a change to the
API or its doc comments.
[ADR-004](../../docs/architecture/adr-004-sdk-api-gates.md) records the rule.

## Unreleased

### Breaking

- `signDirectoryResponse` takes the signature window as one `DirectoryResponseWindow`, in
  place of the `created` and `expires` arguments: pass `{ created, expires }`.
