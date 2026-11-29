# TypeScript SDK changelog

The changes to the public API of the TypeScript SDK (the entry points of
`sdk/ts/package.json`, and the hand-written ones of `gen/ts/package.json`, published
together as `@fora-protocol/sdk`), by release. The
protocol's own changes are in [`proto/CHANGELOG.md`](../../proto/CHANGELOG.md).

Within a major version the public API only grows: the TypeScript API gate
(`scripts/gates/gate-api-ts.sh`) fails when a line that an entry point's API report
had in a declaration at the last release is no longer in it, so a changed signature
fails even when it is compatible. To rename a function, keep the old name as a
deprecated alias that calls the new one, with an `@deprecated` tag in its JSDoc, and
remove it in the next major version. A major release is not compared; list what it
breaks under a `### Breaking` heading in its section below. The API report of each
entry point is committed under `sdk/ts/api`;
`python3 scripts/gates/api_diff.py ts --update` rewrites them after a change to the
API. [ADR-004](../../docs/architecture/adr-004-sdk-api-gates.md) records the rule.

## Unreleased

### Added

- The hand-written types that public signatures name are exported, each from at
  least one entry point: `ParsedSignature` (`./core/verify-request` and
  `./core/verify-multisig-request`), `Checked`, `ComponentParam`, `CoveredComponent`
  and `Refusal` (`./core/verify-request`), `VerifyDirectoryResponseOptions`
  (`./identity`), `CallErrorInit` and `Request` (`./client`), `FetchBodyReader`
  (`./resolvers` and `./resolvers/edge`), `AnyZod` and `ZodDef`
  (`./core/wire-canon`) and `Obj` (`./licenseterm`).
- `createGuardedFetch` is the guarded fetch factory (`./resolvers`), and
  `ClientOptions.contentDispatcher` (`./client`) injects the delivery leg's dispatcher.

### Deprecated

- `guardedFetchFromEnv`: use `createGuardedFetch`. The old name reads no environment
  variable and returns the same fetch.
- The `scheme` option of `readManifest`, `readWBADirectory`,
  `createWellKnownEndpointResolver` and `createWellKnownRequirementsReader`: omit it. Only
  `"https"` is accepted, and any other value makes the reader or resolver throw
  `DirectoryUnavailable` before anything is dialled. `readWBADirectory` reads it only to
  build a bare host's URL; given a full URL, it reads the URL as given.
- The `scheme` and `port` options of `createWBAOfferDirectoryFetch`: omit them. Only
  `"https"` and port `"443"` are accepted, and any other value makes every fetch answer
  `undefined` before anything is dialled. The domain an offer names carries its own port
  when it needs one, so a port has nothing left to add.
