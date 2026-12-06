# TypeScript SDK changelog

What each release of the TypeScript SDK breaks in its public API (the entry
points of `sdk/ts/package.json`, and the hand-written ones of `gen/ts/package.json`,
published together as `@fora-protocol/sdk`), for that release's reviewers. Every other
change to it is in [`proto/CHANGELOG.md`](../../proto/CHANGELOG.md), as one entry for
all the SDKs it touches.

Within a major version the public API only grows: the TypeScript API gate
(`scripts/gates/gate-api-ts.sh`) fails when a line that an entry point's API report
had in a declaration at the last release is no longer in it, so a changed signature
fails even when it is compatible, unless the unreleased section below names the
declaration, as the code span the gate prints (`./entry.Name`), under a `### Breaking`
heading. To rename a function without a break, keep the old name as a
deprecated alias that calls the new one, with an `@deprecated` tag in its JSDoc, and
remove it in the next major version. A major release is not compared; list what it
breaks the same way. The API report of each
entry point is committed under `sdk/ts/api`;
`python3 scripts/gates/api_diff.py ts --update` rewrites them after a change to the
API or its doc comments.
[ADR-004](../../docs/architecture/adr-004-sdk-api-gates.md) records the rule.

## Unreleased

### Breaking

- `./wire.manifestVersionRefusal` returns a `RefusalError` with the token
  `unsupported_manifest_version` in place of a message: read its `message`.
- `./identity.DirectoryResponseError` extends `RefusalError` in place of `Error`, so
  `refusalReason` reads its `reason`.
- `./core/sign-request.WebBotAuthError` extends `RefusalError` in place of `Error`, so
  `refusalReason` reads its `reason`.
- `RejectedOffer` of `./core` gains a required `token`, and `TermVerdict` and `EntryVerdict` of
  `./licenseterm` a required `reason`: a value built by hand carries them.
- `./identity.signDirectoryResponse` takes the signature window as one `DirectoryResponseWindow`, in
  place of the `created` and `expires` arguments: pass `{ created, expires }`.
- `./identity.verifyDirectoryResponse` takes the response as one `DirectoryResponse`
  (`authority`, `headers`, `body`), then `keys`, `now` and the options.
- `./core/verify-request.verifyParsedSignature` takes the key resolver, the clock and
  the lifetime bound as one `SignatureChecks`.
- `./core/sign-request.buildSignatureBase` names its second parameter `componentValue`.
