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

- A trust parameter for every transport the SDK builds on Node: `TrustOptions` and
  `TrustRoots` (`./resolvers`), the overloads `createGuardedFetch(trust)`,
  `guardedFetchFromEnv(trust)` (deprecated with its alias) and `ssrfGuard(trust)`, a
  `ca` member on the options of `readManifest`, `readWBADirectory`,
  `readRevocationList`, `readLicenseDocument`, `createWBAKeyResolver`,
  `createWellKnownKeyResolver`, `createWellKnownEndpointResolver`,
  `createWellKnownRequirementsReader` and `createWBAOfferDirectoryFetch`, and
  `ClientOptions.ca` (`./client`), which the client applies to its home send, its
  guarded send, its default registration-requirements reader and its delivery fetch.
  `ca` replaces Node's default certificate store with the roots it names; without it,
  Node's default store applies as before. A `ca` that names no certificate (an empty
  string or list, or a string with no PEM certificate block) is refused, never read as
  Node's default store: it raises a `TypeError` when the transport or the client is
  built.

- The hand-written types that public signatures name are exported, each from at
  least one entry point: `ParsedSignature` (`./core/verify-request` and
  `./core/verify-multisig-request`), `Checked`, `ComponentParam`, `CoveredComponent`
  and `Refusal` (`./core/verify-request`), `VerifyDirectoryResponseOptions`
  (`./identity`), `CallErrorInit` and `Request` (`./client`), `FetchBodyReader`
  (`./resolvers` and `./resolvers/edge`), `AnyZod` and `ZodDef`
  (`./core/wire-canon`) and `Obj` (`./licenseterm`).
- `RefusalError`, which carries a refusal's reason token from the shared vocabulary
  (`sdk/parity/reasons.json`) in `reason`, and `reasonOf`, which reads the token from an
  error's `cause` chain (`./refusal`). The guarded fetch's scheme refusal, for a request
  and for every redirect hop, is a `SsrfBlockedError` whose cause is a `RefusalError` with
  the reason `scheme_refused`, and the deprecated scheme options throw their error with
  it as the cause.
- `createGuardedFetch` is the guarded fetch factory (`./resolvers`).

### Changed

- `createWellKnownKeyResolver`'s default transport dials an undici `Agent` instead of
  Node's global `fetch`, which a Node release that supports `NODE_USE_ENV_PROXY` routes
  through `HTTP_PROXY` when that is set. It now takes no proxy from the environment, like
  every other transport the SDK builds. Each of its requests now also gives up after ten
  seconds, the per-request timeout of the guarded transports; before, the 30-second
  deadline of the whole document read was its only time bound, so a JWKS endpoint that
  answers in 10 to 30 seconds now fails with `DirectoryUnavailable`.
- A call of `createGuardedFetch()`, `guardedFetch` or `defaultFetch` that does not ask for
  `redirect: "manual"` follows redirects with the policy of the document reads. It follows
  a 301, 302, 303, 307 or 308, the statuses Go's and Python's guarded clients follow, and
  answers any other 3xx, a 300 included. It refuses, with `SsrfBlockedError` and before
  dialling it, the redirect past the fifth, as Go and Python do, and a redirect with no
  `Location`, one that does not parse, one out of http(s), one from https to plaintext
  http, and one whose `Location` carries credentials. Before, undici's redirect handler
  followed a 300, a step down to http and a `Location` with credentials, answered a
  redirect with no `Location`, or the one past the fifth, with its 3xx, and threw a
  `TypeError` for a `Location` that does not parse.

### Deprecated

- `guardedFetchFromEnv`: use `createGuardedFetch`. The old name reads no environment
  variable and returns the same fetch.
- The `scheme` option of `readManifest`, `readWBADirectory`,
  `createWellKnownEndpointResolver` and `createWellKnownRequirementsReader`: omit it. Only
  an empty value or `https`, in any letter case, is accepted, and any other value makes
  the reader or resolver throw before anything is dialled, and before the allow overlay
  is asked: `DirectoryUnavailable` from
  the two readers, and from the two well-known faces the error their allow overlay
  throws, `NoEndpoint` and `ExchangeNotPermitted`, which the client reports as `not_sent`
  rather than retrying. `readWBADirectory` reads it only to
  build a bare host's URL; given a full URL, it reads the URL as given.
- The `scheme` and `port` options of `createWBAOfferDirectoryFetch`: omit them. Only an
  empty value or `https`, in any letter case, is accepted for the scheme, and only an
  empty value or `443` for the port; any other value makes every fetch answer
  `undefined` before anything is dialled. The domain an offer names carries its own port
  when it needs one, so a port has nothing left to add. An accepted
  `"443"` is not joined onto the domain, so a domain that names its own port keeps it.
