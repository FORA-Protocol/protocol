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

- `./core/sign-request.WebBotAuthErrorReason` gains `"signature_agent_not_key_directory"`: a
  signer given an https origin followed by anything but the well-known key directory path refuses
  it with that reason, where it answered `"signature_agent_not_origin"`. A `switch` over the
  reasons with no `default` needs the new case.
- `./core/verify-request.Refusal`: a refused Signature-Agent member's `kind` is its reason token,
  a `SignatureAgentRefusal`. `"form"` is `"signature_agent_form"` and `"not_origin"` is
  `"signature_agent_not_origin"`, and a member that carries parameters
  (`"signature_agent_ignored"`) or names another URL (`"signature_agent_not_key_directory"`) has a
  kind of its own: compare with the token.
- `./core/verify-request.VerifyVerdict`: `refusal` also carries a refused Signature-Agent member's
  reason token (a `SignatureAgentRefusal`), for the server's own log. `reason` stays `"signature"`,
  so the answer does not change.
- `./core/sign-request.acceptSignature` and `./core/verify-request.acceptSignature` take no
  argument, and `./core/verify-request.ENTITLEMENT_COVERED` and the `x-entitlement-token` member
  of `./core/verify-request.VerifyRequestHeaders` are removed. The `X-Entitlement-Token` header
  is not part of the protocol, so the value never asks for it: call `acceptSignature()`.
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
  (`authority`, `headers`, `body`), then `keys` and `now`.
- `./core/verify-request.verifyParsedSignature` takes the key resolver, the clock and
  the lifetime bound as one `SignatureChecks`.
- `./core/sign-request.buildSignatureBase` names its second parameter `componentValue`.

A check that a caller could turn off, or a symbol that existed only so a test could, is removed.
Each bullet says what to do instead. The design is in
[the SDKs offer no way to relax a check](../../docs/design-history.md); the Go SDK did the same
([its changelog](../go/CHANGELOG.md)).

- `./client.BeforeSign` and `./client.ClientOptions` (`beforeSign`) are removed. A hook that changed a
  message after the SDK checked it undid the check. Add an unsigned header in your own `send`, below
  the signer; send a deliberately bad message through `createSigningTransport` over your own client.
- `./client.RawBody` is removed, and `./client.Request` no longer includes it, and `./client.Client` and
  `./client.BrokerClient` (`execute`) take no `RawBody`. Raw mode skipped every local check, the
  verified-offer guard of `execute` included. Send a message you build by hand through
  `createSigningTransport` over your own client and read the answer with `checkStrict`.
- `./client.Validation` and `./client.ClientOptions` (`validation`) are removed: every request is checked
  against its generated schema and the proto's cross-field rules before it is signed, and every answer
  against the cross-field rules before a verb reads it. A message that breaks one is `malformed`.
- `./core.Mode`, `./core.createVerifier`, `./core.Verifier`, `./core.VerifierOptions`,
  `./core.Ed25519Verify` and `./client.ClientOptions` (`verification`) are removed or changed:
  `createVerifier({ resolve, now })` takes no mode, and every offer is verified. Supply the key
  resolver, and read `rejected` with its reasons. `./core.RejectedOffer` has no `unsafe()`: a
  `VerifiedOffer` comes only from a `Verifier`. Fix the resolver, or discard the offer. A purchase no
  longer checks for an unsigned offer (`unsigned_offer` leaves the reason vocabulary), because no
  verified offer is unsigned.
- The Ed25519 verify function a caller could pass is removed everywhere: `./pop.Ed25519Verify`,
  `./pop.PopInput` (`verifyEd25519`), `./core/verify-request.ed25519Verify`, `./verify.Ed25519Verifier`,
  `./verify.VerifyDeps` (`verify`), `./hono.ForaVerifyOptions`, `./identity.VerifyDirectoryResponseOptions`
  (`verifyDirectoryResponse` takes no options), and `./resolvers/edge.ReadDocumentOptions`,
  `./resolvers/edge.WBAKeyResolverOptions` (`verifyEd25519`). A function that returned `true` turned
  every signature check off. Fastly Compute, whose `crypto.subtle` has no Ed25519, stays supported:
  the SDK verifies with `crypto.subtle` when the runtime supports Ed25519 and otherwise with the
  verifier bundled with the package (`@noble/curves`, RFC 8032 strict), chosen once per process by a
  probe that takes nothing from you. `./verify.verifyEd25519SignedUrl` and `./verify.VerifyDeps` are no
  longer generic: `resolveKey` yields the signer's raw 32-byte public key, not a `CryptoKey`.
- `./testing` is removed (`./testing.signOfferAcceptanceAnyRequester`,
  `./testing.signRequestAcceptanceAnyRequester`, `./testing.acceptancePayloadAnyRequester` and
  `./testing.requestAcceptancePayloadAnyRequester`). A signer the protocol forbids does not belong where
  production code reaches it. To test that a verifier refuses an acceptance that names an empty
  requester, sign the canonical bytes the `refused` lists of the `acceptance` and `request-acceptance`
  corpora record.
- `./core/signing-transport.SigningTransportOptions` and `./core/signing-transport.SignOutboundOptions`
  lose `nonce`: every signature carries a fresh 64-byte nonce, and a constant one would defeat replay
  uniqueness. A test that pins signed bytes signs with `signRequest` or `appendSignature`, whose `nonce`
  is its own input.
- `./core/verify-request.VerifyRequestServerInput`, `./core/verify-multisig-request.VerifyMultisigRequestInput`
  and `./hono.ForaVerifyOptions` require a `replayStore`: a face that kept none would accept a signature
  it already accepted. A call that passes none throws a `TypeError`. `./core/verify-request.ReplayStore`
  `seenOrAdd(nonce, ttlSeconds)` is told how long to keep the nonce, the seconds until the signature
  expires plus one and at least one, and a store that keeps one for less lets a signature that lives
  longer be replayed. The multi-signature face runs the same two-phase check as Go's handler over every
  signature, and `./core/verify-multisig-request.MultisigRejectReason` gains `replay`. A stateless edge
  supplies an in-memory store per instance, or a shared one.
- `./core/verify-request.VerifyRequestServerInput` and `./core/verify-multisig-request.VerifyMultisigRequestInput`
  (`maxSignatureAge`, `maxSignatures`) can only tighten: a signature's lifetime is at most 24 hours,
  a request carries at most the hop budget `maxSignatures` names or 8, and `created` may lead the
  clock by 300 seconds at most. A value that is not a positive number (`undefined`, zero, negative,
  `NaN`, `Infinity`) is the default. `./pop.PopFailure` gains `pop_lifetime`, for a delivery proof over
  24 hours.
- `./pop.PopInput` and the result of `verifyAgentBinding` gain no option; a verified result carries
  `proof`, the keyid, signature and expiry a verifier that keeps a replay store records it under.
- `./resolvers.createWBAOfferDirectoryFetch`, `./resolvers.WBAOfferDirectoryFetchOptions`,
  `./resolvers.OfferDirectoryFetch`, `./resolvers/edge.createWBAOfferDirectoryFetch`,
  `./resolvers/edge.WBAOfferDirectoryFetchOptions`, `./resolvers/edge.OfferDirectoryFetch`,
  `./resolvers.CachedOfferKeyResolverOptions` and `./resolvers/edge.CachedOfferKeyResolverOptions`
  (`fetch`, `revoked`) are removed or changed. A fetch a caller supplied skipped the checks a directory
  has. `createCachedOfferKeyResolver({ fetch, ttlMs, now })` takes the transport, reads the directory
  itself (https, no redirect, the directory media type, only the keys that signed the response) and
  screens it against that exchange's own revocation list; `ttlMs` can only be shortened to the five
  minutes. A failed read throws `DirectoryUnavailable` or `RevocationUnevaluated` instead of
  returning `undefined`, and the `Verifier` rejects the one offer; a directory with no active,
  non-revoked key still resolves to `undefined`. For static keys, implement `OfferKeyResolver`
  (`resolve(exchange)`). `./resolvers.createCachedOfferKeyResolver` in the Node entry defaults its
  `fetch` to the guarded transport, as the other resolvers do.
- `./resolvers/edge.WBAKeyResolverOptions` loses `requireRevocation`, `onPollArmed` and `onPollCycle`.
  A directory whose `revocation_url` is on its own host and cannot be read always fails closed with
  `RevocationUnevaluated` (token `revocation_unevaluated`); a `revocation_url` on another host, or on
  another scheme, names no channel. A test observes the poller through `after`: a call is "armed", the
  next is "the cycle is done".
- `./resolvers.guardedFetchFromEnv`, `./resolvers/edge.ReadDocumentOptions`,
  `./resolvers/edge.EndpointOptions` and `./resolvers/edge.WellKnownRequirementsOptions` (`scheme`),
  and the `port` option of the offer-directory fetch, are removed. A URL a reader builds is always
  https; pass a domain, with its port when it needs one, and use `createGuardedFetch`. Operators who
  read the refusal of a deprecated option read `scheme_refused` from the URL itself.
  `./resolvers/edge.EndpointOptions` is now an alias of `WellKnownOptions`.
- `./resolvers.allowedScheme` and `./resolvers/edge.allowedScheme` are removed: the scheme rule of every
  read and dial is https alone, and nothing else is the caller's.

Behavior that changes without a change of signature:

- Document reads (`readManifest`, `readWBADirectory`, `readRevocationList`, `readLicenseDocument`, the
  resolvers) refuse a URL or a redirect hop that is not https with `scheme_refused`, and stop after
  five hops, on a transport you supply as on the SDK's own. A directory reference is an https origin
  or a bare host: a path, a query, a fragment or credentials name no directory.
- Every client, on the home leg too, refuses a plaintext address (`scheme_refused`, kind `unreachable`),
  for the Exchange, Broker, catalog and admin clients, with a supplied `send` or not. An internal
  `http://` Exchange or admin listener stops working: terminate TLS in front of it.
- A `send` you supply no longer owns the body bound and the content-coding check: a body over
  `maxRPCReadBytes` bytes is refused as `too_large`, and an answer that carries a content coding nobody
  asked for as `malformed`, whatever the send returned.
- A client's `maxRPCReadBytes` (a whole number, at most 1 MiB), `callTimeoutMs`, `contentTimeoutMs` and
  `maxContentBytes` raise a `TypeError` when the client is built for a value that is not a finite
  positive number (a size: a whole number), so none removes a cap.
- `createWellKnownKeyResolver` dials its configured URL with no address guard, over https, and dials a
  redirect to another host or port through the guard.
- `fetch` refuses a client configured with no `signatureAgent`, or with one that names no key
  directory, as `malformed`, as a signed call does, with the rule's reason token in its cause chain,
  which `refusalReason` reads, before anything is sent. It answered `not_signable`, and a missing
  value's error carried no token. A client with no `signer` or no `agentPublicKey` is still
  `not_signable`, as is a proof its custody cannot sign or whose window is over the limit.
