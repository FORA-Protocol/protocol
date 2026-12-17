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

- `sdk/go/helpers.AcceptSignature` takes no argument. The `X-Entitlement-Token` header is not
  part of the protocol, so the value never asks for it: call `AcceptSignature()`.

A check that a caller could turn off, or a symbol that existed only so a test could, is
removed. Each bullet says what to do instead. "See" lines name the design:
[the SDKs offer no way to relax a check](../../docs/design-history.md).

- `sdk/go/helpers.SignDirectoryResponse` takes the signature window as one
  `helpers.DirectoryResponseWindow` value, in place of the `created` and `expires`
  arguments: pass `helpers.DirectoryResponseWindow{Created: created, Expires: expires}`.
- `sdk/go/connect.WithBeforeSign` and `sdk/go/connect.BeforeSign` are removed. A hook that
  changed a message after the SDK checked it undid the check. Add an unsigned header in
  your own HTTP transport, below the signer; send a deliberately bad message through
  `core.NewSigningTransport` over your own client.
- `sdk/go/connect.WithRawBody` is removed. It skipped every local check, the
  verified-offer guard of `Execute` included. Send a message you build by hand through
  `core.NewSigningTransport` over your own client and read the answer with
  `helpers.CheckStrict`.
- `sdk/go/connect.WithVerification`, `sdk/go/core.Mode`, `sdk/go/core.Strict` and
  `sdk/go/core.Off` are removed, and `sdk/go/core.NewVerifier` takes `(resolver, now)`
  without a mode: every offer is verified. Supply the key resolver, and read `Rejected`
  with its reasons.
- `sdk/go/core.RejectedOffer.Unsafe` is removed: a `VerifiedOffer` comes only from a
  `Verifier`. Fix the resolver, or discard the offer. A purchase no longer checks for an
  unsigned offer (`unsigned_offer`), because no verified offer is unsigned.
- `sdk/go/connect.WithOfferKey` takes the Exchange the key belongs to:
  `WithOfferKey("exchange.example", pub)`. It verifies that Exchange's offers only; another
  Exchange's offer has no key. Use `WithKeyResolver` for several Exchanges.
- `sdk/go/connect.WithValidation`, `sdk/go/connect.Validation`, `sdk/go/connect.ValidationOff`,
  `sdk/go/connect.ValidationStrict` and `sdk/go/connectserver.WithValidation` are removed.
  Every client validates its requests and the answers it reads, and every handler validates
  its requests and responses; a client that refuses a message reports `CallMalformed`. Send
  valid messages; send an invalid one for a negative test through `core.NewSigningTransport`.
  Application interceptors (`WithInterceptors`) now run outside validation, so one cannot
  put an invalid message on the wire.
- `sdk/go/connect.WithClientOptions` and `sdk/go/connectserver.WithHandlerOptions` are
  removed: `WithReadMaxBytes(0)` through them removed the read cap. The codec choice the
  platform needs stays as `connectserver.WithEmitUnpopulated`.
- `sdk/go/connectserver.WithVerifyGate` is removed. Every `/fora.` request is verified; an
  Exchange that reads a contributor's key off the request uses the new
  `connectserver.WithRequestKeyResolver`, which chooses where the keys come from and cannot
  admit a request.
- `sdk/go/connectserver.WithoutReplayStore` and `sdk/go/connectserver.WithReplayTTL` are
  removed. Each handler constructor panics without `WithReplayStore`, and tells the store to
  keep a nonce until its signature expires. A stateless edge supplies an in-memory store.
- `sdk/go/helpers.NewContext` and `sdk/go/helpers.NewMultisigContext` are removed, so only the
  verify face fills the verified-signature context. `helpers.FromContext` and
  `helpers.AllSignaturesFromContext` stay. An application with its own middleware carries its
  result under its own context key.
- `sdk/go/helperstest` is removed. Its signers of an acceptance that names an empty requester
  moved to the module's internal test harness. To test that a verifier refuses such an
  acceptance, sign the canonical bytes the `refused` lists of the `acceptance` and
  `request-acceptance` corpora record.
- `sdk/go/resolvers.OfferDirectoryFetcher`, `sdk/go/resolvers.NewWBADirectoryFetcher`,
  `sdk/go/resolvers.WBADirectoryFetcherOptions`,
  `sdk/go/resolvers.CachedOfferKeyResolverConfig.Fetch` and
  `sdk/go/resolvers.CachedOfferKeyResolverConfig.Revoked` are removed. The resolver reads the
  directory itself, and screens it against that exchange's own revocation list: configure
  `HTTP`, `RootCAs`, `Now` and `TTL`, which can only be shortened to the five-minute default.
  For static keys, implement `helpers.KeyResolver`.
- `sdk/go/resolvers.WBAKeyResolverOptions.RequireRevocation` is removed: a directory with an
  anchored `revocation_url` whose list cannot be read always fails closed with
  `ErrRevocationUnevaluated` (token `revocation_unevaluated`). A `revocation_url` on another
  host names no channel. `sdk/go/resolvers.WBAKeyResolverOptions.OnPollArmed` and
  `sdk/go/resolvers.WBAKeyResolverOptions.OnPollCycle` are removed; a test observes the poller
  through the `After` timer source.
- `sdk/go/resolvers.NewGuardedClientFromEnv`, `sdk/go/resolvers.ReadOptions.Scheme` and
  `sdk/go/resolvers.WellKnownOptions.Scheme` are removed. A URL a reader builds is always
  https; pass a domain, with its port when it needs one, and use `NewGuardedClient`.
- `sdk/go/resolvers.ReadOptions.Now` is removed. `ReadWBADirectory` was its only reader, to
  judge a directory's response signatures, and it no longer consults them. Drop the field; to
  judge a signed response as proof, fetch the response yourself and pass your clock to
  `helpers.VerifyDirectoryResponse`.

Behavior that changes without a change of signature:

- `resolvers.WBAKeyResolver`, `resolvers.CachedOfferKeyResolver` and `resolvers.ReadWBADirectory`
  read every key a directory lists whether or not its response is signed.
  `ReadWBADirectory` no longer returns `helpers.ErrDirectoryResponseUnsigned` or
  `helpers.ErrDigestMismatch`, and accepts a directory that lists a key the SDK cannot read.
- `resolvers.WBAKeyResolver`, `resolvers.CachedOfferKeyResolver` and the four
  `resolvers.ActiveEd25519Key` selectors skip a key-directory JWK whose `alg` is present and is
  neither `EdDSA` nor `Ed25519` in any letter case, as they skip a key of another `kty` or `crv`;
  an empty `alg` reads as absent. `WBAKeyResolver` answers `helpers.ErrUnknownKey` for the skipped
  key's thumbprint, and `CachedOfferKeyResolver` and the selectors pick the next key.
- A `Signature-Agent` host that ends in a dot, such as `https://agent.example.`, is refused as
  `signature_agent_not_origin` (`helpers.ErrSignatureAgentNotOrigin`) by
  `helpers.CheckHTTPSOrigin`, the signers and the request verifiers, and
  `helpers.VerifyAgentBinding` refuses a delivery proof whose member names such a host as
  `bad_signature_agent`.
- `connectserver.WriteReject`, and so every handler of that package, answers a refused
  `Signature-Agent` member with the message of `helpers.ErrSignatureVerify` in place of the error's
  own text, and a delivery proof refused as `bad_signature_agent` with the proof's own refusal
  without its cause, `helpers: delivery proof refused: bad_signature_agent` (`helpers.AnswerFor`).
  A `connectserver.WithOnReject` observer still receives the error, where `helpers.RefusalReason`
  reads the rule.
- `connect.Client.Fetch` refuses a client with no `Signature-Agent`, or one whose value names no
  key directory, as `CallMalformed`, as the RPC verbs do, with the `helpers.ErrSignatureAgent*`
  error of the rule and its reason token. It answered `CallNotSignable`. A client with no signer or
  no agent public key is still `CallNotSignable`.
- `helpers.AcceptSignatureFor` answers a delivery proof's refusal with the proof's own value,
  `helpers.PoPAcceptSignature`, or with none when the proof carries none, and
  `connectserver.WriteReject` sends it in a 401. It answered a proof with no signature, no
  `Signature-Agent` field or a refused member with the RPC value, `helpers.AcceptSignature()`,
  and the proof's other refusals that carry a value, a wrong tag or wrong covered components
  among them, with none.
- A signature's lifetime is at most 24 hours (`helpers.MaxAcceptedSignatureLifetime`), the
  number of signatures on a request is at most 8 when the verifier sets no budget
  (`helpers.DefaultMaxSignatures`), and a signature may lead the verifier's clock by at most
  300 seconds, whatever `VerifyOptions` and `PoPVerifyOptions` say; an option can only
  tighten. A delivery proof over 24 hours is refused with `pop_lifetime`. A zero verifier
  clock (`VerifyURLEd25519`, `VerifyPresentedOffer`) is the wall clock.
- Document reads (`ReadManifest`, `ReadWBADirectory`, `ReadRevocationList`,
  `ReadLicenseDocument`, the resolvers) refuse a URL or a redirect hop that is not https with
  `scheme_refused`, and stop after five hops, on a client you supply as on the SDK's own. A
  directory reference is an https origin or a bare host.
- Every client, on the home leg too, refuses a plaintext address (`scheme_refused`, kind
  `CallUnreachable`), for the Exchange, Broker, catalog and admin clients, with a supplied
  `http.Client` or not. An internal `http://` Exchange or admin listener stops working:
  terminate TLS in front of it.
- Transports the SDK builds over a base you supply (`WithGuardedBaseTransport`,
  `NewGuardedTransport`, `SSRFGuard`) reset any TLS setting that turns peer verification off
  (`InsecureSkipVerify`, `ServerName`, a key log, a clock, a minimum below TLS 1.2); client
  certificates and root sets are kept. Pass `WithRootCAs` for another root.
- `resolvers.NewWellKnownKeyResolver` dials its configured URL with no address guard, over
  https, and dials a redirect to another host or port through the guard.
