# FORA SDK — Go

Layered protocol libraries co-located with the contract (reference-implementation ADR-020). The SDK is
consumed off-commit from this repo; it imports the generated L0 wire types
directly with no `replace` directive.

| Layer | Package | What it is |
|---|---|---|
| **L0** | `gen/go/fora/v1`, `gen/go/vocab/*` | generated wire types (consumed, never rebuilt) |
| **L1** | **`sdk/go/helpers`** | stateless, **IO-free** protocol helpers — RFC 9421/7638 crypto, offer/acceptance verify, static key resolution, validation |
| L2 · I/O | **`sdk/go/resolvers`** | the network-fetching tier: well-known JWKS / WBA directory / `fora.json` endpoint / offer-key resolvers, the uncached registration-requirements reader, + the SSRF-guarded HTTP client. Runs on a maintained `net/http` client behind the SSRF guard; composes L1, never the reverse |
| L2 · transport | `sdk/go/core` (transport-neutral: Verifier, {verified,rejected}, `DiscoveryResult` per-URI groups, VerifiedOffer guard, signing RoundTripper, ReplayStore — zero Connect) · `sdk/go/connect` (Connect **client** binding: `NewClient` + `NewBrokerClient` + `NewIdentifiedBrokerClient` + `NewCatalogClient` + `NewAdminClient` + `NewEntitlementClient`; the agent verbs **`Discover` · `Resolve` · `Execute` · `ExecuteBatch` · `ReportUsage` · `Dispute` · `Fetch`**, the Broker purchase **`BrokerClient.Execute`** (offers from several Exchanges in one call), the account-setup verbs **`Register` · `GetAccountStatus`** and the publisher verbs **`PushResources` · `RemoveResources` · `RefreshCatalog`**, the operator verbs **`SetTenantFeeRate` · `SetReportingPolicy` · `RequestDomainVerification` · `ConfirmDomainVerification`**, the entitlement verbs **`IssueEntitlements` · `GetSubscriptionStatus`** and the **`Renewer`** (`NewRenewer`) that keeps an agent's entitlements current + client options + the `CallError` taxonomy + `ErrorDetailFrom`) · `sdk/go/connectserver` (Connect **server** binding: `NewExchangeServiceHandler` + `NewBrokerServiceHandler` + `NewCatalogServiceHandler` + `NewEntitlementServiceHandler` + server options + `AsConnectError` + `AttachErrorDetail`/`AttachDetail` + the reject answer **`RejectCode` · `IsBodyTooLarge` · `WriteReject`**, the one place the 413/429/401 split and the error-envelope body are decided) | transport-neutral core + Connect client/server bindings (state injected) |
| L3 | separate packages | framework adapters (convert, never replace) — later |

The `L2` tier is split by kind: the **I/O** package (`resolvers`) is the only tier
that dials the network (it holds the maintained HTTP client and the SSRF guard),
while the **transport** packages (`core` / `connect` / `connectserver`) hold no
dialing surface of their own — `connect` composes the I/O tier's guarded
transport and content fetcher rather than opening a second one. An io-leaf guard (`helpers/io_leaf_guard_test.go`) fails the build if any pure
L1 file drags in a dialing surface, so the fetch surface cannot leak back down. It scans
helpers and every package of the module helpers is built from (today
`internal/canonicalsign` and `internal/hostredact`), not one directory, and the
connect-free guards of helpers and core scan their packages' closures the same way.

## L1 — `helpers`

Stateless, **no network IO** (no HTTP client, no dial), no secret custody, no state.
The same code the Go services and external Go implementors build on.
(The well-known JWKS, WBA-directory, and `fora.json` endpoint fetches moved one tier
up into `sdk/go/resolvers`; `helpers` keeps only the pure `KeyResolver` interface and
the static resolver.)

```go
import "github.com/FORA-Protocol/protocol/sdk/go/helpers"
```

**RFC 9421 request signing / verification, under the Web Bot Auth profile** — the
`Signer` interface signs the SDK-built signature base, so a KMS/HSM signer never exposes
its key. Every signature names its signer's key directory as its own `Signature-Agent`
dictionary member, the directory's well-known URL
`sig1="https://agent.example/.well-known/http-message-signatures-directory"` (WG-01; a
configured origin is completed to it), covered as `"signature-agent";key="sig1"`, and
carries `tag="web-bot-auth"`. A FORA RPC signature
also covers `@method`, `@target-uri`, `content-digest` and `authorization`, and lives at
most five minutes:

```go
keyID, _ := helpers.Thumbprint(pub) // the keyid is the key's RFC 7638 thumbprint
signer, _ := helpers.NewEd25519Signer(keyID, priv)
_ = helpers.SignRequest(ctx, req, body, signer, helpers.SignOptions{
    Created: created, Expires: created + 300, SignatureAgent: "https://agent.example",
    Nonce: freshNonce, // the signing transport supplies 64 random bytes
})

// verify with the key injected (pure) ...
vr, err := helpers.VerifyRequest(req, body, pub, helpers.VerifyOptions{})
// ... or resolve the key via a KeyResolver (static in L1; well-known/WBA in L2
// resolvers), which is handed the directory the signature's own member names:
vr, err = helpers.VerifyRequestResolved(ctx, req, body, resolver, helpers.VerifyOptions{})
```

A party that adds a signature to a request already signed uses
`helpers.AppendSignature`: the new signature gets its own label and member and covers
only its own request, unless `SignOptions.CoverPrevious` makes it cover the earlier
signature completely (WG-01 §5.2.2), which only a party forwarding the request unchanged
may do. `helpers.VerifyMultisigRequestResolved` verifies every signature on its own,
counts them against `VerifyOptions.MaxSignatures`, and refuses a partial coverage. A
refusal for a missing component or a refused form is answered with
`helpers.AcceptSignatureFor(err)`, which `connectserver` writes as `Accept-Signature`.

**License-term pre-check** — the two tiers an Exchange applies to a pushed entry,
runnable by a publisher before signing: the wire rules over the entry as given, then
canonicalisation (RFC 8259 trim, ASCII-only fold, alias resolution through the generated
vocabulary), then registry membership and canonical disjointness over a copy of its terms.
The second of those is why the tier order matters: `permitted: ["scrape"]` with
`prohibited: ["crawl"]` clears the boundary rule, which compares the tokens as written, and
names one token once folded. Warning messages are the exact
`PushResourcesResponse.warnings` strings; rule ids share the CEL-id namespace
(`pricing.unit.registered`, `restriction.canonical_disjoint`, …):

```go
verdict := helpers.ValidateResourceEntry(entry)   // never modifies entry
for _, v := range verdict.Violations { log.Println(v.Rule, v.Path, v.Message) }
helpers.NormalizeResourceEntry(entry)             // the form the Exchange stores
```

**Offer authenticity** — verify a received offer before selecting on it (the gap
the SDK closes); the signature covers `pricing`, `terms`, and `expires_at`:

```go
err := helpers.VerifyOffer(offer, offer.GetSignature(), exchangePub)
```

**Signed delivery URLs + proof-of-possession** (reference-implementation ADR-013), byte-identical with the
edge worker:

```go
su, _ := helpers.SignURLEd25519(priv, "ex.v1", rawURL, agentThumbprint, expiry)
v, err := helpers.VerifyURLEd25519(su.URL, exchangePub, time.Now())
err = v.CheckProofOfPossession(presentedAgentPubKey) // bound-fetch enforcement
```

**Money** — exact decimal in/out, canonical decimal string on the wire:

```go
rate, _ := helpers.ParseMoney(offer.GetPricing().GetRate()) // shopspring/decimal
wire, _ := helpers.FormatMoney(rate.Mul(decimal.NewFromInt(qty)))
```

**Metered offers** — a PER_UNIT offer may carry an estimate. The purchase charges
estimate × rate, or one unit's rate without an estimate, and the charge is final.
`helpers.IsMeteredOffer(offer)` says whether an offer is metered, and
`helpers.CheckMeteredEstimate(offer)` returns `ErrMeteredEstimateNotPositive` for a
stated estimate of zero or less; `core.Verifier` rejects such an offer.

**One price per offer** — an offer's price is `Offer.pricing`, and the term it sells
carries none. `helpers.CheckOfferTermsUnpriced(offer)` returns `ErrOfferTermPriced` for a
priced term; `helpers.SignOffer` refuses to sign such an offer, and `core.Verifier`
rejects one.

**Validation** — wraps protovalidate (the oracle), including cross-field CEL:

```go
if err := helpers.Validate(req); err != nil { /* helpers.ValidationRuleIDs(err) */ }
```

**Agent-binding proof of possession** (reference-implementation ADR-013) — the SIGN face of the headers a
bound delivery fetch presents: a Web Bot Auth signature plus `@method` and
`@target-uri`, and the agent's public key in `X-FORA-Agent-Key`. A GET has no body to
digest, and the signed URL is itself the credential. The key arrives as a `Signer` plus
the public half, so custody never moves into the SDK:

```go
binding, _ := helpers.SignAgentBinding(ctx, signer, agentPub, helpers.PoPOptions{
    URL: signedURL, Created: created, Expires: expires, // keep the window short
    SignatureAgent: "https://agent.example", Nonce: freshNonce,
})
binding.Apply(req.Header) // X-FORA-Agent-Key + Signature-Agent + Signature-Input + Signature
```

The VERIFY face, the check a delivery edge runs, accepts a proof whose signature covers
at least `@method`, `@target-uri` and the agent's `Signature-Agent` member, so a Web Bot
Auth library's proof that also covers `@authority` verifies, and enforces the three-way
identity against the key in `X-FORA-Agent-Key`, offline:

```go
_, err := helpers.VerifyAgentBinding(r.Method, rawRequestURL, r.Header, agentID, helpers.PoPVerifyOptions{})
var refused *helpers.PoPError // Reason is the shared token; AcceptSignature answers the 401
```

**Host predicates** — two pure structural checks of an address a network party
named: whether a value is exactly a host, and whether an endpoint is anchored to
the host that advertised it (a manifest may point at itself or a subdomain of
itself, and nothing else). The client's routed calls read an Exchange's host with
`helpers.ParseHost`, which also holds it to the wire's shape (below), and check the
endpoint its manifest advertises with `HostAnchored`:

```go
host, err := helpers.ParseHost(offer.GetExchange()) // the host as the wire carries one
ok, _ := helpers.HostAnchored(host.String(), endpoint) // label-boundary match
```

**Audience check** — the other direction: a request arrived, does it name THIS
Exchange? The signature does not already answer that: it proves the sender signed
*the URL it dialled*, and that URL came out of a fetched, cached `fora.json`, so a
poisoned resolution redirects the request while every signature still verifies.
The body field says whom the sender meant. The check is pure, so it runs before
any lookup:

```go
verdict, err := helpers.CheckAudience(cfg.ExchangeDomain, report.GetExchange())
if err != nil {           // this deployment's identity is unusable -> internal
    return err
}
if verdict != helpers.AudienceAccepted {   // "empty" | "malformed" | "mismatch"
    return reject(verdict.String())        // the request's fault -> invalid argument
}
```

Pass one value, or many where the audience lives per item — a `TransactionRequest`
states it once per item, inside each item's signed offer:

```go
claimed := make([]string, 0, len(req.GetItems()))
for _, it := range req.GetItems() {
    claimed = append(claimed, it.GetOffer().GetExchange())
}
verdict, err := helpers.CheckAudience(cfg.ExchangeDomain, claimed...)
```

`cfg.ExchangeDomain` is the domain this Exchange publishes as its **identity** —
the value it stamps into the offers it issues — never the host the process listens
on. The two may differ: an Exchange at `exchange.example` may serve its API from
`api.exchange.example`. Configure it from the listening host and every correctly
addressed request is refused, so a *global* mismatch storm means check your own
identity before suspecting callers; the check is pure and cannot detect this for
you.

The match is EXACT — a subdomain is a different party — which is narrower than
the endpoint rule above, where a manifest MAY advertise a subdomain of itself. The
shape both sides admit is `helpers.IsBareDomain`, whose `BareDomainPattern` is byte
for byte the protovalidate pattern the contract's recipient-addressing fields carry,
held there by a conformance guard. Reach for it wherever you vet a domain that
arrived in a message. The client's own send path reads the Exchange's host with
`ParseHost`, which applies it; the wider `IsBareHost` accepts values the wire refuses,
so passing that one is not evidence the wire will accept a value.

**Profile 1.1 entitlements** — `helpers.Host` is the one host comparison rule. Only
`ParseHost` (a bare host as sent), `HostFromOrigin` (an https origin) and `ParseHTTPSURL`
(the host of an https URL) make one: parsing validates the value as sent, then lowercases
it and counts an absent port as 443, and two hosts name the same party when they are
equal. `MintEntitlement` signs a `fora-entitlement+jwt` and `PackPresentation` a
`fora-presentation+jwt` in a `Delegation`, each with any Ed25519 `crypto.Signer`.
`VerifyPresentation` runs the Exchange's checks and reports the delegation and each
entitlement apart, with the covering entitlement, visibility and denial per term
(`TermCovered` is the term rule). `CheckPresentationAtBroker`, `CheckExecutionHolder` and
`CheckReceivedEntitlement` are the Broker's, the execution's and the receiving agent's
checks, and `MayIssueFor` is the issuer rule. `IssuerEndpoint` returns a site's
`entitlement_endpoint` when its host is the publisher or a listed contributor, and
`OnOrigin` tells whether an `enroll_uri` or a `manage_uri` is on that endpoint's origin.
A refusal carries a `CheckReason` token. These helpers ship in Go first; the Python and
TypeScript helpers, and the shared entitlement corpus, follow.

**Registration schema** — an Exchange MAY publish a JSON Schema for the
`registration_data` it expects. Both ends of a registration validate against it, so
the rules live here once: 2020-12 only, same-document `$ref` only and no reference
cycles, 16KB, 32 containers, 10,000 evaluations of work, and a `pattern` alphabet all
three SDK languages express identically. `raw` is the schema's bytes **as served** in
`fora.json` — the size cap is defined over those:

```go
schema, verdict := helpers.CompileRegistrationSchema(raw)
if verdict != helpers.SchemaAccepted {
    // "wrong_dialect" | "remote_ref" | "too_large" | "too_deep" | "unsafe_pattern" | ...
}
```

The two callers read a non-accepted verdict differently, and getting it backwards is
the easy mistake. A **client** pre-checking a payload skips the check and sends
anyway — the Exchange's enforcement decides, and a local check that cannot run must
not become a local veto against your own user. An **Exchange** compiling its OWN
configured schema treats anything but `SchemaAccepted` or `SchemaNotPublished` as a
misconfigured deployment, and must not advertise a schema it is not enforcing.

**Do not discard the verdict.** A nil `*RegistrationSchema` reports no failures,
because "no schema" means "nothing to enforce" — which is right for
`SchemaNotPublished` and right for a client that could not check locally. It is also
what you hold after every refusal, so an Exchange that drops the verdict enforces
nothing and cannot tell. The verdict is the only thing that separates the two cases:

```go
fieldErrors := schema.Validate(req.GetRegistrationData().AsMap())
if len(fieldErrors) > 0 {
    return helpers.RegistrationFailureDetail(domain, "registration_data does not conform",
        forav1.RegistrationFailureReason_REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA,
        fieldErrors...)
}
```

Each entry is an RFC 6901 pointer relative to `registration_data` (`""` addresses the
whole object) plus the violated constraint. The text states the constraint and
**never the submitted value** — registration data is an operator's business data and a
refusal travels back over the wire, so the validating library's own messages, which
quote the failing value, are deliberately not used. The list is deduplicated by
pointer and keyword and sorted before the 64-item cap, so the same entries survive in
every language. The POINTERS survive identically; the constraint text does not, and
the contract says so of that field — it is validator-defined and not stable across
implementations, so branch on the pointer and the typed reason, never on the prose.

The client's own pre-check returns this same list, on the `CallError` it refuses with,
as a `RegistrationFailure` detail reachable through `ErrorDetailFrom`. That is
deliberate: an agent developer's tooling renders the Exchange's refusal and the local
one through the same code, and a structured list on one side and a sentence on the
other would read as two different problems. Its `domain` names the client rather than
the Exchange, which never saw the request.

**Also:** RFC 7638 `Thumbprint`, reference-implementation ADR-019 `ErrorDetail` constructors +
`AsConnectError`/`ErrorDetailFrom`/`Reason`, `NewIdempotencyKey`, scope helpers,
`RedactURL` (a signed URL carries its credential in the query — never log it raw),
and `RetrievalAuthFailureReasonFromToken` (the delivery edge's refusal vocabulary,
mapped onto the typed enum).

## L2 · I/O — `resolvers`

The network-fetching tier. Everything that dials a third-party-influenceable host
lives here, behind a single SSRF-guarded HTTP client, so the pre-auth-reachable
network surface never enters the pure trust core:

```go
import "github.com/FORA-Protocol/protocol/sdk/go/resolvers"
```

- **Key resolvers** — `NewWellKnownKeyResolver` (well-known JWKS, TTL cache),
  `NewWBAKeyResolver` (WBA directory, revocation/expiry-aware, with a `Run` poller). A
  WBA directory is fetched with no redirect and must be served as
  `application/http-message-signatures-directory+json`; its response signature,
  present or not, is not read, so every key it lists is used. A directory that
  answers 404 is also `ErrDocumentNotFound`, and one that answers with any 3xx
  `ErrRedirectRefused`, each wrapped with `ErrDirectoryUnavailable`.
- **Entitlement keys and issuer discovery** — `NewEntitlementKeyResolver` is a
  `helpers.KeySource` over each issuer's entitlement key directory at
  `/.well-known/fora-entitlement-keys`, read on the WBA resolver's code: served as
  `application/jwk-set+json`, naming a `revocation_url`, and every key with a `kid` that
  is its thumbprint, as the authentication page's "Entitlement key directory" section
  states. As for every key directory, no response signature is checked. A key that breaks
  a rule is never valid and is logged.
  `Prefetch` reads a publisher's and its contributors' directories ahead of use.
  `WBAKeyResolver.Key` serves agent and Broker keys by host the same way, and
  `WBAKeyResolver.ActiveKey` returns a host's key that verifies now. `DiscoverIssuer`
  takes the publisher from a content URL, reads its `/.well-known/fora.json` with no
  redirect, and returns the `entitlement_endpoint` only when `helpers.IssuerEndpoint`
  finds it on the publisher or a listed contributor.
- **Endpoint resolver** — `NewWellKnownEndpointResolver` discovers an Exchange's
  own service endpoint (`WellKnownManifest.endpoint`) from `/.well-known/fora.json`,
  host-keyed and cached per host. Three sentinels, and the difference decides whether
  a caller should retry: `ErrManifestVersionRefused` when the manifest was read and
  carries a `ver` this reader does not accept (or none at all), `ErrNoEndpoint` when
  it advertises no endpoint, `ErrEndpointRefused` when it advertises one this resolver
  will not hand back — on a host unrelated to the one that served the manifest, or
  carrying userinfo. All three are verdicts, so all three are final; anything else is
  a transport failure and worth retrying. The key is an offer-supplied host, so the cache evicts
  least-recently-used at a fixed cap and concurrent lookups for one host coalesce to
  a single fetch.
- **Registration-requirements reader** — `NewWellKnownRequirementsReader` reads what
  one Exchange asks of a registration — the terms revision submitting one accepts and
  the schema its `registration_data` must match — from the same
  `/.well-known/fora.json`, and holds NO document cache: the contract requires the
  digest to come from a freshly fetched manifest. It reads the document's `ver` before
  any other member, exactly as the endpoint face does — the rule is stated for every
  consumer of this document, and a layout no reader can classify must not supply a
  terms digest a request signature then covers. Three
  sentinels, same retry question as above: `ErrExchangeNotPermitted` when the
  deployment's own overlay excluded the domain before anything was dialled,
  `ErrManifestNotExchange` when the document describes another role, and
  `ErrManifestUnusable` when the document cannot be read for what a registration owes —
  which is what a refused version answers, and what a reader stricter than this one
  reaches for, since the seam is injectable. All three are verdicts; anything else is a
  transport failure and worth retrying. Note that `ErrManifestVersionRefused` is NOT in
  that set: it belongs to the endpoint seam, and the two vocabularies are disjoint on
  purpose. An off-spec optional member reads as ABSENT rather than failing the
  document, because the projection is shared with the two faces above.
- **Active-key selection** — `ActiveEd25519Key` / `ActiveEd25519KeyWithExpiry` pick
  an identity's window-active key by document order; the `…Screened` variants fold in
  a revoked-thumbprint screen. `NewCachedOfferKeyResolver` caches the selected offer
  key with an expiry clamped to the key's `not_after`. It reads the exchange's directory
  itself, over https, with no redirect, uses every key it lists, and screens them against
  that exchange's own revocation list; a list it cannot read, or one off the directory's
  origin, is `ErrRevocationUnevaluated`. Its `Now` clock judges cache freshness and the
  key selection, and its `TTL` can only be shortened from five minutes.
- **SSRF-guarded client** — `NewGuardedTransport` is the one guard composition
  every leg the SDK builds for a third-party-influenceable fetch dials through: the
  content fetch and the offer-derived connect legs compose it over their base transport,
  so application settings ride UNDER the guard rather than replacing it, and
  `NewGuardedClient` is the client over it that the faces whose host another party names
  default to (`WellKnownKeyResolver`, whose URL the operator fixes, defaults to a plain
  client); `SSRFGuard` / `SSRFCheckRedirect` are the injectable dial-time
  address guard and redirect re-vet for callers wiring their own `http.Client`.
- **Content fetch** — `NewContentFetcher` retrieves the bytes a signed delivery URL
  names, presenting a proof of possession through the injected `ProofSigner` seam
  (so this tier holds no key material). Bounded body, bounded error body, media
  type reported rather than sniffed, and a typed `FetchError` class.

**Redirects: the guarded client follows; a signed leg, a key directory, a revocation
list and `/.well-known/fora.json` refuse.** The guarded client follows up to five hops, re-pinning the address and
re-vetting the scheme on each, and two reads use that: a license document read and
`WellKnownKeyResolver`'s read of its JWK Set. Following is wrong for anything carrying
a credential, so the content fetch and the RPC legs take the guarded transport, not the
guarded client, and install their own refusal, whichever transport dials: following a
redirect either replays a proof bound to the old URL, or hands a fresh proof of
possession of the agent's key to whatever host the first hop named. A key directory
refuses a redirect too: its address is the origin the signer committed to in its
covered `Signature-Agent` member. Profile 1.1 reads a revocation list and a
`/.well-known/fora.json` the same way, with no redirect, and refuses any 3xx as
`ErrRedirectRefused`.

The guard has no switch: nothing, the environment included, turns off the address
pin or permits plaintext http. Every leg also takes your own client or transport, and
uses one you supply as given: `ReadOptions.Client`, `WellKnownOptions.HTTP`,
`WBAKeyResolverOptions.HTTP`, `CachedOfferKeyResolverConfig.HTTP`,
`WithHTTPClient` for the home leg, and, for the
offer-derived RPC legs and the content fetch, `WithPeerTransport` and
`ContentFetchOptions.Transport`. A client or transport you supply is your
responsibility, and on the offer-derived RPC legs and the content fetch the https check
stays above it; the protocol [changelog entry on the SSRF guard](https://github.com/FORA-Protocol/protocol/blob/main/proto/CHANGELOG.md) states both rules.
`WithGuardedBaseTransport` and `ContentFetchOptions.BaseTransport` are different: they
carry your transport settings under the guard, and a supplied transport wins when both are
set. A document read through a client you supply still requires https on the first URL,
and the read keeps its redirect rule: a license document read and `WellKnownKeyResolver`'s
JWK Set read follow at most five hops, each over https, and every other document read
follows none. The address check and TLS trust are the only checks that become yours, and
TLS verification stays on whatever base transport settings you pass. Every leg that signs refuses a plaintext address, the home Exchange,
Broker, catalog and operator plane included. The transport caps redirect depth at 5, caps
well-known/JWKS bodies at 1 MiB, and fails closed if **any** resolved address of a
host is reserved. The address/scheme decisions are corpus-locked
(`resolvers/testdata/ssrf-*-vectors.json`).

What each release breaks, including the options removed so that no check can be turned
off, is listed in [CHANGELOG.md](CHANGELOG.md).

**Trust: the system pool, or one root pool you pass.** By default every leg verifies
the peer's certificate against Go's system pool. Set a pool and it is the only set of
roots that leg trusts: `RootCAs *x509.CertPool` on `ReadOptions`, `WellKnownOptions`,
`WBAKeyResolverOptions`, `CachedOfferKeyResolverConfig` and `ContentFetchOptions`,
`resolvers.NewGuardedClientWithRootCAs` for the guarded client,
`resolvers.NewGuardedTransportWithRootCAs` for the guarded transport, and
`connect.WithRootCAs` on the clients, which applies it to the home leg of every
client (when `WithHTTPClient` supplies no transport of its own) and to the exchange
client's offer-derived leg, delivery fetch, and default endpoint resolver and
registration-requirements reader. A client you inject is your own and keeps its trust.
A pool that holds no certificate is refused, never read as the system pool: the
constructors return no error, so every request on that leg fails with an error that
names the empty pool, before any dial. The SDK's own code reads
no environment variable for trust, and no transport it builds honours a proxy
variable (`HTTPS_PROXY` and the like); Go's system pool itself consults
`SSL_CERT_FILE` and `SSL_CERT_DIR` on Unix systems other than macOS. Those transports
start from settings the SDK writes out, not from `http.DefaultTransport`, so a change
another package makes to that global does not reach them.

## L2 · transport — entitlements

- **`connect.NewEntitlementClient`** calls an issuer's `EntitlementService`
  (`IssueEntitlements`, `GetSubscriptionStatus`) at the `helpers.EntitlementEndpoint`
  that `resolvers.DiscoverIssuer` returns, signed with the agent's key and over the leg
  an offer-derived call takes (`WithPeerTransport` substitutes it, and of `WithHTTPClient`
  only its `Timeout` reaches it, in place of `DefaultCallTimeout`). It refuses an
  `enroll_uri` off the endpoint's origin and drops such a `manage_uri`.
- **`connect.NewRenewer`** builds a `Renewer`, which keeps an agent's entitlements
  current in a `connect.EntitlementStore` (in memory by default,
  `connect.NewMemoryEntitlementStore`). Each renewal reads the site's `fora.json` again
  over that same leg, keeps the entitlements that pass
  `helpers.CheckReceivedEntitlement`, and records when to renew next. The store holds
  one record per `connect.SiteIssuer`, the endpoint's host and the site's publisher, so
  two sites that share an issuer keep their entitlements apart. The agent's own host,
  which each entitlement it keeps must name, is the host of the directory its
  `WithSignatureAgent` names, and `NewRenewer` refuses to build a `Renewer` without one,
  or without `RenewerConfig.EntitlementKeys`, the key source it checks entitlements with.
- **`connect.NewIdentifiedBrokerClient`** builds a Broker client from the Broker's
  identity host and its endpoint, and refuses to unless the identity host's WBA
  directory lists a key that verifies now. `BrokerClient.Identity` is the `aud` of a
  presentation sent through it. **`connect.WithCallRequester`** sets the requester of one
  purchase or discovery, so each carries a fresh delegation.
- **`connectserver.NewEntitlementServiceHandler`** serves `EntitlementService` for an
  issuer's `connectserver.EntitlementIssuer`. It verifies the request signature, refuses
  a request addressed to another issuer, and passes the issuer the agent the outermost
  signature identifies. It takes the agents' `helpers.DirectoryKeyResolver` as its one key
  source, and is not built without one or with a second one.

## Testing services through the client

The client carries the capabilities a conformance or e2e harness needs to drive
FORA services through it, so the harness never hand-writes a payload, parses a raw
response or re-implements signing. A message that must be invalid on purpose is not one of
them: every client validates what it sends and reads, so such a harness signs its own
bytes with `core.NewSigningTransport` over its own HTTP client and decodes the answer with
`helpers.CheckStrict`:

- **`WithStrictDecoding()`** refuses an answer carrying an unknown field at any depth,
  or breaking the proto's field or cross-field rules (protovalidate). An error answer
  is checked too: the Connect error envelope must carry only `code`, `message` and
  `details`, name a known Connect code and carry well-formed details, and every
  `ErrorDetail`, binary `value` and `debug` projection alike, must pass the same two
  checks. A refused envelope is `CallMalformed` with `CallError.Code`, `Status` and
  `Header` still holding the peer's code, HTTP status and header fields.
- **`CallError.Code`** is the Connect code of the peer's answer — an error envelope or
  a non-JSON error status — and zero when no answer arrived. The typed `ErrorDetail` is
  decoded from the binary `value`; the shared `connect-error-vectors.json` and
  `error-detail-wire-vectors.json` corpora hold all three SDKs to the same reading.
- **`CallError.Status` and `CallError.Header`** carry the HTTP status and the header
  fields of the peer's error answer, 400 or above, on every RPC leg and on `Fetch`, where
  `resolvers.FetchError.Header` holds them first: a verifier's `Accept-Signature`, a
  gateway's `Retry-After`, an edge's discovery headers for
  `helpers.ParseDiscoveryHint(err.Status, err.Header)`. A refused redirect, a 2xx the client
  could not read and a failure where nothing answered carry none, and `Error()` never
  renders the fields. Read a field sent on several lines as
  `strings.Join(err.Header.Values(name), ", ")`, the value the other two SDKs return;
  `refusal-header-vectors.json` holds all three to it. When an interceptor passed to
  `WithInterceptors` retries a call, `Status`, `Header` and `Code` describe the last
  request it sent.
- **Delivery URLs are the edge's to check.** `Execute`, `ExecuteBatch` and
  `BrokerClient.Execute` return every `retrieval_endpoint` exactly as the Exchange
  issued it, and `Fetch` dials a URL as given with the agent's proof of possession, so
  a harness can put any URL in front of an edge. The edge's refusal comes back as a
  `CallError` with a `retrieval_auth_failure` detail naming the edge's reason.
- **`NewAdminClient`** covers every `fora.admin.v1.AdminService` RPC and the two
  domain-verification RPCs.
- **Identity helpers.** `helpers.GenerateKey` mints an Ed25519 key and its thumbprint,
  `helpers.DirectoryDocument` builds the WBA key directory publishing a key set,
  `helpers.SignDirectoryResponse` signs the response serving it, and
  `core.SigningTransportFor` returns a signing transport that signs as the key.
  `core.WithSignerSource` signs each request as the identity a callback picks, for a
  service that signs as many agents.
- **Acceptances that name an empty requester.** The `helpers` signers refuse to produce
  one, as fora.proto requires of a signer, and no package of the module ships a twin. To
  test that a verifier refuses such an acceptance, sign the canonical bytes the `refused`
  lists of the `acceptance` and `request-acceptance` corpora record.
- **Document readers.** `resolvers.ReadManifest`, `ReadWBADirectory`,
  `ReadRevocationList` and `ReadLicenseDocument` read what a party publishes, through
  the guarded client unless `ReadOptions.Client` replaces it, and return a `Document`
  (the parsed message, URL, bytes and media type) or a `LicenseDocument` verified
  against `uri_digest`. A failure wraps `helpers.ErrInvalidHost`, `ErrDirectoryUnavailable`
  (with `ErrDocumentNotFound` for a 404, and `ErrRedirectRefused` for a manifest, a key
  directory or a revocation list that answers with any 3xx), `ErrMediaTypeRefused`,
  `ErrManifestVersionRefused`, `helpers.ErrStrictViolation` or `ErrDigestMismatch`.
  `ReadWBADirectory` does not read a directory's response signature, and
  `ReadOptions.Now`, which no reader reads, is deprecated.
- **`helpers.CheckStrict(name, payload)`** checks proto-JSON against the strict
  contract: no unknown field, proto field names only, no 32-bit number or bool written
  as a string, and protovalidate. `helpers.CheckStrictMessage` is the same check on a
  decoded message, the one `WithStrictDecoding` applies.
- **Edge discovery headers.** `helpers.ParseDiscoveryHint(status, header)` reads the
  `X-Content-Rules` and `X-FORA-Exchange` headers of an edge's 403 into a
  `DiscoveryHint`: each value with a `HintState` of absent, valid or malformed. Any
  other status reads as absent. `helpers.ReconcileDiscoveryHint(hint, listed)` checks
  the hinted Exchange against the domains the publisher manifest's `exchanges` lists
  and answers `HintListed`, `HintUnlisted` or `HintNoExchange`; the manifest wins. The
  header names are `helpers.ContentRulesHeader` and `helpers.ExchangeHeader`.

## Guarantees

- **Relocation, not rewrite.** The RFC 9421 / 7638 crypto is byte-identical with
  the service-internal implementations it replaces (reference-implementation ADR-020 §8).
- **Cross-field CEL is pinned** to `conformance/corpus/crossfield.json`, generated
  by the same protovalidate oracle the rest of the conformance suite uses.
- Covered by the repo gate: `go build/vet/test ./...` via `make proto`.
- **The host rule does not depend on how the consumer is configured.** `net/url`'s
  host-colon strictness is the `urlstrictcolons` GODEBUG, and a GODEBUG is the
  consumer's to set: under `urlstrictcolons=0` — from the environment or a
  `//go:debug` line — `url.Parse` accepts `exchange.example::443` and six near
  relatives the committed vectors record refused. `helpers.parseRef` therefore
  refuses a second colon after the host itself, and the guard asserts that through
  the predicate rather than through `url.Parse`, so it means the same thing under
  either setting. (The setting's *default* is not the reachable path: it derives from
  the main module's `go` directive, and a main module cannot declare below this
  module's 1.26 — the build is refused first.)
