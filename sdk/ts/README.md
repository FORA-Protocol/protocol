# @fora-protocol/sdk

FORA protocol SDK for TypeScript. One package with three layers:

- the generated wire types: Zod schemas (`@fora-protocol/sdk/wire/schemas`), the wire
  parsing policy (`@fora-protocol/sdk/wire/base`), the protocol and manifest versions
  (`@fora-protocol/sdk/wire/version`, which `ProtocolVersion` and
  `WellKnownManifestVersion` in `@fora-protocol/sdk/wire` re-export), the registered
  vocabulary
  (`@fora-protocol/sdk/vocab/*`) and the published JSON Schemas, one file per message
  (`@fora-protocol/sdk/jsonschema/*`);
- the IO-free protocol mechanics: thumbprint, signed-URL verification, RFC 9421 request
  signing and verification, offer and acceptance signatures, canonicalization;
- the IO tiers built on them: the key and endpoint resolvers and the Connect-unary JSON
  client.

```sh
npm install @fora-protocol/sdk zod
```

`zod` is a peer dependency (Zod 3.23 or later, or Zod 4). `hono` is an optional peer
dependency, needed only for `@fora-protocol/sdk/hono`.

Runtime: Node 22 or later (the resolvers use `node:dns`).

TypeScript: 5.7 or later (the declarations use the `Uint8Array<ArrayBuffer>` generic).
The generated schema types ship as `.ts` source and compile under your compiler settings.
They compile with `target` `ES2020` or later and that target's default `lib`; no extra
`lib` entries are needed. The release smoke test checks both floors.

```ts
import { thumbprint } from "@fora-protocol/sdk/thumbprint";
import { createClient } from "@fora-protocol/sdk/client";
import { parseWire } from "@fora-protocol/sdk/wire/base";
import { OfferSchema } from "@fora-protocol/sdk/wire/schemas";
```

The JSON Schemas are JSON files, one per message in a default and a strict variant
(`fora.v1.ResourceResponse.schema.json`, `fora.v1.ResourceResponse.schema.strict.json`).
The strict variant refuses unknown fields. Each file is self-contained, so it compiles on
its own with Ajv, which the package already depends on:

```ts
import Ajv2020 from "ajv/dist/2020.js";
import schema from "@fora-protocol/sdk/jsonschema/fora.v1.ResourceResponse.schema.strict.json" with { type: "json" };

const validate = new Ajv2020({ validateFormats: false }).compile(schema);
```

Strict decoding uses these same files: `createClient(url, { strict: true })` refuses an
answer that carries an unknown field or breaks a cross-field rule, and an error answer
whose Connect envelope or `ErrorDetail` (binary `value` or `debug` projection) the
contract does not define; a refused envelope is `malformed` with `code`, `status` and `headers` kept. Strict
decoding adds to what every client does without it: each request is checked against its
generated schema and the proto's cross-field rules before it is signed, and each answer
against the cross-field rules before a verb reads it, and a message that breaks one is
`malformed`. There is no option that turns either check off. A harness that tests
FORA services through the client has two more seams on it: `ForaCallError.code` carries the
Connect code of a refusal next to its typed `detail`, and `ForaCallError.headers` carries
the header fields of a refusal (an
answer of status 400 or above, never a redirect), such as a verifier's `Accept-Signature`
or an edge's discovery headers for `parseDiscoveryHint(err.status ?? 0, err.headers)`. An injected send returns them as
`UnaryResponse.headers`; one that leaves them out yields refusals carrying none. `execute` returns each delivery URL as the Exchange issued it, and
`fetch` dials it as given with the agent's proof of possession: the delivery edge verifies
the URL, and its refusal comes back with the edge's `retrieval_auth_failure` reason.
`createAdminClient` covers the operator RPCs, and `@fora-protocol/sdk/identity` mints an
agent key, its key directory, the directory's response signatures
(`signDirectoryResponse`) and a signer. The SDK offers no way to relax a check, and
ships no signer that produces what the protocol forbids a signer to produce. To test that a
verifier refuses an acceptance that names an empty requester, sign the canonical bytes the
`refused` lists of the shared `acceptance` and `request-acceptance` corpora record. A
message the SDK would not build goes on the wire through `createSigningTransport` over your
own client, which signs the bytes you give it, and is read with `checkStrict`. A header the
SDK does not add is added in your own transport, below the signer.

Requests are signed under the Web Bot Auth profile of RFC 9421
(draft-ietf-webbotauth-httpsig-protocol-00). A signature covers `@method`, `@target-uri`,
`content-digest`, `authorization` and its own `Signature-Agent` member, such as
`sig1="https://agent.example"`, which names the key directory its keyid is resolved in. It
carries `tag="web-bot-auth"`, a 64-byte nonce the signing transport mints for every
signature (no option replaces it), and a window of at most five minutes
(`MAX_SIGNATURE_LIFETIME`). A client needs `signatureAgent`, the https origin of its key
directory, to sign: without one, a signed call is refused as `malformed` before anything is
sent. A party that adds its own signature to a request (`appendSignature`, or `appendOnly`
on `createSigningTransport`) appends its member beside the earlier ones, and covers the
earlier signature only when `coverPrevious` is set; a `signerSource` signs each request as
a different identity. `verifyRequestServer` and `verifyMultisigRequestServer` resolve each
signature's key in the directory its own member names and report that directory. Both take
a `replayStore`, which is required: the SDK keeps no replay state, so a face without a store
would accept a signature it already accepted, and a call that passes none throws a
`TypeError`. The store is told, on `seenOrAdd(nonce, ttlSeconds)`, to keep a nonce until its
signature expires (at least one second). A stateless edge supplies an in-memory store per
instance, or a shared one. The `@fora-protocol/sdk/hono` middleware takes one too, and keys
it on the proof's keyid and signature; the L1 verifiers `verifyParsedSignature` and
`verifyAgentBinding` keep no state. These verifiers hold limits no option relaxes. A
signature's window (`expires` less `created`) is at most 24 hours, a request carries at most
the hop budget `maxSignatures` names or 8 when it names none, and `created` may lead the
verifier's clock by 300 seconds at most: `maxSignatureAge` and `maxSignatures` only tighten,
and a value that is not a positive number (`undefined`, zero, a negative number, `NaN`,
`Infinity`) is the default. A delivery proof over 24 hours is refused as `pop_lifetime`, a
request over its hop budget as `hop_budget`. A refusal
for a missing component, a missing or wrong tag, a refused `Signature-Agent` form, or a
`Signature-Agent` member that is not an https origin carries the `Accept-Signature` value
(`acceptSignature`) to answer with. The delivery proof `fetch` presents is the same profile
over `@method`, `@target-uri` and the agent's member. `verifyAgentBinding` accepts a proof
that covers at least those three, so a Web Bot Auth library's proof that also covers
`@authority` or a header verifies, and the `@fora-protocol/sdk/hono` middleware answers a
proof it can ask for again with 401 and `Accept-Signature`.

`@fora-protocol/sdk/resolvers` reads and checks the documents a party publishes:
`readManifest`, `readWBADirectory`, `readRevocationList` and `readLicenseDocument` fetch
through the guarded transport, refuse the wrong media type (`MediaTypeRefused`) and a body
the strict contract refuses (`StrictViolation`), and resolve to the parsed model with its
URL, bytes and media type; the license reader also verifies the bytes against
`uri_digest` (`DigestMismatch`). A key directory is fetched with no redirect and must be
served as `application/http-message-signatures-directory+json`; its response signature,
present or not, is not read, so the WBA key resolver uses every key it lists. A failed read
throws `DirectoryUnavailable`, and two say
which: `DocumentNotFound` for a 404 and `RedirectRefused` for a key directory that answers
with any 3xx, both subclasses of it. Every read is https, the first URL and each hop, on a
transport you supply as on one the SDK builds, and a directory reference is an https origin
or a bare host: a plaintext URL is refused with the token `scheme_refused` before anything is
dialled. `createCachedOfferKeyResolver` takes `now`, the clock in epoch milliseconds its key
selection is judged at; the `now` of `readWBADirectory` is deprecated, because no reader
reads it. A revocation list and the manifest may follow up to five redirects here, though
profile 1.1 reads both with no redirect, as the Go SDK does; this SDK's expected failures of
the document-fetch corpus record the difference. The offer-key cache reads each
exchange's directory itself, with those checks, and screens its keys against that exchange's own
revocation list: a directory whose `revocation_url` is on its own host and cannot be read fails
closed with `RevocationUnevaluated` (token `revocation_unevaluated`) on every resolver, and a
`revocation_url` on another host names no channel. That is the profile 1.0 rule, which this
SDK still applies; profile 1.1 makes such a directory a discovery failure, as the Go SDK does,
and this SDK's expected failures of the revocation-evaluation corpus record the difference. A
read that fails throws, as
`DirectoryUnavailable` or `RevocationUnevaluated`, and `core`'s `Verifier` turns it into the
rejection of that one offer. `checkStrict(message, payload)` from
`@fora-protocol/sdk/client` applies the same check to any decoded message. The strict
schema of every message the SDK reads is compiled when the SDK is built, so the check
generates no code at run time and works where `eval` is refused, as on Cloudflare
Workers. A schema passed to `checkStrict` as its third argument is compiled at run time,
with ajv, so that form needs a runtime that allows code generation.

`@fora-protocol/sdk/resolvers` is the Node entry: its readers and resolvers default their
transport to the SSRF-guarded undici client, which `createGuardedFetch()` builds, except
`createWellKnownKeyResolver`, whose JWKS URL is fixed and chosen by the operator: it dials
that origin with no address guard and a redirect to another host or port through the guard,
over https alone. The guarded client has no switch: nothing, the environment
included, turns off its address guard or lets it dial plaintext http. Every leg also
takes your own transport, and uses one you supply as given: a resolver's or reader's
`fetch`, and the client's `send` (home leg), `guardedSend` (offer-derived legs) and
`contentDispatcher` (delivery fetch). A transport you supply is your responsibility for the
address and for TLS; the https check stays above it on every leg that signs, the home
Exchange's included, so a signature never goes out over plaintext, and the body bound and the
content-coding check run on what a supplied send returns. The
protocol [changelog entry on the SSRF guard](https://github.com/FORA-Protocol/protocol/blob/main/proto/CHANGELOG.md) states both rules.
An internal `http://` Exchange or admin listener is refused: terminate TLS in front of it.

The sizes and times a client takes are `maxRPCReadBytes` (a whole number of bytes, lowered
from 1 MiB at most), `callTimeoutMs`, `contentTimeoutMs` and `maxContentBytes`; a value that
is not a finite positive number, or a size that is not whole, raises a `TypeError` when the
client is built, so none removes a cap.

The names and options this SDK once deprecated are gone from 1.x: `guardedFetchFromEnv`,
the `scheme` and `port` options of the readers and resolvers, and the `verifyEd25519`,
`beforeSign`, `validation`, `verification` and `nonce` options. The SDK's
[changelog](CHANGELOG.md) lists each, and what to do instead.

An edge runtime (Cloudflare Workers, Fastly
Compute, Deno) imports `@fora-protocol/sdk/resolvers/edge` instead. It exports the same
readers and resolvers, imports nothing Node-only, and has no default transport: each
call takes `fetch`, the runtime's own fetch or a wrapper around it. The read bounds itself
whatever fetch it is given, on both entries: a body over 1 MiB is refused, never
truncated; the whole read ends at 30 seconds; and the read follows redirects itself, at
most five, never out of https and never for a key directory. None of these bounds needs `AbortController`, which Fastly Compute lacks: where
the runtime has one, the transport is also handed a signal the read aborts at the deadline.
The address guard for a host another party named is the caller's:
`blockedAddress` is exported for it. The scheme is not the caller's: every read is https. The
protocol mechanics (`core`, `identity`, `hono`, and the `src` helpers such as `pop` and `verify`)
are edge-safe too. Every verifier checks Ed25519 through one function the package owns: it uses
`crypto.subtle` when the runtime supports Ed25519 there, and otherwise the verifier bundled with
the package (`@noble/curves`, RFC 8032 strict), which is how Fastly Compute verifies. The runtime is
probed once per process, with no input from you; only a "not supported" answer selects the
bundled verifier, any other failure refuses every signature, and no option, parameter or
environment variable chooses or replaces it. The package is marked free of side effects, so a bundler keeps only what
a Worker imports: importing one constant from the edge entry carries a few bytes, and a
reader carries its own message's validator and Zod schema.

Every transport the SDK builds on Node trusts Node's default certificate store, which the
runtime extends with `NODE_EXTRA_CA_CERTS` when that is set. The `ca` option, one PEM
certificate or a list of them, replaces that store with the roots it names, on every leg
the SDK builds: `createGuardedFetch({ ca })` and `ssrfGuard({ ca })`; the Node entry's
readers and resolvers, which pass it to the transport they default to; and
`ClientOptions.ca`, which the client applies to its home send, its guarded send, its
default registration-requirements reader and its delivery fetch. A `ca` that names no
certificate (an empty string or list, or a string with no PEM certificate block) is
refused, never read as Node's default store: it raises a `TypeError` when the transport or
the client is built. On a guarded leg the
roots sit under the address guard, which still checks every address. A `fetch`, `send`, `guardedSend` or
reader the caller injects is the caller's own and does not take `ca`. The SDK reads no
environment variable for its trust and takes no proxy from the environment on any leg:
each one dials its own undici `Agent`, which reads no proxy variable.

`@fora-protocol/sdk/discovery-hint` reads the edge discovery headers of a 403:
`parseDiscoveryHint(status, headers)` returns each of `X-Content-Rules` and
`X-FORA-Exchange` with a state of `absent`, `valid` or `malformed`, and
`reconcileDiscoveryHint(hint, listed)` checks the hinted Exchange against the domains the
publisher manifest lists (`listed`, `unlisted` or `no_exchange`; the manifest wins). The
header names are `ContentRulesHeader` and `ExchangeHeader` in `@fora-protocol/sdk/wire`.

`@fora-protocol/sdk/money` holds the metered-offer checks. A `PER_UNIT` offer may carry an
estimate. The purchase charges estimate × rate, or one unit's rate without an estimate,
and the charge is final. `isMeteredOffer(offer)` says whether an offer is metered, and
`checkMeteredEstimate(offer)` throws on a metered offer whose stated estimate is not
positive; the offer `Verifier` rejects such an offer.
An offer's price is `offer.pricing`, and the term it sells carries none:
`checkOfferTermsUnpriced(offer)` throws on a priced term, `signOffer` refuses to sign such
an offer, and the `Verifier` rejects one.

Every module is a named subpath export; there is no package root import. The full list is
the `exports` map of the package manifest. Source, tests and the release process are in
[FORA-Protocol/protocol](https://github.com/FORA-Protocol/protocol) under `sdk/ts` and
`gen/ts`. Licensed under Apache-2.0.
