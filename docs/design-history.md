# FORA Design History

FORA v1.0 is presented as a single, cleanly designed protocol, but several of its
shapes are the result of deliberate reversals during design. This document
records the *reasoning* behind the decisions that most shaped the wire format, so
that the absence of the alternatives is understood as intentional rather than
accidental. It is not a changelog — the per-revision wire-format detail lives in
git history.

## Request and hop authentication: RFC 9421, hop-by-hop

> **Superseded in part — FORA's Broker no longer forwards.** Each party now signs the
> request it authors: a Broker originates its discovery queries and re-packages a
> purchase, signing each alone, so a FORA request carries one signature. A key is
> resolved in the WBA directory its signer's covered `Signature-Agent` member names,
> not from `/.well-known/fora.json`. `WellKnownManifest.max_intermediary_hops` counts
> every signature and is checked before any is verified; `RequestConstraints.max_hops`
> reaches no Exchange and no party enforces it. Each request is answered to the party
> that sent it. The move from in-message signatures to RFC 9421 described below still
> stands. Why the Broker signs alone is recorded in "A Broker signs alone, because it
> changes what the agent signed"; see also "Signing under the Web Bot Auth profile"
> and "The hop cap counts signatures; max_hops waits for multi-hop Broker discovery".

Early drafts carried authentication inside the protobuf messages: per-message
signature fields on requests, on each intermediary hop, and on catalog pushes. We
moved all request authentication to RFC 9421 HTTP Message Signatures
(`alg=ed25519`) and removed those fields. Two reasons drove this. First, signing
the HTTP request rather than a serialized body means the signature covers exactly
what the transport delivers — method, path, headers, content digest — and is
verifiable by standard middleware and edge functions without FORA-specific
parsing. Second, multi-hop chains (Agent → Broker → … → Exchange) are the
expected common case, not an exception. RFC 9421 lets each hop add its own
`Signature` / `Signature-Input` entry independently, so a verifier checks each
hop against the key it fetches from that hop's `/.well-known/fora.json` — there is
no nested in-message co-signing scheme to define or version. Content that must
outlive a single HTTP exchange — offers, attestations — keeps its signature as
an in-message field: a detached Ed25519 signature over the RFC 8785 JCS
canonical form (hex-encoded on offers), because those objects are stored,
forwarded, and re-verified out of band.

Multi-hop forwarding rides on the same primitive rather than an in-message hop
list. A forwarded request carries a stack of RFC 9421 signatures — one per party
(the agent, then each broker), each covering the request and the previous hop's
signature — so the ordered set of signatures is the forwarding chain,
tamper-evident and order-bound, with no nested co-signing scheme or hop array to
define and version. `RequestConstraints.max_hops` and
`WellKnownManifest.max_intermediary_hops` let the agent and the Exchange,
respectively, publish a chain-depth tolerance, enforced by counting signatures.
Responses do not retrace the chain: the terminal Exchange returns directly to the
originating agent, because the signed `retrieval_endpoint` is already bound to the
agent's identity (`agent_identity_hash`) and needs no return-path relay.

## Canonical signing: JCS over proto-JSON, not deterministic protobuf

> **Superseded in part.** An acceptance can no longer name an empty requester:
> `Requester.id` now requires at least one character, and the acceptance signers and
> verifiers refuse an empty requester id or domain, so the divergence below can no
> longer arise. The omission rule it taught still binds every empty field, and the
> acceptance vectors pin it with an empty `idempotency_key`.

Three signed FORA payloads cover a protobuf message: `Offer.signature`, the
agent's `AgentAcceptance.signature`, and the agent's
`AgentRequestAcceptance.signature` — the request-set proof, added later and born
directly onto the settled form. The first two originally covered deterministic
protobuf *binary*: marshal the message with deterministic field order, sign
those bytes. We
reversed that and moved both onto RFC 8785 JCS over canonical proto-JSON,
`JCS(protojson(msg with the signature fields cleared))`, under one pinned
proto-JSON option set (snake_case field names, enums as name strings, unpopulated
fields omitted). (`ResourceAttestation.signature` also outlives an HTTP exchange but
is out of scope here: it signs a hand-built JSON object — `{verifier, keyid,
attested_at, uri, claims}` — under its own rule, never a rendering of its proto
message.)

Deterministic protobuf marshaling is not actually canonical. Protobuf's own
documentation disclaims byte stability across languages, across library versions,
and in the presence of unknown fields — it is a best-effort local property, not a
wire-format guarantee. That makes it unusable as the basis of a signature two
independent implementations must agree on, which is precisely the FORA case: an
agent SDK signs, a broker relays, an Exchange verifies, and none of them need share
a language. It also forces every verifier — including an edge worker or a browser
client — to link a protobuf binary codec just to check a signature. JCS over
proto-JSON has neither problem: it is a published canonicalization of JSON, and any
language can reproduce the signed bytes from the JSON rendering alone. The
Go-emitted golden vector is the arbiter, and the TS and Python SDKs replay it
byte-for-byte.

The form then changed a **second** time, within JCS. The first cut rendered
proto-JSON with its default camelCase `json_name` keys; we re-pinned it to
snake_case proto field names (`UseProtoNames=true`) so the wire, the conformance
corpus, the generated Pydantic/Zod clients, and the signed form all share one
naming — protojson accepts both spellings on input, so the duality was silently
hiding client divergence rather than absorbing it. That re-pin **re-signed the
golden vectors**: signatures produced over the camelCase-JCS form no longer verify,
and all three SDKs had to move in the same commit.

One clause of that pinned option set carries more weight than it looks.
`EmitUnpopulated=false` means an empty field is *absent* from the JSON, not present
with an empty value — so the canonical bytes for an empty string field are never the
bytes for a populated one. Go inherits that from `protojson` for free. A port that
assembles the JSON object by hand does not, and has to enumerate the omission for
every field or it signs bytes Go never produces. The acceptance payloads are the
places the Python and TS ports hand-build the object — both
`AgentAcceptancePayload` and `AgentRequestAcceptancePayload`, the latter down to
each entry of its nested `items` list — while Go renders both messages through
the same protojson canonicalizer as the offer. The original acceptance payload
is exactly where the divergence
appeared: Python and TS dropped an empty `requester_domain` but emitted an empty
`requester_id`, which is wire-valid because `Requester.id` carries no `min_len`. Such
a mismatch fails closed, but it falsifies the byte-equivalence the canonical-bytes
accessors promise, so the shared corpus now carries a vector that holds every port to
the omission, and the request-acceptance vectors pin the same invariant for the
second hand-built payload.

The two reversals left a consequence worth naming, because it is the reason the
canonical bytes are a first-class SDK export rather than an internal detail. A
canonical form that has already changed twice can change again, and a verifier that
re-derives the bytes at verification time has silently pinned an *already-signed*
payload to whatever canonicalization the SDK implements *later* — the failure would
surface as "the signature does not verify", indistinguishable from "it was never
signed". So all three SDKs expose the exact signed bytes as a public accessor
(`CanonicalOfferBytes` / `CanonicalAcceptanceBytes` /
`CanonicalRequestAcceptanceBytes` in Go, `canonical_offer_payload` /
`jcs_acceptance_payload` / `jcs_request_acceptance_payload` in Python,
`canonicalOfferPayload` / `acceptancePayload` / `requestAcceptancePayload`
in TS). A party keeping evidence stores those bytes and re-verifies against them
verbatim, rather than trusting a future canonicalizer to reproduce the past.

Storing them is necessary, not sufficient. A signature that verifies over stored bytes
proves only that the holder of that key signed *those bytes*; it says nothing about
which transaction they belong to. Whoever reads the evidence must also parse the stored
bytes and match their content — offer id, requester, idempotency key — against the
transaction under dispute. Skip that and any valid triple minted under the same key
passes as evidence for any transaction.

## "Marketplace" → "Exchange"

The selling intermediary was originally called a *marketplace*. We renamed it to
*Exchange* throughout — service name, field names, enum values, and well-known
filenames. "Marketplace" overloaded a term that, in the surrounding ad-tech and
content-licensing world, implies a consumer-facing storefront and a particular
business model. FORA's intermediary is closer to a financial or advertising
*exchange*: a neutral venue that matches buyers (agents and brokers) to priced
inventory, clears a transaction, and produces an auditable settlement record. The
narrower word sets the right expectation for implementers and avoids colliding
with publishers' existing "marketplace" products. With no external consumers at
the time, the rename was taken as a clean break rather than carried as an alias.

## One unified `WellKnownManifest`, not per-role manifests

Discovery initially used a different well-known document per role — a provider
manifest, an exchange manifest at `fora-exchange.json`, an agent key file at
`fora-agent.json`, a verifier file at `fora-verifier.json`, plus a separate
`/marketplace/v1/keys` key endpoint. We collapsed all of them into a single
`WellKnownManifest` served at `/.well-known/fora.json` by every participant,
role-tagged by a `role` enum. Every FORA party already needs the same core thing
at the same path: a domain, its public keys, and a contact. Maintaining four
near-identical schemas and four fetch paths multiplied the discovery surface and
the failure modes — which file do you fetch for a party that is both a publisher
and an exchange? — without buying anything. A single document with
role-conditional fields means one fetch, one cache entry, one schema to evolve.
Verifiers, which had their own file, fold into whichever role their operating
domain holds; there is no separate verifier role.

## Inline keys instead of key-URI pointers

Relatedly, keys moved from a `keys_uri` / `jwks_uri` pointer pattern to inline
RFC 7517 JWK objects (`WellKnownManifest.public_keys`) carrying explicit
`not_before` / `not_after` bounds, with an optional `invalidation_url` for
emergency revocation. Inlining removes a second network fetch from every
verification path, and a second thing that can go stale or 404. The time bounds
let a verifier reason about key validity entirely from the one document it
already fetched, while the separate, short-TTL invalidation list keeps emergency
revocation fast without making the manifest itself uncacheable.

## Registration is a manifest block, and terms versioning sits outside it

An earlier revision published the registration contract as one flat manifest
field, `registration_schema`: a JSON Schema for the `registration_data` an agent
sends to `Register`, where publishing the field *was* the switch that turned
enforcement on. That much survives unchanged. What changed is the shape around
it. Registration turned out to have more than one publishable facet — the schema
describes the API mode, and a later web mode needs to publish a URL to a page
where a human completes the steps an API call cannot carry (explicit terms
confirmation, identity checks, manual review). Two flat siblings on a manifest
that already carries thirty fields give a reader no signal that they are one
subject, so the schema moved inside an `account_registration` block whose second
field number is reserved for that future mode. The precedence rule was fixed at
the same time, while only one mode existed and the answer was still cheap: an
Exchange publishing `data_schema` MUST accept registration through the API, and a
registration URL is an additional option an agent may offer its user, never a
replacement. Deciding that later would have meant breaking whichever
interpretation agents had already settled on.

Terms versioning deliberately did NOT go into that block. `terms_uri` names a
document whose content changes, so after the first revision every earlier
registration points at text that no longer says what was agreed — a dispute can
then be answered only with a timestamp. `terms_digest` pins the document, the
registration echoes it, and the request signature covers the echo, which makes
the acceptance a durable record rather than a pointer. Putting it inside
`account_registration` would have coupled "I enforce a schema" to "I version my
terms": an Exchange with pass-through registration publishes no block at all, and
it still needs to pin which terms it is serving. The two decisions are
independent, so the fields are too.

## The registration schema is a narrowed dialect, and the caps are on the wire

> **Superseded in part.** The depth caps left the protocol. The 32-container bound on
> `data_schema` and on `registration_data` protects the reader's own code, so it is
> each SDK's safeguard rather than a rule of the contract; the SDKs keep it. The
> other caps below still stand.

A published `data_schema` is the only part of the manifest a consumer both reads
out of a third party's document and then EXECUTES. A JSON Schema is a small
program: it resolves references, it compiles regexes, and it recurses. Reading one
from a party you have not authenticated — which is exactly what a client doing a
registration pre-check does, since the fetch precedes any signature — puts an
attacker-authored program on the critical path of a service. The rules that
followed all come from that one observation.

The reference rule and the size cap were there from the start. Two things were
not, and both were discovered the same way: by asking what a SECOND implementation
would do with the same document.

The first is that "a consumer SHOULD bound validation time and recursion depth"
does not bound anything. It reads like a rule and behaves like a suggestion,
because the number is left to whoever implements it — and this schema is validated
at BOTH ends of one registration. The Exchange enforces it; the client pre-checks
against it before signing. Two privately chosen depth limits mean a schema one
side compiles and the other refuses, so a payload passes the pre-check and is
rejected at the Exchange, or worse passes the Exchange having never been checked.
The limit had to become a number in the contract for the same reason the domain
pattern did: one value space with two contracts is the state that produces the
bugs.

What the first attempt got wrong is WHICH quantity to bound. It capped the document
— 16KB and 32 nested containers — and those bound nothing about the work of checking
a payload against it. `anyOf` branches multiply along a reference chain, so a
1,675-byte schema five containers deep, a tenth of the size cap and a sixth of the
depth cap, measured 16.7 million evaluations and took twenty-seven seconds against a
two-member payload. The bound that matters is a static count of evaluations, and it
is now 10000 — about fifteen milliseconds, several hundred times what a schema
describing a business entity needs. Counting it requires following every reference to
its target, which is how the same walk also decides two questions the three libraries
had been answering three different ways: whether a reference cycle is present, and
whether a same-document reference resolves at all. `{"$ref":"#"}` is twelve bytes and
used to crash two of the three ports out of an API documented as returning a verdict
rather than throwing.

A related correction, because it generalises: a bound belongs on the phase whose cost
it models. The agreed design called for a *compile* timeout. Compilation turned out to
be one to seventy milliseconds in every shape anyone could construct, while validation
was the expensive phase — so the timeout as specified would have caught nothing. It is
kept anyway, on the language whose runtime can actually preempt, because a phase left
unbounded on the grounds that a different phase's bound is tighter today is not
bounded; but the control that does the work is the static count.

The second is `pattern`, and it is the more interesting failure. Draft 2020-12
says patterns are ECMA-262. The engines real implementations run are not ECMA-262:
Go's RE2, JavaScript's RegExp and Python's `re` intersect on considerably less than
any one of them accepts, and the gap runs in both directions. The direction
everyone thinks of is RE2 refusing lookaround, atomic groups and backreferences —
loud, visible, and merely annoying, since one implementation errors while the
others work. The direction that matters is the quiet one: inline flags, Unicode
property classes, text anchors and POSIX bracket names are accepted by one engine
and either refused or read DIFFERENTLY by another. `[[:alpha:]]` is a character
class to RE2 and the literal characters `:alph` to JavaScript. Both compile. Both
report success. They then disagree about which registrations are valid, with
nothing logged and no error to catch — a conformance divergence that no test suite
finds because neither side ever fails.

So the admitted alphabet is the intersection, stated as syntactic rules a lexical
scan can apply identically in three languages.

The first version of that rule made a mistake worth recording, because it is the
mistake the whole section is about. It treated one rule as the answer to two
different problems. Constructs one engine cannot PARSE and constructs every engine
parses and then READS differently are both divergences, but they need opposite
remedies: the first can only be refused, while refusing the second would have gutted
the feature, because the second is `$`, `\d` and `\w`. Those appear in nearly every
real pattern, and the shipped rule left them in — so `^[A-Z]{2}[0-9]+$`, the example
the contract itself gives, accepted `"DE12345\n"` under one implementation and refused
it under two, silently. The rule now refuses only what cannot be reconciled, and the
implementation whose engine differs corrects it: ASCII character classes, and `$`
anchored at the end of the text and nowhere else. `\s` is the exception that proves
the split — there is no single set to correct TO, since RE2, Python and ECMA-262 each
read it as a different collection of characters, so it joins the refused list and an
author writes the class out.

The second mistake was the claim that excluding lookaround and backreferences means
catastrophic backtracking "falls out of the same rule". It does not. `(a+)+` needs
neither construct, and every classic form was admitted by the shipped alphabet. That
is now its own rule — a quantified group's body may not itself repeat or branch — and
it has to be a PUBLISHING rule rather than a runtime timeout, which is the part worth
remembering: a regex spin holds CPython's interpreter and blocks Node's event loop, so
a consumer cannot interrupt one it has already started. A timer would have been a
control that cannot preempt the work it names.

And the deepest lesson is about the corpus rather than the rules. Three dimensions and
141 cases all passed while the three implementations disagreed about which payloads a
published schema accepts, because every dimension recorded which schemas were
ADMITTED and none recorded what an admitted schema then MATCHED. A rule that is only
asserted is a rule nobody checks; the fourth dimension exists so the alphabet can be
maintained empirically rather than by argument.

`format`, `contentEncoding` and `contentMediaType` are pinned as annotations by
the same argument at a smaller scale. Every library defaults differently on
whether to assert them, so a schema whose verdict depends on which library read it
has no single answer — and "depends on the library" is not a semantics a contract
can publish.

One consequence worth stating because it is easy to get backwards. A client that
finds a schema breaking any of these rules SKIPS its pre-check and sends anyway;
it does not refuse locally. The Exchange's enforcement is the deciding check, and
a client that vetoed here would block payloads the Exchange would have accepted —
turning a safety rule about reading a hostile document into a denial of service
against its own user. An Exchange applying the same rules to its OWN configured
schema reads a failure the opposite way: nothing third-party is involved, so it is
a misconfigured deployment, and the one outcome it must not reach is advertising a
schema it is not itself enforcing. Same rules, same code, opposite response — which
is why the SDK face returns a verdict naming WHICH rule broke rather than a bare
error.

A second review then found the same lesson twice more, in places the fourth dimension
did not reach.

The alphabet had been written as a list of the escapes the engines disagree about, and
that list can never be finished. Two rounds of review found new members by trying them
— `\B`, `\cA`, `\a`, `\012`, `\x{41}`, `\uHHHH`, the identity escapes — and `\B` was the
dangerous kind, since all three engines compile it and then disagree about the empty
string. Enumerating the bad set is the wrong side of the rule when the bad set is
open-ended, which is a judgement this repo had already made twice elsewhere: the SSRF
guard allowlists URL schemes because "a scheme denylist is unwinnable", and the bare-host
check compares against a parsed host rather than "a blocklist of the separators anyone
thought to name". The pattern alphabet is now an allowlist for the same reason, and it
was derived by running every ASCII escape through all three engines in three positions
rather than by reasoning about which ones ought to be portable. JSON Schema's own
interoperability section recommends a subset in the same spirit, and a narrower one.

The correction for a divergence has to reach every place a regex is compiled, not the
one that is obvious. Overriding the `pattern` KEYWORD left `patternProperties` — whose
regexes are KEYS — and the matched-key scans behind `additionalProperties` and
`unevaluatedProperties` all using the library's defaults, so a property name that was a
non-ASCII digit matched `^\d+$` in one implementation and not the other two. The fix
moves the correction into the schema SOURCE, once, where every call site reads it,
including any a future release of the library adds.

And the rules sit on top of a byte decode that nobody had specified. Three
implementations gave three different answers to a byte order mark, to invalid UTF-8 and
to `NaN`, not because they disagreed about JSON Schema but because their JSON decoders
differ: two strip a leading mark and one does not, one repairs ill-formed bytes to
U+FFFD and enforces a document nobody published, and one accepts JavaScript's numeric
literals. RFC 8259 permits either mark policy, which is exactly why the contract has to
pick one — the size cap is defined over the bytes as served, and a parser that silently
drops three of them is measuring something else.

The same decode also decided a question nobody had noticed was a question: what "this
Exchange publishes no schema" looks like in bytes. That gate runs before every rule and
turns enforcement OFF, and each language had been asking its own runtime what "blank"
means — three different sets, and the JavaScript one strips a byte order mark before
answering, so a mark followed by a space read as "nothing published" and never reached
the rule that refuses a mark. An empty configuration file saved by an editor that adds
one would have left that Exchange enforcing nothing, quietly, while the other two called
the same bytes malformed. Emptiness is now RFC 8259's four whitespace bytes, tested over
the bytes rather than a decoded string. The general shape is the one this feature keeps
running into: a rule is only as portable as the layer underneath it, and "ask the
platform" is not a specification.

The brace rules arrived last and are the clearest statement of the pattern. `a{,5}` and a
lone `}` had been admitted the whole time, and each was found the same way the bracket
rules were — by asking a second engine what it thought the pattern meant, rather than by
reading the rule. What makes them worth recording is that the two failure modes sit side
by side in one construct: the missing first bound is SILENT, with RE2 reading five literal
characters and Python reading a repeat, while the unmatched brace is LOUD, refused by
ECMA-262 under the `u` flag and accepted by the other two. A rule set that only closed the
loud half would have looked complete and left the dangerous half open.

Three enforcement lessons came with them, none of which changed a rule. Correcting a
divergence has to happen where every consumer of the value reads it: the TypeScript port's
dot correction is written into the schema source for the same reason Python's `$` rewrite
is, because a matcher-level fix reaches one call site and a source-level fix reaches all of
them. A port can diverge through a standard-library detail rather than a design decision —
`String.split`'s second argument caps the result and discards the remainder where Go and
Python keep it, which is why one scanner alone admitted `a{1,2,3}`. And a bound stated over
one axis does not constrain another: the schema depth cap counts containers, so a flat
reference chain of five hundred links is three containers deep and passed it, then
exhausted the interpreter stack of the one port whose walk was recursive.

That fix was one stage short. Making the cost walk iterative stopped the SDK's own walk
from recursing, and the library it then hands an accepted schema to still resolved the
chain recursively — so the same document compiled and crashed on the first payload. The
lesson is about where a bound belongs: an implementation can only make its own walk
iterative, and a rule the contract does not state has to be survived independently by
every library any implementation chooses. Chain length is now a number beside the depth
and work caps, and it is a THIRD axis rather than a refinement of either — a flat chain is
shallow and cheap, which is exactly why the other two never saw it.

The payload had the same gap on a different axis, and it surfaced in the most useful way
possible: a test passed locally and failed in CI. Not flakiness — the two ran different
releases of the same language, and the verdict for a deeply nested payload was a function
of which one. Canonicalising walks the payload recursively; 3.11 spends C stack on
Python-to-Python calls and 3.12 does not, so the same nominal recursion limit admitted
roughly twice the nesting, while the other two SDKs accepted every depth tried. It had
been recorded as "this port is deliberately stricter", which was the wrong reading of the
evidence — it was not stricter, it was undetermined.

Two lessons worth keeping. A bound that comes from a runtime's remaining stack is not a
bound, because nothing states it and every environment answers differently; and the check
that enforces a depth bound must not itself recurse, or it fails on exactly the inputs it
exists to reject.

The last gap was the other side of the same coin. Every cap protected the schema, and
nothing protected the payload the schema is applied to — validation cost is the schema's
cost multiplied by the elements in the payload, so the multiplier was the unbounded
half. Bounding it turned out to be less about the number than about the unit. Every
other cap in the contract is over bytes somebody served; `registration_data` arrives as
a decoded `Struct` and is never served as bytes at all, so "16KB" is not a rule until an
encoding is named. The reference Exchange had already picked one privately — a sum of
key and rendered-value lengths, with numbers rendered in shortest-decimal form, under
which `1e300` weighs three hundred bytes and seven as JSON — which is precisely the kind
of quiet, defensible, incompatible choice this whole feature exists to remove. The
contract names RFC 8785 instead, because all three SDKs already compute it for signing
and because it fixes number formatting by specification rather than by whichever
renderer a language reaches for.

## Recipient addressing: a body field, not the signed request URL

> **Superseded in part.** FORA's Broker no longer forwards a request verbatim, so the
> verbatim-forwarded path mentioned below no longer exists in FORA: every request is
> signed by the party that authored it. The rest of the reasoning stands.

Every addressed request carries `exchange`, the bare host of its intended
recipient, and a recipient rejects a request naming someone else. The obvious
objection is that the RFC 9421 request signature already covers `@target-uri`, so
the recipient is established without a body field. It is not. The signature proves the sender signed *the URL it dialled*, not that
the URL was the right one: the dial target is resolved from a fetched, cached
manifest, so a poisoned or stale resolution redirects the request while the
signature still verifies. The body field states whom the sender meant,
independently of that resolution, and the recipient rejects a request naming
someone else. On a verbatim-forwarded path the agent signs its `@target-uri`
against the final recipient's endpoint, not the Broker's, so the field is a
redundant cross-check there, same as on a direct hop. On the legs a Broker
authors itself (the discovery fan-out, a re-packaged transaction) the Broker
stamps the field as sender — the field is a statement by whoever signed the
request it rides in, never tamper-evidence against that party. For transactions
the binding audience statement is `Offer.exchange` inside the Exchange-signed
offer.

Cross-recipient replay is not this field's job. A recipient that reconstructs
`@target-uri` from its own configured identity rejects a replayed capture at
signature verification already. The body field backstops only a recipient that
rebuilds `@target-uri` from the arriving request, where a forged Host can make
a signature over another party's URL verify.

The value is a bare host and never an endpoint URL. An endpoint in the payload
would hand the caller the choice of where the next hop dials, which is the lever
the resolver exists to remove: the endpoint always comes from the recipient's own
`/.well-known/fora.json`. Two messages are deliberately exempt. `DiscoveryRequest`
travels one direct hop and terminates at the Broker, which authors fresh
per-Exchange `ResourceQuery` messages rather than forwarding it — and the agent
could not name the recipients anyway, since choosing the fan-out set is the
Broker's job. `TransactionRequest` needs no top-level field because its audience
statement already exists per item: `Offer.exchange` is the execute-routing
target, signed by the issuing Exchange, and the receive rule is that every item's
offer names this Exchange. A redundant top-level copy would only add a
top-level-versus-items mismatch to police. That last exemption is why
`Offer.exchange` became presence-enforced rather than staying a plain unvalidated
string: an empty value is unroutable, and the swap-protection its signature is
supposed to provide is vacuous when the signed bytes carry no recipient at all.

`AgentRequestAcceptanceItem.exchange` does not reopen that exemption. It is a
signed **projection index**, not an audience field: the binding audience
statement for a transaction stays `Offer.exchange` inside each Exchange-signed
offer, and the item's copy exists so a recipient of a projected subrequest can
derive which signed references must appear in its own projection without
holding the offers addressed to other Exchanges. The
top-level-versus-items-mismatch objection that killed a top-level audience
field does not apply, because the projection check itself polices the copy:
every forwarded offer must name the verifying Exchange, and every reference
whose `exchange` names it must be present, in order, so a disagreement between
the two spellings of the recipient is a refusal, not a latent inconsistency.

## The audience match is exact; the endpoint rule is not

Two host comparisons sit a few sections apart in this document and answer
deliberately different questions, so they compare differently and neither should
be relaxed into the other.

The endpoint rule admits a **set**: a manifest may advertise its service on the
host that served the document or on a subdomain of that host. The question there
is which addresses one Exchange can be reached at, and an operator fronting
`exchange.example` from `api.exchange.example` is the ordinary case.

The audience check admits **one** value. An Exchange has exactly one identity —
the domain it stamps into the offers it issues — and a subdomain of it is a
different party, not another address for the same one. `eu.exchange.example` does
not name `exchange.example`. Widening this to the endpoint rule's shape would let
anyone who controls a subdomain claim to be the parent, which is precisely what
the check exists to refuse. The configured value is the identity domain and never
the host the process listens on; when those differ, taking the listening host
refuses every correctly addressed request.

What survives normalization is only spelling. Case folds, and a port of 443
written out is the same as leaving it off, because a schemeless domain reads as
https throughout the SDK. Port 80 does not fold — it is not that scheme's
default — and a padded `:0443` is refused for its shape before any comparison,
since the wire rule's port group is a real 1-65535 range rather than a digit
count.

That rule is carried in two places on purpose — the protovalidate pattern on the
contract's recipient-addressing fields, and an exported constant in each SDK so a
client can refuse a bad value before sending it. It is *not* on every field that
happens to hold a domain; several carry no rule, and whether they should is a
separate question from this one. Exporting the constant breaks the precedent set by
the money pattern, which mirrors a wire rule and stays private in all three
languages. The difference is who needs it: money's is an internal detail of
formatting a decimal, while this one is a protocol constant an implementer writes
their own validator against — and in TypeScript the export is structural, since the
parity test imports the constant to assert it against the shared vectors. It is not
exported for the conformance guard's sake; that guard reads the vectors file, and
the emitter that writes it sits inside the same package as the constant either way.
Its length bound of 260 is the `max_len` the contract carries on every one of those
fields; it is not derived from DNS's 253, and trying to reconstruct it from that
plus a port will not land on the same number.

## CoMP as an extension; attestations instead of quality scores

Two earlier couplings were undone. The core protocol no longer imports IAB CoMP;
CoMP's Package/Function objects live in a `fora-comp-v1` extension profile, and
IAB metadata rides optionally in `ext`. Tying every FORA message to the full CoMP
object graph forced implementers who needed only pricing and transactions to
carry a large ad-tech schema; making it an extension keeps the core small and
lets domain semantics layer in through profiles (news, academic, legal, pharma,
medical imaging, C2PA). Separately, a free-form `ResourceQuality` score was
replaced by signed `ResourceAttestation` claims. "Quality" as an unsigned number
invited gaming and meant little across exchanges, whereas a cryptographically
signed claim from a named verifier is verifiable, attributable, and disputable
through the same dispute chain as the rest of the protocol.

## Universal Licensing Core

> **Superseded in part.** An offer now carries its price once, in `Offer.pricing`:
> the term inside `Offer.terms` carries no pricing, while every catalog term in
> `ResourceEntry.terms` still does. The two ends therefore no longer share the
> term's exact shape: the price a publisher pushes on a term reaches the agent as
> `Offer.pricing`. The closed licensing core and agent-selected restrictions below
> stand.

Licensing collapsed from several parallel, partly-overlapping shapes into one
`LicenseTerm` that carries `License`, `Restriction`, `Quota`, `Obligation`, and
`Pricing`, and appears with the *same shape* at both ends of the protocol —
`ResourceEntry.terms` at ingestion and `Offer.terms` at emission. A resource
carries zero or more terms; each term is one self-contained commercial/access
arrangement, and discovery projects one offer per term. The earlier
`AccessRestrictions` type, the `Offer.restrictions` projection, and `revshare`
pricing were removed, and `PricingModel` was narrowed to the charging
*structure* (`FREE` / `PER_UNIT` / `FLAT`) with the open-ended metering basis
("per what") moved to the `Pricing.unit` vocabulary axis. One model at both ends
means the bytes a publisher pushes are the bytes the agent verifies under the
offer signature, with no lossy ingestion→emission transform to reconcile.

Two shaping decisions are deliberate and worth recording because their
alternatives are conspicuously absent:

- **The licensing core is uniformly closed — no `ext` seam anywhere, including
  `Pricing`.** `License` / `Restriction` / `Quota` / `Obligation` /
  `LicenseTerm` / `Pricing` have no `ext` / `ext_critical` fields. Licensing
  semantics are the part of the contract that must mean the same thing to every
  participant and survive disputes; an open extension seam there would let any
  party introduce terms others cannot evaluate, which is exactly the ambiguity a
  license is supposed to remove. `Pricing` briefly carried an `ext` Struct
  (inherited from the CoMP/COSE lineage) and it was removed: an untyped blob in a
  signed, cross-exchange-comparable object quietly defeats the comparability that
  `unit_cost` exists to provide, and re-opens the unbounded-payload surface the
  vocabulary axes were closed to avoid. New dimensions — commercial or
  licensing — therefore arrive as typed fields or a vocabulary axis (where the
  value set is genuinely open), through a deliberate core change, not as
  per-deployment `ext` blobs. The general protocol `ext` / `ext_critical`
  mechanism still exists on transport/discovery messages (`Offer`, queries,
  disputes) where contextual, ignorable metadata is appropriate; it just has no
  place inside the license itself.

- **Restrictions are agent-selected, not Exchange-enforced.** Restrictions ride
  on the offer; the agent self-selects the term it can honour and bears
  compliance, with enforcement downstream at accept → report → reconcile. An
  Exchange or Broker MAY pre-filter offers as a convenience using attributes the
  requester volunteers, but that is advisory, never an enforcement gate. Putting
  the responsibility on the agent keeps the Exchange a neutral venue and avoids
  baking each requester's self-declared attributes into a trust boundary.

The full message-level specification and the membership/validation rules live in
reference-implementation ADR-014 (Universal Licensing Core), which the index in
[`architecture/README.md`](architecture/README.md) links; this entry records only the
wire-shaping reasoning.

## `license_id` → `billing_ref`: identity is the signature, not a field

> **Superseded — the renamed field was later removed outright:**
> after the Broker cost guard moved to the authenticated agent identity,
> nothing read `Requester.billing_ref`, and the caller-written
> label collided by name with the authoritative account handle minted at
> `Register`. The field was deleted outright — pre-v1, removed field numbers
> return to the free pool rather than being `reserved`. The reasoning below
> still stands — it is the same separation (identity = signature,
> entitlement = scopes/delegation) taken one step further: billing needs no
> request field at all.
>
> **Superseded in part — the account on a purchase a Broker relays.** There the
> Broker signs the request, so the signature that names the account is the agent's
> acceptance, verified against the directory `Requester.domain` names, not the
> request signature. Identity is still a signature and never a field. See "A
> purchase a Broker relays is the agent's".
>
> **Superseded in part — what scopes are.** The scopes a requester states are its own
> signed statement, which the Exchange does not verify: they decide which terms are
> presented. A delegation the Exchange verifies grants scopes, where an Exchange
> requires one. See "A requester's scopes are its own statement".

`Requester` once carried a `license_id`, and the name implied that the value was
what entitled the requester to access — that holding the right `license_id`
granted the right resources. We renamed it `billing_ref` and recast it as an
opaque handle into the operator's billing system, nothing more. The rename
follows from a clean separation that the rest of the protocol already assumes:
*identity* is the RFC 9421 request signature (a verifier knows who is calling
because the request is signed by their key), and *entitlement* is scopes plus
delegation (what that identity is allowed to reach). A billing reference is
neither — it is a bookkeeping pointer the Exchange uses to attribute charges, and
treating it as an entitlement would have created a second, weaker authorization
path that a leaked or guessed string could ride. Calling the field `billing_ref`
makes its role unmistakable and removes the temptation to gate access on it.

## DenialReason consolidation

> **Superseded — the billing-reference reason later split in two:**
> `DENIAL_REASON_BILLING_REF_INACTIVE` became `DENIAL_REASON_ACCOUNT_INACTIVE`
> (same wire number), joined by `DENIAL_REASON_ACCOUNT_NOT_REGISTERED`. The
> collapse below was right about *why* and wrong about *what* it was collapsing.
> Its test — does splitting give the caller a different action to take? — still
> stands; for this pair the honest answer turned out to be yes. The two halves
> the old reason carried are not two causes of one condition, they are two states
> of the caller with two different remedies: "your account exists and is awaiting
> activation" means wait or contact the operator, while "you have no account
> here" means call `Register`, which an agent can do unattended and which the SDK
> is meant to automate. Neither value discloses anything about the Exchange's
> billing system; both describe the caller's own account state, which the caller
> may already query with `GetAccountStatus`. `TransactionDenial` gains an
> `exchange` field alongside them, because the agent hits this wall at execute
> rather than at register and otherwise would not know *where* to register
> without fetching a manifest to work it out — as a HINT the caller checks
> against a domain it already trusts, never as an instruction. The field rides in
> a response, and a response on a relayed path passed through an intermediary, so
> nothing signs it: that is the same unsigned addressing the request-side field
> exists to refuse, pointed the other way. An intermediary free to choose the
> value would be choosing where an unattended agent registers, and registering
> hands over an operator's business data and a signed acceptance of that
> Exchange's terms. `DELEGATION_EXPIRED` →
> `DENIAL_REASON_DELEGATION_INVALID`, recorded below, is untouched: expiry
> genuinely is one of several ways a single condition fails, and re-issuing for
> time alone would still not fix it.

The denial enum carried separate `INVALID_LICENSE` and `EXPIRED_LICENSE`
reasons, and a `DELEGATION_EXPIRED` reason. Once `license_id` became
`billing_ref`, a denial that turns on the billing handle is not about a license
being malformed or expired — it is about the billing reference not being live.
Both former reasons collapse into a single `DENIAL_REASON_BILLING_REF_INACTIVE`:
from the requester's side the remedy is the same (their billing relationship is
not currently usable), and splitting the cause leaked the Exchange's internal
billing state without giving the caller a different action to take. Separately,
`DELEGATION_EXPIRED` was broadened to `DENIAL_REASON_DELEGATION_INVALID`, because
expiry is only one of several ways a delegation token can fail to authorize
(revoked, malformed, holder-binding mismatch, scope too narrow), and a single
reason avoids implying that re-issuing for time alone will fix it. The enum is
contiguous, with no gaps or reused numbers left by the removals.

## Delegation-claims profile: opaque token, bound holder

> **Superseded in part — the claim set is fixed, not open.** "Everything in the
> vocabulary is optional" below no longer holds. The profile requires `iss`, `aud`,
> `cnf.jkt` and a finite `exp` on every token and the protected header `typ`
> `fora-delegation+jwt`; a claim the profile does not list is refused, and vendor
> metadata travels only inside the signed `fora_advisory` object. See "The delegation
> chain is one nested token with a fixed profile".
>
> **Superseded in part.** The request signer is no longer always the holder. On a
> direct request the key that signs the RFC 9421 request must still equal the holder
> key the token names. On a purchase a Broker relays, the Broker signs the request,
> so the Exchange checks the holder binding against the key each item's
> `AgentAcceptance` verifies under, and an item without one fails it. A Broker is
> never delegated to. On a query a Broker originated, nothing can pass the holder
> binding, so the Exchange does not honour the delegation and answers as if none were
> present. How an agent proves a holder-of-key entitlement at discovery time through a
> Broker is an open protocol question. See "A Broker signs alone, because it changes
> what the agent signed" and "A delegation on a query a Broker originated is not
> honoured".

Delegation tokens stay opaque on the wire — FORA does not parse or re-encode the
token, and `token_format` only names which verifier to run. But leaving the
*meaning* of a token entirely to each issuer made delegations non-portable: an
Exchange could verify a signature without agreeing on what the contained claims
asserted. We added a small registered claim/fact vocabulary that maps the same
named concepts across both supported formats (JWT registered claims ↔ Biscuit
facts), so a delegation expresses scope, expiry, and spend caps in terms every
FORA verifier understands regardless of token format. Everything in the
vocabulary is optional with one exception: the subject/holder binding is
mandatory. The key that signs the RFC 9421 request MUST equal the holder key
named in the token. That single requirement is what stops a leaked token from
being bearer-usable — possession alone proves nothing, because the thief cannot
produce a request signature under the bound key. The vocabulary is
vendor-extensible through a `vendor:` namespace for issuer-specific facts, while
`fora_`-prefixed names are reserved for future registered claims so a vendor
extension can never collide with one. Constraints are fail-closed by default: an
unrecognized or unverifiable binding constraint denies the request rather than
being skipped, unless the constraint is explicitly marked advisory — the same
binding-by-default posture the licensing restrictions take.

## Biscuit v3; JWT verification deferred

> **Superseded by "JWT (holder-of-key) is the default delegation token; Biscuit
> is optional" below.** This section records the earlier decision (Biscuit v3 as
> the v1 conformance format, JWT verification deferred). It was later reversed:
> JWT holder-of-key is now the default and Biscuit v3 is the optional profile.
> Retained for history; see the later section for the current model.

At the time of this (now-reversed) decision, the default delegation
`token_format` was moved from `biscuit-v2` to `"biscuit-v3"`, tracking the
Biscuit specification's own v3 revision, and Biscuit v3 was the format FORA
implementations were expected to verify at v1. JWT was wire-permitted —
`token_format` accepted it and the claim vocabulary mapped onto JWT registered
claims — but its full verification path (proof-of-possession via `cnf`/DPoP, and
OIDC issuer discovery through to JWKS fetch) was deferred past v1. (This was
later reversed: see the current model below — **JWT holder-of-key is the
default**, and `biscuit-v3` is the optional alternative profile, never the
default.)

## One normative scope-matching algorithm

> **Superseded in part — the SDK helpers now implement the rule.** `ScopesSubset` was
> an exact set check and called itself the attenuation rule; it is now grant
> containment under this algorithm, and `ScopeCovers` / `ScopesCover` expose the rule
> itself in all three SDKs, pinned to a hand-written `scope-match-vectors.json`. Two
> precisions were added while writing the vectors: a terminal `*` needs at least one
> remaining segment to match (`dist:US:*` does not cover `dist:US`), and a `*` in the
> required scope is a literal segment, which is what stops a delegation child from
> widening its parent. See "The delegation chain is one nested token with a fixed
> profile".

> **Superseded in part — what a match decides.** The algorithm stands. The requester
> side it compares is the requester's own statement, which the Exchange does not
> verify, so a match decides which terms are presented, not what an actor may reach,
> unless a verified delegation grants the scopes. See "A requester's scopes are its own
> statement".

Scopes appear in two places — on the requester/delegation side (what an actor may
reach) and on `LicenseTerm.scopes` (what a term covers) — and earlier drafts left
the matching semantics implicit, which invited each implementation to choose its
own prefix or glob rules. v1 fixes one normative algorithm used identically
everywhere. A scope is segment-wise, `":"`-separated. A grant covers a
requirement only if, segment by segment, each granted segment either equals the
required segment or is `"*"`; a terminal `"*"` matches all remaining required
segments. There is no implicit prefix match — `a:b` does not cover `a:b:c` unless
it ends in `*` — and a grant narrower than the requirement never covers it.
Pinning the algorithm protocol-wide means a requester's scopes and a term's
scopes are compared by the same rule, so an actor either provably covers a term
or provably does not, with no venue-specific interpretation in between. The
Biscuit Datalog authorizer is treated as one conformant implementation of this
algorithm, not a separate semantics: it MUST produce identical results to the
normative rule.

## Revenue share stays off-protocol

> **Superseded in part — how the deal's party reaches the term.** It states the
> matching scope in its signed request and need not hold a delegation; a delegation
> counts only where an Exchange requires one before it presents a scoped term. An agent
> that states the scope without being party to the deal is shown the term, and
> reconciling purchases against the deal's parties exposes it. See "A requester's
> scopes are its own statement".

CoMP's `License` carries a `revshare` rate next to `price`, and FORA's
`PricingModel` was reduced to three charging structures (`FREE`, `PER_UNIT`,
`FLAT`), so the conspicuous question is whether FORA should add a
`REVENUE_SHARE` model for parity. It does not, and the asymmetry is intentional.
A `PricingModel` is the structure an Exchange can quote, sign, and compare at
transaction time, each with a concrete `unit_cost`. A revenue share has no such
price: the rate and its reconciliation are an agreement struck off-protocol
between agent and publisher. Modelling it as an enum value would be either a
bare label with no rate (the agent still has to go ask "what share?") or, if a
rate field were added, would pull the commercial terms of that off-protocol
agreement into the signed, cross-exchange-comparable `Pricing` — the very thing
closing `Pricing` this cycle was meant to prevent, since it destroys price
comparability and asks the protocol to carry terms it never enforces.

The arrangement is already expressible with existing primitives, and identically
to a subscription: a `Pricing{model: FREE}` term gated by an agreement scope
(e.g. `revshare:publisher-x`) plus a `ReportingObligation`. The agent that
signed the deal holds a delegation carrying the matching scope, accesses at zero
marginal cost, and reports usage; revenue is settled off-protocol from those
reports. "Pay per crawl or take the revenue-share deal" is then just two
`LicenseTerm`s on one resource, and the agent self-selects. CoMP parity is kept
by mapping rather than duplication: a CoMP `revshare` rate rides through verbatim
in the `fora-comp-v1` ext (`comp.license[].revshare`), full fidelity for
CoMP-aware parties and ignored by everyone else, while FORA core stays
minimal and its signed offers stay price-comparable.

## JWT (holder-of-key) is the default delegation token; Biscuit is optional

> **Superseded in part — how the chain travels and who is trusted.** The chain is
> nested, not listed: each child carries its complete parent in `fora_parent`, and the
> root verifies with a key configured on the subscription record, never a published
> one. See "The delegation chain is one nested token with a fixed profile".
>
> **Biscuit removed pre-v1; superseded by JWT.** This section records the
> transition from Biscuit-default to JWT-default. The optional `biscuit-v3`
> profile it leaves in place was itself dropped before v1 shipped: JWT is now the
> sole delegation `token_format`, and the entitlement *mechanism* (a
> holder-bound capability token on a covered header) is unchanged — only the
> Biscuit format is gone. Read the "still optional" language below as historical.
>
> **Superseded in part — the key that proves possession.** On a direct request the
> agent still proves possession with its RFC 9421 request signature. On a purchase a
> Broker relays, the Broker signs the request, so the holder binding is checked
> against the key each item's `AgentAcceptance` verifies under. The `cnf` chain and
> its offline walk below stand. See "Delegation-claims profile: opaque token, bound
> holder".

The delegation token started as a Biscuit (`token_format` defaulted to
`"biscuit-v3"`), chosen for offline attenuation. Modelling the holder-binding
guarantee end to end surfaced that the property FORA actually depends on — "a
leaked token is not bearer-usable" — is proof-of-possession, not anything
specific to Biscuit: it is the request-signing key matching a key named in the
token, verified offline. A chain of `cnf`-bound JWTs delivers exactly that — the
authority JWT (issuer-signed) names the principal's key in `cnf`; the principal
issues a child JWT naming the agent's key and narrowing scope; the agent proves
possession with its RFC 9421 request signature; the verifier walks the chain
offline under the issuer's key alone (intermediate keys ride in the JOSE header
`jwk`). The chain-linkage invariant (each token signed by the key its parent
named) gives the same theft- and escalation-resistance as Biscuit's block chain.

What Biscuit adds beyond this — in-token Datalog and deep in-place attenuation by
mutually-distrusting intermediaries — FORA does not use: the check set is fixed
(scope coverage, expiry, caps, holder binding) and delegation chains are shallow.
So `token_format` now defaults to `"jwt"`, and JWT is the one delegation
technology a conformant implementation must support. `"biscuit-v3"` stays a
permitted optional profile for deployments that genuinely want deep offline
attenuation. The win is adoption: JWT is ubiquitous, so FORA asks implementers to
take on no genuinely new token technology by default.

## Failure as a typed contract: `ErrorDetail`, not strings

The success side of the protocol was a single validated contract — typed
messages, protovalidate CEL at the boundary — while the failure side was not. The
same failure was named in incompatible ways across implementations: a hand-rolled
Go `Kind` enum in the Exchange (with a seven-mode entitlement family that all
collapsed to `UNAUTHENTICATED` on the wire, distinguishable only by a server-side
tag), a separate `Kind` enum in the Broker, free-text reason strings on the
catalog path, a database denial enum whose values did not match the proto's own
`DenialReason`, and a lowercase token union in the edge worker. A client could
not read a failure as one validated, machine-readable value; the reason for a
failure was expressed differently in Go, TypeScript, and Python, and the error
shapes lived in code rather than in the contract.

We made failure a single contract. The transport carries a coarse canonical code
(gRPC / Connect `Code`) as the error *class*; a typed `ErrorDetail` message,
attached to the transport error's details the same way protovalidate attaches its
violations, carries the precise machine-readable *reason* (a typed enum) plus
structured context. Clients branch on the typed reason, never on a human string.
The per-domain reason enums (`TransactionDenial` reusing `DenialReason`,
`CatalogRejection`, `RegistrationFailure`, `DisputeFailure`,
`DomainVerificationFailure`, `RetrievalAuthFailure`, `UsageReportRejection`) are
the single source of truth that the hand-rolled vocabularies collapse onto: the
database stores the proto reason, the per-service Go error types shrink to mapping
a domain failure to a transport code only, and the edge token union becomes a
generated enum.

We chose closed, typed enums over the open `reason` string of
`google.rpc.ErrorInfo`. Google uses a string because its API surface is enormous
and federated; ours is a handful of RPCs we fully control, and the entire goal is
compile-time conformance across Go, TypeScript, and Python — which a closed enum
delivers and a string would surrender. `ErrorDetail` still carries an
ErrorInfo-compatible `domain` + `metadata` for generic tooling, but the
authoritative reason is the enum. We kept the wrapper (`ErrorDetail` with a
`oneof`) rather than attaching bare detail messages to the transport error,
because one carrier message means uniform client code: there is exactly one type
to look for.

## A failed action is not a success body

> **Superseded in part.** A purchase no longer splits by item count. Every per-item
> denial, a one-item purchase's included, is answered in the body on
> `TransactionResultItem.denial_reason`, and `ErrorDetail.transaction_denial` is
> sent only when the Exchange refuses the whole request and decides no item.

The corollary decision is where a failure lives. The rule is the gRPC / AIP-193
one: a method that could not perform the requested *action* returns a non-OK code
plus an `ErrorDetail`; a *query* that ran successfully returns its answer in the
body, and "no results" is a successful answer, not an error. So discovery keeps
its in-body `OfferGroup.absence_reason` (the query succeeded; there were simply no
offers), and a denied *single* transaction, a rejected usage report, a refused
dispute filing, and a failed domain verification all became transport errors
carrying the typed reason — the in-body `bool accepted` / `verified` flags and
`rejection_reason` / `failure_reason` strings were removed. Batch transactions are
the deliberate exception: a batch is a successful call whose per-item
`TransactionResultItem` may carry a denial reason in-body, exactly like discovery
absence, because the partial results *are* the successful answer. The effect is
that success bodies now carry only the payload-when-it-worked.

## One response envelope; correlation by header

With the failure fields gone, the response messages were standardized. Every RPC
request and response now carries `ver` at field 1 — version belongs on every
message, consistently positioned — and the external-contract messages all carry
`ext` / `ext_critical` so any of them is forward-extensible. This includes the
resource-bearing catalog messages `PushResourcesRequest`/`PushResourcesResponse`:
a publisher pushes protocol-specific extension fields (e.g. CoMP members not
already projected from the licensing data) through `ext`/`ext_critical` so they
surface on the resulting offer. The purely-administrative catalog messages
(`RemoveResources*`, `RefreshCatalog*`) carry `ver` only — they move no resource
payload, so extension slots there would be noise.

Correlation, by contrast, was removed from the proto entirely. Earlier drafts
carried a `request_id` ("originating FORA request id, for traceability") on
several requests and echoed it on responses — but it was dead weight: the
implementations never read or wrote it. Correlation already flows the way
signatures do, over the transport — an `X-Request-ID` header, minted or
propagated by shared middleware in the broker, exchange, and edge, and bound to a
request-scoped logger. By the same reasoning that moved signatures to RFC 9421 (a
value the proxies, edge functions, and tracing systems read without parsing
protobuf belongs on the transport), a correlation id has no place in the message
body. So every `request_id` field was deleted; per-hop and cross-system
correlation ride on `X-Request-ID` — and, when distributed tracing is added, the
W3C Trace Context `traceparent` / `tracestate` headers, which are the ecosystem
standard rather than anything FORA would hand-roll. The proto keeps only the
identifiers that are *acted on* or *persisted*: the settlement and evidence keys
(`transaction_id`, `billing_id`, `report_id`, `dispute_id`) the Exchange assigns
and the reconciliation chain joins on.

## Idempotency is an explicit `idempotency_key`, not an overloaded `id`

Idempotency is the mirror image of correlation, and the contrast is the point. A
correlation id is ephemeral observability and lives in a header; an idempotency
key is persisted, settlement-bound state the server *acts on* — the Exchange
dedupes on it, stores it under a `UNIQUE` constraint, and threads it into the
billing adapter so a replayed request cannot double-charge. By the rule that
governs the whole wire format — what must outlive the HTTP exchange and survive a
dispute stays a typed field — the idempotency key belongs in the message body,
not a header. (This is where FORA diverges from Stripe's header-based key: FORA's
key is part of the signed, persisted, reconciled record, not a transport hint.)

The mutating requests had been carrying this as a generically-named `id` — with
`TransactionRequest.id` the only one a server actually deduped on, and
`UsageReport.id` an unwired intention. We renamed it to `idempotency_key` and made
it required on the state-mutating RPCs (`ExecuteTransaction`, `ReportUsage`,
`DisputeTransaction`), so the contract names the guarantee for what it is: the
server MUST return the original result on replay rather than re-executing. The
request needs no separate own-id, because the durable identity of what it creates
is the Exchange-assigned id in the response (`transaction_id`, `report_id`,
`dispute_id`). Queries take no key — neither `DiscoverResources` nor the Broker's
`Resolve`, which is pure discovery (it returns offers, executes no transaction,
so retrying is naturally safe) — and the naturally-idempotent catalog
upsert/delete and onboarding calls are left out deliberately — a key there would
be ceremony, not a guarantee. The field is
declared in the contract ahead of full enforcement: the Exchange dedupes
`ExecuteTransaction` today, and the remaining RPCs adopt the same check as the
implementation catches up to the contract — the proto leads, the services follow.

## Docs are rendered from the proto descriptor, not hand-written or regex-parsed

The documentation site derives everything it says about the contract from the
**compiler's descriptor**, in one TypeScript pipeline — no hand-typed tables, no
`.proto` text parsing, no reimplemented utilities.

**Why the descriptor.** Protobuf is self-describing: `buf build -o gen/descriptor.binpb`
emits a `FileDescriptorSet` — the schema as data — carrying every message, field,
enum, service, the custom options (`buf.validate` CEL, `(fora.v1.vocab)`), and, with
source info, the comments (`SourceCodeInfo`). It is the same artifact every code
generator consumes, and it is complete and language-neutral. Crucially it is NOT the
generated `gen/ts` runtime (which lacks protovalidate and strips comments) — we read
the descriptor as data via `@bufbuild/protobuf` as a codec, so `gen/ts`'s
incompleteness never enters the docs pipeline.

**The pipeline.**
- `gen/descriptor.binpb` is a committed, drift-gated generated artifact (Amplify reads
  the file; no `buf` at docs-build time).
- One TS module reads it (`@bufbuild/protobuf`) and exposes enums/values with comments
  (path-matched from `SourceCodeInfo`) and the vocab options.
- A remark plugin injects enum/vocab tables as **mdast** and autolinks proto-symbol
  references across prose *and* the generated table cells in a single pass, using
  `github-slugger` (exactly Starlight's heading-id slugger) for anchors.
  `starlight-links-validator` validates the result. Rendering and linking are one
  pipeline, so a symbol named in a proto comment is rendered AND linked automatically.

**Descriptions live in the proto.** An enum value's description is its proto comment —
the single source — rendered to the table. To change a description, edit the proto.

**Superseded approach (removed).** The earlier Go tooling — `cmd/symbolsjson`
(descriptor walk + regex enum-comment parse + a hand-rolled `slugify`) and
`cmd/vocabjson` (emitting a vocab JSON view from `gen/go/vocab`) — was a wrong-tradeoff
detour: it optimized for "Go-only, reuse the vocab Go packages" and so reimplemented a
slugger that already exists (`github-slugger`), parsed a compiled format with regex
instead of reading the descriptor, and rendered tables as opaque Astro components the
autolink pass could not see into. All of it is deleted. `protoc-gen-foravocab` and
`gen/go/vocab` stay — they are a real Go-SDK surface the conformance suite uses
(`pricingunits.IsRegistered`).

## A covered header the peer never receives is not bound

> **Superseded in part.** The fifth covered component is now the signer's own
> `"signature-agent";key="<label>"` member, and it is never empty: a signer refuses
> to sign without an https directory, so only `authorization` is still bound whether
> or not it carries a value. The FORA components are a minimum, and a verifier
> accepts a signature that covers more. `sign-request-vectors.json` no longer has an
> empty `signature_agent` case, and its append case pins what `AppendSignature`
> emits on an unsigned request rather than a forwarding leg, since a Broker signs
> alone. The emit rule below, empty `Authorization` included, still stands.
> See "Signing under the Web Bot Auth profile".

The RFC 9421 covered set is fixed and unconditional: `@method`, `@target-uri`,
`content-digest`, `authorization` and `signature-agent` are bound into the signature base
whether or not they carry a value. Binding the empty ones is deliberate — it stops a later
injection piggy-backing an existing signature.

What that implies about the WIRE took a working system to notice. A verifier rebuilds the
base from the request it received, so it reads the covered names off `signature-input` and
requires each to be present; the Go verifier reads them with `Values` rather than `Get`
precisely so an explicitly-empty header is distinguishable from an absent one, and the Go
signer sets the empty header so it reaches the wire. Both ports bound the same two values
and attached neither. Every signed RPC was refused with `header "authorization" missing
from request`, and fixing only that one surfaced the identical failure on
`signature-agent` — one mechanism with two instances.

The rule is stated now, in one sentence both ports implement: **a signing face emits every
covered header at exactly the value that entered the signature base, empty values
included.** Emitting the signed value rather than defaulting to empty is what makes it safe
to merge over a caller's own headers — the value is already in the base, so restating it
cannot overwrite a real `Authorization` with an empty one.

The durable part is not the dropped header; it is what the gates were measuring. Every
corpus pinned what was **signed** — the base string, the parameters, the resulting
signature — and nothing pinned what was **sent**. All three languages agreed byte-for-byte
on the signature while two of them could not complete a single call, so every parity gate
passed throughout. This is the same shape as the corpus rows that named a file and read
none of its columns: a gate that measures the half of the claim that was never in doubt.

`sign-request-vectors.json` gained an `emitted_headers` column for it — what the signer
puts on a bare request, captured from the oracle and compared by all three as a whole map
rather than key by key. Membership assertions are what let two missing headers ship
invisibly. The corpus already carried both input shapes, including the no-directory signer
with an empty `signature_agent`, so the static-bootstrap instance is pinned by the same
column rather than by a second case someone has to remember, and an append/relay case
extends it to the forwarding leg.

**Then the rule was implemented with the wrong key, and the same blind spot caught it a
second time.** Header names are case-insensitive on the wire; a JavaScript object's keys
are not. The TypeScript signer emitted `Signature-Agent` from the exported constant while
reading incoming headers case-insensitively, so a caller who spelled it `signature-agent`
— which is every Node server, every WHATWG `Headers`, and HTTP/2 by definition — had their
key survive the merge BESIDE the signed one. Two field lines reached the wire under one
covered name; the verifier joins repeated values with `", "` before rebuilding the base, so
a correct signature was refused. The relay flow that worked before the fix stopped working
after it.

Two things follow, and both are about gates rather than headers. **A face that reads one
way and writes another will eventually disagree with itself** — the fix is the lowercase
key plus a merge that drops any incoming name colliding case-insensitively with a signed
one, so the write side agrees with `getHeader`. And **a gate must be able to express the
failure it exists to catch**: `emitted_headers` was a map of single strings built with
`Header.Get`, which cannot represent a duplicate at all, while the verifier it stands in for
reads `Values`. It records a list per name now. Every test in the repo had also passed the
one header spelling that cannot collide, so the whole suite was green over a broken relay —
the same shape as a corpus row that names a file and reads none of its columns.

**The rule binds the verify half too.** Both ports read the covered headers with a
default-to-empty (`headers.get("authorization", "")`), which collapses *absent* into
*empty* and accepts exactly the request Go refuses — the oracle reads them with `Values`
rather than `Get` precisely to tell the two apart. Defaulting there invents a value the
signer may never have bound. All four server-verify faces now refuse an absent covered
header and still accept a present-and-empty one, which is the distinction the empty
header exists to carry.

**Reading a header case-sensitively is the same defect one tier down.** The absent-header
guard first landed on three of the four faces, and it landed as a plain key test
(`"authorization" not in headers`). Both halves of that were wrong in the same way the
emit had been. A header bag whose keys are strings can hold `Authorization` and
`authorization` at once, where the wire has one field name spelled two ways — so the peer
DID send the header, under a spelling the reader never looked for. A guard that misses it
reports absent; a reader that misses it substitutes empty and rebuilds a base that
matches, accepting an unsigned bearer token sitting beside the signed empty one. That is
precisely the injection the covered set exists to prevent, and it was open on every face
before the fold landed.

The fix is a fold **and a join**, never a fold and a pick. Measured on the oracle, a
request carrying `authorization: ""` and `Authorization: Bearer …` resolves to
`", Bearer …"` — `http.Header.Values` returns both and RFC 9421 joins them with `", "`
before the base is rebuilt, so the covered value CHANGES and the signature fails. A port
that folds the case but returns the first match reads back the signer's empty value and
accepts the token next to it: the fold makes the bug harder to see without removing it.
Absent stays a distinct answer from either — zero field lines, not an empty one.

Both properties are pinned by Go-derived corpus rows rather than by prose, and the rows
are signed with EMPTY covered values on purpose. Omit a header whose signer bound a
non-empty value and the request is refused either way — a port that defaults the missing
header to `""` still reconstructs the wrong value, so the case cannot tell *refused
because absent* from *refused because the value differs*, and gates nothing. The first
attempt at these vectors made exactly that mistake and passed with the guard deleted.

**The last read to learn the rule was the oracle's own, and it was the most exposed.**
The entitlement-coverage gate — present-but-uncovered token, refuse — asked `Get`, the
first field line. Everything above applies to it, with one difference that inverts the
usual ranking: the ports need a header bag holding two differently-cased keys, which no
mainstream adapter produces, while Go needs only the header sent twice. That is ordinary
HTTP and no case trick at all. Measured on the oracle: `Add("")` then `Add("STOLEN")`
gives `Get()=""`, the gate never runs, and a capability token no signature committed to
is accepted. The signer half had the same shadow — `coveredFor` resolving the name with
`Get` leaves it UNCOVERED whenever an empty line precedes a real one, binding a value it
never committed to — so both sites moved, not just the gate.

Two lessons worth separating. A presence test is not exempt from how a header is
defined: "does the request carry this name" is answered by all of its field lines, not
by whichever one a map hands back first. And *parity with the oracle* is a rule about
where the answer comes from, not a licence to copy a hole — the port that had already
been fixed was the one diverging, and it was diverging by being right.

A negative vector cannot finish this. It separates a first-match reader from the join,
because both a last-match reader and the join refuse a tampered covered value — so a
port could resolve a covered name to its LAST field line and pass every rejection case
in the corpus. Only a POSITIVE case signed over two field lines, whose covered value
*is* the join, tells them apart: first-match and last-match each reconstruct a different
base and every hop fails. The same shape catches a case-sensitive reader, as a chain
whose bag is spelled the conventional way and which must still verify.

The chain corpus pins one thing more, which only a chain can express: **where** the
missing header is noticed. The oracle finds it while rebuilding a hop's base, which runs
after the hop budget and the structural chain are enforced — so an over-budget chain
still answers `hop_budget` and a reordered one still answers `broken_chain`, even with a
covered header removed. A port that tests for the header before those gates answers
`signature` to all three and silently diverges on two.

## SDK layering: a dial-free trust core, a vetted-client I/O tier

The three SDKs (`sdk/go`, `sdk/ts`, `sdk/python`) are split into a **pure trust
core** and a separate **I/O tier**, and the two obey opposite dependency rules. The
core — the RFC 9421 / 7638 crypto, JCS canonicalization, offer/acceptance verify, and
the transport-neutral `core` composition — imposes nothing beyond the platform
standard library and a small set of VETTED libraries, currently a crypto primitive, a
JCS/canonicalizer, and a JSON Schema engine (the registration-schema face, which is
pure computation over bytes and dials nothing). The list is closed by review rather
than by count: what the tier refuses is a DEPENDENCY THAT DIALS, not a dependency. It
takes no HTTP client and does not dial the network: `sdk/go/helpers`
never constructs an `http.Client`, `sdk/ts/core` imports neither `undici` nor a
framework, and `fora_sdk.core` imports no `httpx`. The I/O tier is where a network fetch
lives, and there the rule inverts: it runs on a
**maintained HTTP client** (Go `net/http`, TS `undici`, Python `httpx`) rather than a
hand-rolled transport, because the client owns the response state machine (status,
redirects, 1xx, decompression) and the SDK should own only the SSRF check it injects
as a connection-level hook.

**The I/O tier is two trees per language, not one.** `sdk/{go,ts,python}/resolvers`
came first and carries the pre-auth fetches — well-known JWKS, WBA directory, `fora.json`
endpoint, offer-key resolution. The client tree — `sdk/go/connect`, `sdk/ts/client`, and
`fora_sdk/client` with `fora_sdk/sync` as its blocking facade — is the second, and it is
IO-bearing for a different reason: it SENDS. Every leg it dials carries a credential, an
RFC 9421 signature or a proof of possession bound to one URL, which is why it refuses
redirects where the resolvers follow them under a cap, and why it splits its transport in
two — a plain one for the operator-configured home Exchange, an address-guarded one for
the legs whose host an offer named. The pure trees (`core`, `src`, the top-level
`fora_sdk` modules) may import neither, and a structural guard in each language enforces
that: `sdk/ts/tests/resolvers-io-leaf.guard.test.ts`,
`sdk/python/tests/test_guards_resolvers_io_leaf.py`.

Worth stating here because this file is where it is stated. Reference-implementation
ADR-020, cited throughout this repo for the L0/L1/L2 layering, lives in the reference
implementation's repository rather than this one (the index in
[`architecture/README.md`](architecture/README.md) links it), so a reader who has only
this checkout has this document and nothing else.

The reasoning is a threat boundary, not an aesthetic one. The host a resolver fetches
is caller-supplied and reached **before** any signature is checked, so the fetch
surface is pre-auth-reachable network I/O — exactly the surface an attacker probes for
SSRF. Keeping every dial in one tier, behind one SSRF-guarded client, means the pure
verification code an edge worker or a broker links can never be tricked into dialing:
there is no client in it to trick. The split is enforced structurally by an **io-leaf
guard** in each SDK that fails the build if a core/pure file names a dialing surface
(`http.Client`, `net.Dial`, an `httpx`/`undici` import), so the maintained-client
dependency cannot leak back down into the trust core.

This is the resolution of an earlier terminology overload. The `core` package was once
described as "L2 CORE [that] must impose NOTHING … NO httpx", while the resolvers tier
— which legitimately *does* use `httpx`/`undici`/`net/http` — was *also* called "L2".
Read literally the two statements contradict; the fix is to name the split by kind
rather than by a single "L2" number: the **trust core** (pure, dependency-minimal, no
dial) and the **I/O resolvers tier** (vetted maintained client, SSRF-guarded) are
distinct tiers with opposite dependency policies, and "no httpx" is a property of the
core alone, never of the whole SDK above L1.

## The publisher's pre-check is the Exchange's check, lifted one tier down

A pushed entry passes two tiers at the Exchange. The wire tier is protovalidate: the
`ResourceEntry` envelope rules and the `LicenseTerm` structural and cross-field rules,
applied to the request exactly as received. The ingest tier runs afterwards, over the
canonicalised terms: restriction tokens are folded and alias-resolved to their
registered form, then a bare `Pricing.unit` or `Quota.metric` that is not a registered
token is rejected, as is a restriction whose permitted and prohibited lists name one
token once folded, while an unregistered restriction token and an `OBLIGATION_KIND_OTHER`
obligation without detail are accepted and reported in `PushResourcesResponse.warnings`.
The first tier was always in the contract. The second lived only inside the reference
Exchange, so a publisher learned what it would say by pushing and reading the refusal.

It moved into the L1 helpers, in all three languages, because it passes the inclusion
test on every count: the rules are protocol-defined (the token registry and, now, its
aliases are authored in the proto and generated into every SDK), each face is a pure
function over one message, and the code has more than one consumer — the Exchange at
ingest, a publisher pre-checking a feed, the reference catalog CLI. What did NOT move is
the Exchange's discovery-side term eligibility (which terms a requester's scopes cover):
that is a question the Exchange answers about a requester, not a check a publisher can
run before sending, and it stays where its state is.

The line between the tiers is where it is for a reason a CEL expression makes plain: a
rule that re-lists a vocabulary drifts from it, so membership cannot be a descriptor
rule. It is still reported to a publisher as a rule id, and those ids take the shape the
descriptor's CEL ids already have — the owning message in snake_case, then the rule
(`pricing.unit.registered`, `restriction.token.registered`). One namespace, and a
conformance guard reads the ids out of the committed corpus and holds them to it: every
id names a contract message, and none equals a CEL id.

The reject-versus-warn split is on the wire — `warnings[]` is a list of strings a
publisher reads — so the messages are pinned byte-for-byte across the three SDKs rather
than merely their shape. That is what lets an Exchange that imports the SDK emit the
same text a publisher's pre-check showed.

Folding is ASCII-only, and only RFC 8259's four whitespace bytes are trimmed. The reason
is the one the recipient-addressing rule records: several non-ASCII code points
lowercase or NFKC-fold INTO ASCII letters — U+212A KELVIN SIGN becomes "k" — so a port
that reached for its platform's Unicode lowercase would turn a homograph into a
registered token. A non-ASCII byte passes through a fold unchanged, a token padded with
a non-breaking space is not trimmed, and the corpus carries those inputs so the three
answers cannot drift on them.

The aliases had been a private Go map inside the Exchange, although the licensing core's
own vocabulary table had always listed them beside the tokens (`train-ai` is AIPREF's
spelling of `ai-train`, `generative-ai` the industry's spelling of `ai-input`), and the
user-type aliases had no record outside the code at all. They are now
`(fora.v1.vocab_enum_alias)` entries on the enum values that carry the tokens, and the
vocabulary plugin emits an alias map and a canonical lookup per axis into every SDK — an
axis without aliases carries an empty map, so every axis has the same face. Codegen
refuses what the lookup could not honour: an alias that is itself a token, a canonical
that is not one, a duplicate, and a spelling that is not already trimmed and lowercase,
since the SDK folds before it looks up and any other spelling could never match. The
generated lookup does no folding of its own; which case an axis folds to is the SDK's
rule, implied by the case its registered tokens are authored in.

The composition order is the Exchange's, and it is not the friendly one. The wire tier
runs over the entry exactly as given; only then is a copy canonicalised for the ingest
tier. So a geography token spelled `" de "` is refused by the wire pattern — whitespace —
before any fold would have rescued it, and the SDK says so rather than quietly folding
first and reporting an entry the Exchange would refuse. Where the Exchange stops at the
first tier that fails, the SDK reports both, so a publisher fixes everything in one
round; that is the one deliberate difference. What the corpus's per-entry list pins is
narrower than "the composition", and the section below on language-local rule ids says
what it does pin, at three different strengths. The two JSON ports walk every message
reachable from an entry explicitly for the cross-field rules, because their composed
schemas attach per message and a top-level parse would never reach `terms[1].pricing`.

The consequence of that order took a while to surface, and it is the reason the tier
boundary is not simply a matter of where a check is cheapest to run. A rule evaluated
before the fold is a rule about SPELLINGS. `restriction.permitted_prohibited_disjoint`
is `this.permitted.all(p, !(p in this.prohibited))` — a string comparison standing in
for a statement about tokens — and the vocabulary it reads has ten aliases and folds
ASCII case on every axis. So a term naming `scrape` under permitted and `crawl` under
prohibited passed the rule, because as written the two lists shared nothing, and the
fold then collapsed both into one token sitting in both lists. The wire tier had
cleared the very violation the ingest tier went on to create.

What made it expensive was where it landed. The stored term rides on offers and an
Exchange validates its own responses, so the refusal arrived at a different party, on
a different RPC, an unbounded time later: discovery of that resource failed with an
internal error, while the push that caused it had been answered as accepted. A check
that runs on the wrong values does not merely miss things; it can certify the thing it
was written to prevent.

The property is now asserted at both tiers, and that is the general rule this records:
a rule that compares two token-valued fields is only correct on canonical values, so
when an axis gains canonicalisation, every rule that reads it must be re-examined —
either the rule moves to the tier that sees canonical values, or canonicalisation moves
ahead of the tier that carries the rule. Here the rule moved, because the fold resolves
aliases out of a generated vocabulary and a CEL expression that re-listed that
vocabulary would drift from it, which is the same reason membership is not a descriptor
rule.

Three details of the second half are deliberate. It has its own id
(`restriction.canonical_disjoint`) rather than reusing the first's, because one name for
two rules is what the ingest-tier id guard exists to prevent, and these two really are
different rules: they read different values and can disagree. It canonicalises what it
compares instead of trusting its caller to have folded first — both callers do fold, but
a rule written to close an ordering gap that opened its own would be the same mistake
one tier down, and the fold is a fixed point, so the cost is a pass over tokens already
canonical. And neither rule suppresses the other: a term that fails both is reported by
both, matching the tier the contract already describes as collecting every violation
rather than stopping at the first. Suppression was considered and rejected on a concrete
ground — the server binding defaults to validation off, so on a mount that never asks
for the wire tier the ingest check is the only one a pushed term meets, and a rule that
stayed silent because "the boundary already caught it" would catch nothing there.

One boundary of that argument is worth stating, because the contract's own sentence
invites the stronger reading. Both disjointness rules are scoped to a single
`Restriction`; what makes one restriction the whole of an axis is
`license_term.one_restriction_per_kind`, which is a wire-tier rule. Split the two lists
across two restrictions of one kind and neither disjointness rule sees a collision. So a
mount without the wire tier gains the second READING of the rule, not the per-axis
property — the property has always been held jointly, and this change does not move it.

## A catalog client is its own constructor

> **Superseded in part.** `PushResourcesRequest.caller_id` is deprecated as never
> needed: the caller is the party that signs the push, and the Exchange checks that
> the verified signer may push for each entry's domain. The constructor reasoning
> below stands.

The usage-report decision recorded above settled a rule that generalises: a client's
constructor takes its shape from where the address comes from. A report goes where a
signed offer says, so the report verb resolves its destination from the message and
takes no configured origin. A publisher pushing a catalog is the other case — it chose
the Exchange — so the origin is configuration and the leg runs on the plain signing
transport, the posture of the agent client's home Exchange rather than of its
offer-derived leg.

What it does not share with the home Exchange is the address itself, or the caller. An
Exchange advertises CatalogService at `WellKnownManifest.catalog_endpoint`, distinct
from the ExchangeService endpoint the agent dials, and the party pushing holds a
contributor key named by `caller_id`, never an agent key. Hanging the three catalog
verbs on the agent client would have carried every agent-only holder — the offer
Verifier, the requester, the delivery fetcher — into a client that uses none of them,
and pointed one of two roles at the wrong address. So the publisher role got a third
constructor, on the Broker's precedent, sharing the plumbing and nothing else. The
catalog messages carry no idempotency key, by the decision recorded under idempotency —
an upsert and a delete are naturally idempotent — and the client mints none; it stamps
`ver` when empty and refuses, before signing, a request that names no bare-domain
recipient, the same verdict a dispute with no `exchange` gets.

That refusal uses the SHAPE predicate, `IsBareDomain`, and not the routing one the
offer-derived legs use. The two are kept apart deliberately and the catalog leg is where
the difference bites: nothing dials this value — the address is configuration — so the
only question worth asking is whether the value is a form the contract admits, which is
the protovalidate pattern the field carries and the same rule the Exchange's own audience
check applies on arrival. The routing predicate is wider by design, because it answers
whether a value is safe to concatenate into a URL: an underscore, a trailing root dot and
a bracketed IPv6 literal are all usable hosts and none of them is a value `exchange` may
hold. Vetting with it signed and sent requests the recipient could only refuse — the
round trip this check exists to save. A port and a single-label host stay accepted, since
both are live in the deployment's own catalog and both are what the wire rule admits.

`catalog_endpoint` had carried no host binding while `endpoint` did. The predicate is the
same one, applied for the same reason: a publisher's push is a signed call to that
address, and a manifest naming an unrelated host would redirect it to a party the
signature never covered. The comment now states the MUST, the conformance guard that
holds `endpoint`'s comment to its clauses reads `catalog_endpoint`'s too, and absence
means the Exchange does not expose the service — a consumer does not fall back to
`endpoint`.

The envelope rules on `ResourceEntry` were checked against production data before their
strictness was chosen. `domain` reuses the shared bare-host rule, which admits a port and
a single-label host, because both are live in the reference deployment's catalog and
because the catalog URI is synthesised by concatenating `domain` and `path`: a value
carrying a scheme or a path would choose the URI rather than name the host. `path` is an
absolute URL path with no query or fragment delimiter and no whitespace or control byte,
for the same reason. `content_hash` is bounded but not format-checked, because a bare hex
digest and a `method:hexdigest` form both travel today and `hash_method` names the
algorithm. `terms` caps at 32, the limit the reference Exchange already enforced privately —
moved into the contract so every implementation refuses the same size. Moving it also
changed WHEN it is refused, and only that: an over-cap entry always refused the whole
submission, because a catalog push is all-or-nothing, so what a wire rule changes is that
the refusal happens at the boundary before any per-entry classification runs — which is
exactly why the rejection reason that named this cap is retired on that path.

One accounting decision belongs here because it is not visible from the code. The
parity allowlist is a shrink-only ratchet over documented divergences, and its only prior
growth was netted by a resolution in the same change. This work adds two rows of classes
the record already carries — a Go factory that folds into a Python constructor, and a
third Go-only Connect handler binding under the existing decision — with nothing left to
net against. The alternatives were to reclassify the ten existing factory-fold rows as
mappings, which re-opens a classification a review had verified, or to add unrelated
Python surface for the arithmetic, which is gaming. The baseline moved 14 to 16 as a
reviewed bump, and the gate now states the one growth it sanctions: a new Go symbol of an
already-recorded divergence class, arriving with that class's reason or anchor. Whether
the factory folds should be mappings at all is a separate question, left open on purpose.

## A bound belongs on the phase whose cost it models, and the catalog relearned it

The list caps on `ResourceEntry` and `LicenseTerm` were added to bound the work one push
can cost. They do not, and the comment that said they did was wrong for a reason worth
recording, because this contract has now met it twice.

protovalidate does not short-circuit. It walks every element it is handed and collects
every violation, and the cardinality rule is reported alongside the others rather than
instead of them. Measured on this contract: an entry carrying 100,000 terms costs 393ms
and allocates 100,001 violation objects — even though `terms` was already capped at 32,
and the cap fires. The list was fully traversed on its way to being refused. A cap of N
does not mean a validator handles at most N; it means a validator that has already handled
however many arrived will say so.

That is the same lesson the registration-schema work recorded above, in the same words: a
bound belongs on the phase whose cost it models, and the caps there bounded the document
rather than the work. So the caps here are kept and re-described for what they genuinely
control — how many terms one entry may carry, how many entries a push can store, and how
many paths a rejection has to name back — and the work is bounded where the work happens,
at the transport, by the maximum request size the recipient will read. The SDK's server
binding sets that cap on every handler and states the cost the default implies: a
full-cardinality push costs ~475ms to validate, and the most expensive conformant shape
that still fits under 4 MiB costs ~1.8s. Bounded, not small; an uncapped handler has no
worst case at all. That shape carries the SHORTEST legal tokens, which is the detail an
earlier figure got backwards: cost tracks the number of elements walked and size tracks
their length, so under a byte cap the expensive shape is the one spending its bytes on
count rather than on length.

Three corrections arrived with the honest measurements, each a way a cost model can read as
tighter than it is. The published figure was ~1.6s, and it described the contract the author
intended rather than the one that shipped: with `Restriction.kind` open a term could carry
sixty-four distinct axes, and the real figure was an order of magnitude higher. A cost model
that assumes a bound the contract does not state is not a measurement of the contract. And
the transport cap bounds the decompressed message without bounding decompression: an
over-cap body is inflated to completion so the error can name its size, which is bounded
only by the RAW read — 4 MiB compressed is 4.32 GB inflated, ~850ms spent on a request that
is refused. A bound on a result is not a bound on the work that produced it, which is the
same lesson one layer further down.

They bound COUNTS and not bytes, which is worth saying plainly because the first
re-description overreached in the other direction. `Obligation.detail`, the `License`
strings and every `ResourceAttestation` member carry no length rule, so there is no
largest conformant entry and no largest conformant push — the transport cap can refuse a
conformant one. That is the intended trade rather than a gap: bytes are the recipient's
budget to set, and a deployment that must accept larger documents raises its own cap.

The third correction is the one that outlived the other two, because it says where the
argument above stops. Closing the axis was itself described as bounding the one-per-kind
rule — a list longer than the axis set must repeat a kind, so `all()` would short-circuit —
and that is wrong for the same reason the caps are: the rule refusing a number does not make
that number EQUAL to another, so each undefined kind stays distinct and the walk runs in
full. Measured: four thousand restrictions cost 17s to refuse, from 20 KB of wire and 56 KB
of proto-JSON.

Which is the limit of "bound the work at the transport". A read cap bounds work that is
LINEAR in bytes, and nothing else. A rule that walks its list against itself is bounded by
neither the cap on the list nor the cap on the request — 56 KB is far under any transport
cap anyone would set — and the only thing that bounds it is a size test inside the rule,
which short-circuits before the walk. The contract has exactly one such rule; it now carries
that test, refuses the same input in 26ms, and a conformance guard holds the test's threshold
equal to the field's own cap, because the rule stays silent above it and a cap raised alone
would leave the lists in between both unchecked and accepted.

Two details of that cap are load-bearing. It covers the RAW body as well as the decoded
message, because the verify face must buffer the whole body to check a signature over the
exact bytes and therefore runs before the caller is known — an unauthenticated caller
reaches only that read. And it is composed inside request-id, so a refusal still carries
the correlation id the reject-path logs are read by.

## An answer that is not the canonical one needs a single author

The cap above answers a body past it with 413, and a hop budget with 429. Both are the
same Connect code — `ResourceExhausted` — and the Connect specification maps that code to
429 for every cause; the function that does it, `connectCodeToHTTP`, is unexported in
connect-go. So 413 is a departure. It is the right one, because the two refusals ask the
caller for different things and only one of them is fixed by sending less, but it is not
the answer a second implementation arrives at. A second implementation reads the
specification and returns 429.

That is what makes this classification different from the ones around it. A consumer can
re-derive an obvious rule and stay level with the SDK by accident. It cannot re-derive a
deliberate departure, and it will not notice when the departure moves. The reference
implementation had already grown its own copy of the mapping — the same predicate over
`*http.MaxBytesError`, the same three-way status split, the same error body — for the one
mount it composes by hand rather than through this binding, so two mounts in one process
answered a refusal from two authorities, agreeing only because both files had been written
to match.

So the split and the error-envelope body are exported and live in one function.
`RejectCode` classifies, `IsBodyTooLarge` is the predicate a caller branches on before it
can answer at all, and `WriteReject` writes the pair. The status stays unexported: nothing
needs it without the body that goes with it, and pairing them is the point.

`WriteReject` takes the Connect code as a parameter rather than deriving it, which is the
one design choice here worth explaining. A gate that is not this one may carry a
resource-limit sentinel this package has never heard of — the reference implementation's
own hop-budget error is a distinct value from the SDK's, and `errors.Is` between the two
is false. A writer that classified for itself would answer that caller's hop-budget
rejection 401 instead of 429, so delegating would be a regression and the copy would stay.
Taking the code lets the caller answer the one case it owns and defer every other to
`RejectCode`, which is the whole difference between a delegation and a fork.

Making the code a parameter opened one hole, closed in the same change: the over-cap arm
now tests the code as well as the error, so a caller that classifies a rejection as
something other than a resource limit cannot be answered 413 over a body that names a
different verdict. On the path that existed before, the guard is always true — `RejectCode`
already returns `ResourceExhausted` for every over-cap error — so nothing on the wire moved.

The same reasoning bounds what the parameter accepts. A rejection writer's input domain is
the seam's verdicts, not the whole Connect code space: `ResourceExhausted` and
`Unauthenticated` are what the gate produces, and both consumers' classifiers return only
those two. A code outside them is refused 401 rather than translated, because translating
means a hand-written copy of connect-go's canonical table — unexported there, and the second
authority this entry is about. The body still reports the code it was given, so a caller
that passes a verdict the writer does not model can see that it did.

The audit face does not follow the transport face all the way. `RejectReason` names the four
outcomes an RFC 9421 gate produces and has no value for a body past the read cap, so
`ClassifyReject` reports that refusal as its default, a signature failure — the misreport the
response side was changed to stop making, still standing on the logging side. Adding a value
is a cross-language change to a mapped symbol whose tokens are stable values a consumer's
dashboards key on, so the two faces are documented as disagreeing on that one input rather
than quietly assumed to agree, and a consumer auditing an over-cap refusal names it itself.

## The wire tier's rule ids are language-local, and the corpus says only what they share

The ingest-tier rule ids share one namespace, as recorded above. The tier ABOVE them does
not, and that is a property of where the ids come from rather than a choice anyone made:
Go reports protovalidate's ids, TypeScript reports Zod's issue codes, Python reports
Pydantic's error types. Three engines, three vocabularies, one behaviour.

So the per-entry corpus compares the three languages at three strengths, one per column,
and the split is not arbitrary — it is exactly what they can agree on. Field-level wire
violations are recorded as a BOOLEAN, because no id survives the crossing; coverage comes
instead from one case per rule, the same bargain the field-level validation corpus already
strikes and pays for the same way. Cross-field violations are recorded as IDS, because
message-level CEL ids are authored in the proto and all three ports emit those exact
strings. Ingest-tier violations are recorded as WHOLE FINDINGS — id, path, token and
message — because that tier is SDK-owned code in all three languages and its strings are
what an Exchange puts in `warnings[]`.

The cross-field column is the one that earns its keep. The two JSON ports cannot compose a
message-level rule the way protovalidate does, so each hand-enumerates the sites reachable
from an entry and walks them, and a hand-written walk fails by silently stopping short.
Before the column existed, deleting three of the five walk sites from the TypeScript port
left its entire suite green: no case isolated a `Restriction`, `Obligation` or nested
`scope_license` rule, so the boolean stayed true either way and a publisher would have been
told an overlapping term was fine. A conformance guard now derives the reachable rule set
from the descriptor and fails until every one of them has a case isolating it, which is
what makes the case list an obligation rather than a sample.

One limit belongs in the record rather than in a comment nobody reads. The corpus is
emitted by the Go oracle, so it can only carry inputs Go can construct and marshal. Legal
proto-JSON that Go never emits — a numeric enum, `null` for a repeated field — is outside
what this corpus can prove about the ports, and the ports do diverge there. That gap is
real, it is not closed here, and closing it needs a different instrument than a
Go-generated corpus.

Two halves of it turned out NOT to need one, and finding that was worth the search. The
null a real Exchange serves is on a singular MESSAGE field, which Go emits perfectly well
— EmitUnpopulated is the codec's own option set — so the entry corpus now carries the same
entries in that spelling beside the compact one, verdict taken from the message either
way. The camelCase refusal is the opposite case and genuinely cannot be vectored: protojson
ACCEPTS both spellings, so the oracle has no refusal to record, and the rule belongs to the
two JSON ports whose schemas strip what they do not recognise. It is held by a mirrored
test in each port instead. What remains outside the corpus is narrower than it looked: a
numeric enum, and a null on a repeated field.

## The license-term faces keep each language's idiom, and the map records only the name

Two of them differ in shape across the three languages, deliberately, and neither
difference belongs in `sdk/parity/symbol-map.json`. That map records whether a FACE exists
in each language; the allowlist beside it is a shrink-only ratchet over SYMBOLS, for a
face one language does not have. A symbol present in all three whose contract differs is
not that, and filing it there would say the opposite of what is true — the map's presence
check deliberately stops asserting an entry that carries an allowlist reason, so recording
these as divergences would have switched off the check that the names still exist. Same
treatment as the client defaults recorded further down, and as `SignAgentBinding`, whose
Go and Python faces take different custody and are mapped as plain counterparts.

**`NormalizeLicenseTerm` and `NormalizeResourceEntry` rewrite in place in Go and return a
copy in the ports.** Go takes a `*forav1.LicenseTerm` and mutates it; the ports take a
proto-JSON object and hand back a new one, leaving the input alone. Each is the idiom of
its language, and the Go shape is load-bearing downstream rather than incidental: the
Exchange normalises the entry it is about to persist, so an in-place face is what lets the
canonical tokens reach the row and the offer projection without a second copy. The corpus
pins the OUTPUT, which is the part that must agree, and both port docstrings state the
contract they keep.

**`ValidateLicenseTerm` returns `([]RuleWarning, error)` in Go and a named `TermVerdict`
in the ports.** A term yields at most one hard violation, and in Go that is an error —
`RuleViolation` implements `error` precisely so the face can return it as one while a
caller still reads the typed fields back through `errors.As`. The ports have no comparable
idiom, so they name the pair. `EntryVerdict` is a struct in all three because an entry
yields MANY violations and a tuple would not carry them.

That leaves `TermVerdict` itself: a public name in two languages and absent from the third.
The surface gate walks Go to the ports and is complete in that direction, so a port-only
symbol is outside what it can see — by construction, not by oversight. Recording it here is
the available answer; making the gate walk both ways is a larger change and its own.

## A contract that describes its checks and not its verdict gets read wrong

`CatalogService`'s comment set out both validation tiers in detail — which rules run at the
boundary, how tokens are folded and aliases resolved, which checks reject and which only
warn — and never said what a rejection costs. Entry, or submission? The contract did not
answer, so readers answered it from the reference implementation, and the reference
implementation's own comments disagreed with each other: one described an over-cap entry as
dropped from a batch whose other entries still upsert, while its caller two files away
refuses everything and says so. Two consecutive readings of that code reached the wrong
answer, and one of them shipped into this repo's prose before it was caught.

The rule is now in the contract, where the question is settled once instead of re-derived:
a push is all-or-nothing at both tiers, and the per-entry detail a refusal carries is
reporting, not partial acceptance. The proto already did this for the other batch path —
`TransactionResponse` states that its per-item denials are partial results of a successful
request — so the pattern is established; catalog was the batch RPC that never used it.

Two things generalise. A message that carries per-item detail says nothing about whether
items are accepted per-item: naming what failed and applying what did not are different
questions, and `PushResourcesResponse.accepted` / `.rejected` and
`CatalogRejection.rejected_paths` are shaped for both answers while the contract permits
only one. And a behaviour stated nowhere in the contract will be inferred from whatever
implementation the reader has at hand — which makes an unstated verdict a defect in the
contract, not a gap in the docs.

## SSRF-guarded fetch: two flags, a corpus-locked transport

> **Superseded in part.** The WBA directory fetch no longer takes its scheme from
> `ALLOW_INSECURE`. A directory named by a signature's covered `Signature-Agent`
> member is fetched over https, because that member must be an https origin, and the
> fetch follows no redirect. The key resolvers' option to fetch an https origin's
> directory in plaintext is gone from all three SDKs. The address guard described
> below stands. See "Signing under the Web Bot Auth profile".
>
> **Superseded.** The two environment flags are removed from all three SDKs; see
> "The SSRF guard has no switch". Nothing below about `SKIP_SSRF` or
> `ALLOW_INSECURE` describes the SDK any more. A caller that needs another policy
> injects its own client.

Every third-party-influenceable fetch across all three SDKs runs through a guarded
client governed by exactly two orthogonal environment flags and nothing else — no
deployment allow-list, no config file, no per-stack policy. `SKIP_SSRF` toggles the
dial-time **address** guard (default off: reserved / non-public addresses are
refused); `ALLOW_INSECURE` toggles the **scheme** guard (default off: https only).
An operator opts out of a guard by setting its flag; the production default is both
guards on.

Most fetches take that policy from the shared factory — `NewGuardedClientFromEnv`
in Go, `guarded_client` in Python, `guardedFetchFromEnv` in TS. The **WBA directory
fetch is the exception, and is deliberately stricter**: its host arrives in an
unauthenticated header and the GET runs *before* the signature is checked, so its
address guard is **not** opt-outable — `SKIP_SSRF` does not reach it. It honours
`ALLOW_INSECURE` for the scheme like everything else. A caller injecting its own
client into the resolver replaces that transport entirely and owns both policies
from then on, which is how the SDK's own tests reach loopback origins.

That asymmetry was not the original state, and the gap ran the other way. The
directory client was written before the scheme guard existed, and the change that
introduced the guard shared the address classifier with this resolver while leaving
the scheme policy behind — so for a period this section described a posture the most
exposed fetch in the SDK did not have. The lesson generalises: a guard introduced
after its callers has to be walked back through them, and a sentence beginning
"every fetch" is the easiest kind of claim to leave standing once it stops being
true.

The transport policy is fixed and identical in all three languages: redirect depth is
capped at **5** hops, well-known/JWKS response bodies are capped at **1 MiB**, and a
host resolving to multiple addresses **fails closed if any** resolved address is
reserved (never "the first address looked fine"). Python additionally imposes an
overall wall-clock deadline on one guarded GET, because `httpx`'s timeout is per-phase
and a hostile `getaddrinfo` could otherwise stall past every per-phase budget. The two
parts of the guard that are expressible as data — reserved-address classification and
the deny-by-default scheme allowlist — are **corpus-locked** to shared vectors
(`sdk/go/resolvers/testdata/ssrf-address-vectors.json`, `ssrf-scheme-vectors.json`,
`ssrf-hostset-vectors.json`, `ssrf-redirect-vectors.json`) that all three SDKs replay;
the residual wiring (that the guard is actually applied on each redirect hop and that a
non-2xx surfaces as a status rather than a crash) is covered behaviorally per language.

## Which transport a resolver defaults to is decided by its URL's provenance

> **Superseded in part.** The `SKIP_SSRF` / `ALLOW_INSECURE` opt-out this section names
> is removed from all three SDKs; see "The SSRF guard has no switch".
>
> **Superseded in part — the fixed address is dialled plain, and nothing else is.** The
> well-known key resolver's default client dials the host and port of the URL its
> operator configured with no address guard, over https alone. A redirect to another
> host or port, which the server chose, is dialled through the guard. See "The SDKs
> offer no way to relax a check".

The rule behind the sentence above, stated because the ports mirrored the options struct
that carries it without carrying the rule itself.

A resolver's nil-default follows where its URL COMES FROM, not what it fetches. A FIXED,
operator-chosen address — the well-known JWKS — defaults to the plain client: the
operator rather than an attacker chose it, and an on-prem directory may legitimately be
private, so guarding it would refuse a deployment its own operator configured. A
REQUEST-DERIVED host — the WBA directory named in a `Signature-Agent` header, an Exchange
domain read off an offer, the Exchange domain on a `RegisterRequest` — defaults to the
guarded one, because the party choosing the address is not the party running the process.
Go states this in `WellKnownOptions.HTTP`'s own comment, one field above both
constructors that read it.

What went wrong is instructive, and it is the same shape as the WBA scheme gap recorded
above. The ports copied the options struct, the two faces and the field names, and took
the plain default for all of them — then explained it in a docstring as *matching the Go
oracle, which guards only its WBA client*, which had stopped being true when Go's endpoint
resolver was guarded. A wrong sentence in a docstring is load-bearing in a way a wrong
sentence in prose is not: it is the thing the next port reads. The registration-requirements
reader inherited both the default and the sentence, and it was the first component either
port's CLIENT builds on its own — the endpoint resolver has no default there at all, so
until then an application always chose that transport itself.

Two consequences worth keeping. A guarded default has to be built ONCE per holder, because
in every language the guarded factory constructs a dispatcher or a connection pool; a
`?? guardedFetchFromEnv()` written at a call site trades an unguarded dial for a leaked
pool per call. And the escape stays what it always was: inject a transport, or set
`SKIP_SSRF` / `ALLOW_INSECURE`. Neither of those is a reason to default to the plain client
— they are the reason defaulting to the guarded one costs nothing.

The rule now holds in all three languages, so it is pinned as a shared corpus,
`sdk/go/resolvers/testdata/resolver-default-vectors.json`, rather than as three
hand-written tables that could drift apart with every suite passing. Every face that dials
a host is a row. The Go emitter drives each face's default transport against a loopback
listener that counts connections, over http and over https, IP literals for private and
link-local targets, and plaintext http, and records what Go did. Each row carries the scheme
and host it dials, so the ports keep no copy of either. Both ports replay every row through
their public constructors and readers, with nothing in the SDK replaced, and compare the
row's outcome, `accepted` or `refused:<token>`, with the token of the face's refusal, so a
face refused for another reason fails its row. There
is no row for a public address, which a guarded and a plain default both reach, and none for
a redirect into a reserved address, whose first hop would need a local listener the guard
lets through; so the corpus shows no guarded face reaching anything, and its refusal rows are
the contract.

The offer-directory fetch is the one face whose refusal the ports cannot read. They contain
its failures as "no directory" where Go returns the error, so its row records Go's
`refused:address_refused`, and the ports observe that no connection was made and nothing
was raised; ADR-002 rule 4 states the rule. A control row runs the same input through an
injected plain client and records `accepted`, so a check that rejects the input before any
dial cannot pass for the guard.

## Active-key selection: deterministic, non-normative, unbounded by default

The WBA directory can carry several simultaneously window-active signing keys during an
overlap rotation, and the protocol defines no "current" key among them. The SDK offers
a document-order selector (`ActiveEd25519Key` and its `…WithExpiry` / `…Screened`
variants) that returns the **first window-active key in document order** — a purely
deterministic tie-break, explicitly **not** a claim about which key is canonical.
Callers must not read normative meaning into the choice. Three conventions are
deliberate and shared byte-for-byte across the SDKs: the scan is **unbounded by
default** (a silent cap would make a valid key at a high document position permanently
unselectable *and* indistinguishable from "no active key" — a directory-padding
footgun — so a bound is opt-in via `MaxScan`, and an exhausted explicit bound is
**logged**); the `kty`/`crv` match ("OKP" / "Ed25519") is **case-insensitive** even
though RFC 7517/8037 specify exact case, so a case-varying directory resolves the same
key everywhere; and the bare selector screens *only* validity windows, so a
verification-path caller must use the revocation-aware `…Screened` form (or screen the
selected thumbprint themselves) — an emergency-revoked but still window-active key
would otherwise be selected.

## `ErrorDetail` is decoded cross-language, not just emitted

The typed `ErrorDetail` failure contract (see "Failure as a typed contract" above) is
now **read** in every SDK, not only produced by the Go server. The Go server binding
attaches a typed detail to a Connect error (`AttachErrorDetail` / `AttachDetail`), and
Python and TS ship symmetric **decoders** (`parse_error_detail` / `error_detail_from`;
`parseErrorDetail` / `errorDetailFrom`) so a TS or Python client branches on the typed
reason enum a Go exchange emitted, never on a human string. Emit and decode are pinned
to one shared oracle corpus (`error-detail-vectors.json`) replayed by all three
languages, so the typed-failure contract is verified end-to-end across the language
boundary rather than trusted to match by inspection. The details a client SYNTHESIZES —
where no peer wrote the values and all three have to author the same ones — are pinned
separately and for a different reason; see "Details the SDK writes itself are pinned".

## Discovery answers are grouped per URI, not flattened

> **Superseded in part.** `OFFER_ABSENCE_REASON_SCOPE_INSUFFICIENT` is deprecated
> and never sent: a requester never learns about a resource outside its scopes, so a
> scope shortfall reads as a group with no offers and no reason. The grouping
> argument below stands.

A discovery call is per-URI: an agent asks about several resources at once, and both
`DiscoverResources` and the Broker's `Resolve` answer with one `OfferGroup` per
requested URI, each either carrying offers or carrying a typed `OfferAbsenceReason`
explaining why it carries none. The SDK returns that shape rather than a flat list,
with the fail-closed `{verified, rejected}` split preserved **inside** each group and
produced by the one `Verifier` — never a second verification path.

Flattening loses two things, and the second is unrecoverable. It drops the
attribution — which offer answers which URI — and it erases a REFUSED URI entirely,
because an empty group has no offer to carry its identity back. That matters because
the absence vocabulary is a set of different actions: `NOT_IN_CATALOG` means give up,
`SCOPE_INSUFFICIENT` means acquire an entitlement and retry, `CONTENT_BLOCKED` means
never retry. Flattened, all three read as "found nothing", which is the trial-and-error
the field exists to prevent.

Two consequences worth stating. The absence reasons are carried as POINTERS, because a
responder may legitimately withhold a reason where the existence of a resource must
itself stay hidden — so "absent" and "unspecified" have to stay distinguishable, and a
generated getter collapses them. And `ResourceResponse` carries a grouped list *and* a
flat one, with the flat one a single-URI convenience mirror; the two are read as
alternatives, never concatenated, because a responder that populates both would
otherwise have every offer counted twice.

## A signed leg refuses redirects; the guarded fetch follows them

> **Superseded in part.** Key directories are no longer among the documents this
> client follows redirects for. A key directory answers `200` itself and is never
> fetched through a redirect, as the Web Bot Auth profile requires; a
> `/.well-known/fora.json` manifest and a revocation list may still follow up to five.
> The refusal on signed legs below stands.

The SSRF-guarded HTTP client follows up to five redirects, re-pinning the address and
re-vetting the scheme at each hop. That is correct for what it was built for: fetching
public well-known documents and key directories, where there is nothing to leak.

It is wrong for any request carrying a credential. A usage report, a dispute and a
delivery fetch all take only the guarded `.Transport` and install their own refusal.
For the RPC legs, following a redirect would re-sign the caller's request for a target
the peer chose — after the endpoint check had already passed, which is precisely the
window that check exists to close. For the delivery fetch it is worse: the proof of
possession covers `@target-uri`, so replaying it at a new location fails the edge's own
check, and re-signing per hop would hand a fresh proof of possession of the agent's key
to whatever host the first hop named. Redirect support on those legs would need per-hop
re-signing plus host anchoring, and is deliberately not attempted.

The transport error is rebuilt before it surfaces, because the HTTP client wraps every
failure in a value carrying the full URL it was dialing — query included. On a refused
redirect that is a credential belonging to a URL the *first hop* chose, so the wrapper
leaks even when the SDK's own message is already redacted.

## A usage report's destination comes off the message, not from configuration

A usage report must reach the Exchange that ISSUED the offer, and that Exchange's
address is read from its own `/.well-known/fora.json` — never from configuration. A
signature covers the `exchange` DOMAIN; it says nothing about where that domain's
endpoint lives or where its DNS points.

The SDK takes the domain off `UsageReport.exchange` rather than as an argument, and
offers no option to supply an endpoint. Leaving no configuration slot for it is what
makes the rule structural instead of a convention someone can quietly reverse: there is
no parameter a configured origin could be passed as. (`Dispute` is the exception, and
only because `DisputeRequest` carries no `exchange` field to read — it takes the domain
as an argument and runs the identical checks.)

The destination is resolved from that host's own manifest, cached per host, and **six
checks** stand between the caller's message and the wire, in this order.

1. **It is a plain hostname.** The value is concatenated into a URL, so a smuggled path or
   query would choose what gets fetched.
2. **The advertised endpoint is that host or a subdomain of it.** The manifest is only as
   trustworthy as the host serving it, and a dial-time address guard has no objection to an
   unrelated PUBLIC host.
3. **The same rule again, on whatever the endpoint resolver handed back.** That resolver is
   an injectable seam, and this tier cannot make a SIGNED call conditional on a stranger's
   implementation having remembered the rule. The same predicate both times, deliberately.
4. **The scheme is one this SDK will dial.** Above the dial rather than inside it, so no
   injected transport can remove it and no signature rides plaintext.
5. **The dial goes through the address guard**, applied to the report itself and not only
   to the manifest fetch.
6. **A redirect is refused, never followed.** The per-origin client pool that
follows is bounded and evicts least-recently-used, because which Exchanges appear is
driven by incoming offers — an open-ended, caller-influenced key space.

## The account verbs route like a report, not like a discovery

`Register` and `GetAccountStatus` are the agent client's, not a fourth constructor's, and
they read their destination off the message rather than from the base URL. Both halves of
that follow one rule already recorded above: a client's constructor takes its shape from
where the address comes from.

The party is the same. An agent registering holds the same key it discovers and buys with
— the protocol carries one agent identity — so there is no second signer and no second
address to hang a constructor on. What differs from discovery is *which* Exchange: an
account is per-Exchange, and which Exchange is the agent's choice PER CALL rather than the
operator's at start-up. A registration target routinely arrives at runtime, because a
denial names where to register precisely so an agent can converge unattended. A client
that could only register where it was configured could not follow that.

So both verbs take the usage report's shape: `exchange` off the request, the endpoint
resolved from that Exchange's own manifest, the guarded leg, and no parameter a configured
origin could be passed as. An earlier design document said the opposite — that these two
calls use the configured address because an account's address is known in advance — and it
was written before accounts were per-Exchange. The contract disagrees with it in as many
words: `RegisterRequest.exchange` says the caller reaches this endpoint by resolving a
fetched manifest.

Two details the routing tier does not supply, and this leg therefore does itself. The
contract's SHAPE rule runs on the recipient as well as the routing tier's dialability
question: the two are deliberately different predicates, and nothing upstream of the client
has applied the first, so a value the wire would refuse is declined here rather than
carried to an Exchange that can only refuse it. And neither verb takes call options,
because neither message carries an idempotency key — registering again returns the same
account handle, so a key would be ceremony rather than a guarantee.

## A digest that may not be cached needs a reader that cannot cache

Submitting a registration states which terms the operator accepted, and the contract
requires the value to come from a FRESHLY fetched manifest: a cached endpoint is fine, a
cached digest is not, because a client cannot detect staleness locally and a warm cache
would make it echo a value the Exchange has already stopped accepting and retry the same
refusal until the cache expired.

The SDK had one manifest path, and it is built out of exactly the mechanism that value may
not touch — a per-host cache with a TTL, single-flight coalescing on top, and no bypass.
Adding a member to the document it decodes would have satisfied the rule's letter at the
one point it fails in practice: the first caller to reuse the SDK's own manifest path would
be handed a digest minutes old with nothing in the API to warn them. So the requirements
read is a separate face that holds no document cache. Leaving no cache slot to reuse is
what makes the rule structural rather than a convention callers remember — the same
argument the report leg makes about configuration.

Reading the published `data_schema` out of the same fresh bytes then costs nothing extra
and removes a failure mode of its own: a stale local schema cannot refuse a payload the
Exchange would have taken, because there is no stale local schema. Not even the compiled
validator is held. Memoising it is a cache, which this tier does not do by default, and the
useful key for one — the digest of the served bytes — is a property of a deployment's
threat model rather than of the protocol.

Two things the ports had to build that Go got for free, both from the same sentence: the
caps are defined over the bytes AS SERVED. Neither JavaScript nor Python has a raw-message
slice, and re-serialising the parsed member measures a document nobody sent — a schema
padded past the cap on the wire that minifies under it would then be refused by an Exchange
and accepted by a client, which is the two-privately-chosen-limits failure those numbers
exist to prevent. Both ports slice the member out of the served body by extent instead.

The pre-check refuses a payload a USABLE schema rejects, and refuses nothing otherwise. A
schema this SDK will not compile is skipped, because the contract says so and gives the
reason: refusing locally and declining to send would turn a rule about reading a third
party's document into a denial of service against the client's own user. Absent schema and
unusable schema are therefore one branch, not two.

## A seam that invites a stricter reader needs a word for that reader's refusals

The requirements read is an injectable seam, offered deliberately: an application that
wants an allow overlay, or a compiled-schema cache this tier will not hold, supplies its
own reader. What the seam did not offer was a way for that reader to say a refusal was
final. It classified on the three sentinels the SDK's own reader raises and read
everything else as a transport failure — so a reader stricter than the SDK's, which is
the only kind anyone writes their own for, had its permanent refusals reported as
transient and retried against a third party's origin indefinitely.

The first external implementation of the seam found it. That reader validates the whole
manifest — the document must be JSON, must satisfy the manifest's own schema, must carry
a version it recognises, must pass the protocol's field rules — and every one of those
refusals is a property of the bytes that were served. None of them is in the SDK's three,
so all of them arrived as "try again", forever.

This is the shape recorded twice already in this file: a classification that changes with
the resolver is not a classification, and a verdict the contract does not state gets
inferred from whatever implementation the reader has at hand. `ErrManifestUnusable` states
it. The document arrived, this reader cannot use it, and the next fetch returns the same
bytes.

**The SDK's own reader raises it for exactly one thing, and its two other
disappointments stay deliberate non-errors.** An optional member carrying a type the
contract does not admit reads as ABSENT, because the projection is shared with the
endpoint and key faces and one off-spec member must not fail a document those two would
have read fine. A document that does not decode at all is a transport failure, because a
proxy serving an error page under a 200 may well not be serving one on the next attempt,
and the leg that shares this classification carries usage reports, where a
wrongly-permanent refusal loses money. Both stay.

What the reader does answer with it is a document version it cannot classify. That was
not true when this section was first written — the version gate lived only on the
endpoint face, and this reader was described as never reaching the sentinel at all. The
correction is recorded under "The manifest version is a question about the document, not
about the endpoint" below; the shape of the argument here is unchanged by it. A version
refusal is not a disappointment about one optional member, which is what the two
tolerated cases are. It is the whole document being unreadable for what a registration
owes, which is the sentence this sentinel already carried.

The sentinel therefore has two callers rather than one, and that costs nothing: it still
exists for the reader the SDK did not write, and a reader stricter than this one reaches
for the same word.

**The endpoint seam's sentinels were not reused, and no sentinel was shared between the
two seams.** Their vocabularies are disjoint on purpose: one answers "can this endpoint be
dialled", the other "can this document be read for what a registration owes", and the
verdicts of each are properties of its own question. The single sentinel both seams honour
is the invalid-host refusal, and only because it is the L1 host predicate both
implementations run rather than a verdict either of them reaches. Widening the
requirements seam to the endpoint seam's version refusal would have been the first
crossing, and it would have said a manifest version is an endpoint concern wherever it is
read — a reader that refuses one has a verdict of its own shape to wrap.

That last clause is now load-bearing rather than hypothetical. The SDK's own requirements
reader refuses a version, and it wraps `ErrManifestUnusable` to say so: the same
condition, answered in each seam's own vocabulary, rather than one sentinel travelling
between them. Each language asserts the endpoint sentinel stays unreachable from the
requirements seam, because the crossing is one letter wide — wrapping the inner error
instead of formatting it — and nothing else would notice.

**One cost, named because it is real and recurring.** A sentinel set is an allowlist, and
an implementation that does not know a member exists gets its answer misread — which has
now happened four times on this seam and its sibling. The alternative shape already ships
one tier over: the content fetch returns a classified error whose finality the caller
reads off a field, so an implementation declares its verdict instead of guessing which
sentinel to wrap. Moving these two seams to that shape is the change that would close this
rather than document it.

## The manifest version is a question about the document, not about the endpoint

The `/.well-known/fora.json` version rule is stated for consumers, not for one face: read
`ver` before any other member, accept a recognised major whatever the minor, refuse an
unrecognised major, a malformed value, and an absent one. The reason is the document's
position rather than any particular use of it — it sits at a fixed, unversioned path and
is read before any signature is checked, so a layout the reader cannot classify has not
earned the right to be acted on.

Three SDK faces read that document. Two of them read the manifest projection, and only one
of those applied the rule. The registration-requirements reader went straight to
`terms_digest` and the published `data_schema`, and the digest it returned is copied onto
`RegisterRequest.terms_digest`, where the request signature covers it. So an unclassifiable
layout could not supply an endpoint but could supply a value a signature then vouched for,
which is the same objection one clause down.

It was not a decision, and the tree recorded the gap in three places without anyone reading
them together: the field comment said the endpoint resolvers apply the rule, the shared
projection's own comment said the gate "is the endpoint face's alone" while a third face
decoded through it, and the sentinel doc for the requirements seam listed "or refuses a
version" as something only a stricter reader would ever do.

**The gate is applied per FACE, not inside the shared fetch.** All three faces go through
one fetch-and-decode, and putting the rule there would have been the shorter change. The
key face reads a plain JWK Set, which carries no manifest version and never will, so a
shared gate would refuse it for lacking a member its shape does not have. Two callers
stating the rule is the honest arrangement here; the corpus underneath them is what keeps
the two statements from drifting, because the verdict function is one pure rule pinned in
all three languages.

**A second divergence closed itself.** The two ports had guarded for "the body is not a
JSON object" and answered a transport failure, where Go's struct decode swallowed a bare
`null` and reached "this is not an Exchange". So the same bytes were a final refusal in
one language and an endless retry in the other two — against a third party's origin, which
is the outcome all three doc-blocks on that file warn about. Reading the version first
removes the guard along with the disagreement: a body with no version is a body with no
version, whatever else it is, and that is one answer in three languages. It also leaves
each port's reader shaped like its own endpoint sibling, which is where the ordering came
from in the first place.

**The refusal wears the requirements seam's word.** See the section above for why the two
seams' vocabularies stay disjoint. The practical consequence is one letter: the inner
error is FORMATTED into the message rather than wrapped, so the endpoint seam's sentinel
does not become reachable through this one, and each language pins that with a test. A
caller classifying against the endpoint contract would otherwise read a registration
verdict through it — which is exactly the confusion the first external implementation of
this seam is living with today, in the other direction.

## The peer's token is ours to trust; the peer's sentence is only ours to carry

> **Superseded in part.** The hazard in the last paragraph no longer arises. Every
> signature a signing transport makes carries a fresh 64-byte nonce, so two
> identical calls inside one second sign different bytes, and a peer screening
> replays on (key id, signature) accepts both. `MonotonicWindow` now signs at the
> clock's current time and is deprecated in all three SDKs, so no window drifts. See
> "Signing under the Web Bot Auth profile".

A caller reading why a call failed had the failure class and the peer's refusal token, both
machine-readable, and no way to reach the peer's own sentence except by parsing it back out
of a rendered error. That is a thing a layer will get wrong, and the platform's MCP adapter
had grown parallel extraction arms over three error shapes to avoid doing it.

So the client's failure carries the sentence as a value, beside the token rather than in
it. `Reason` is the peer's machine token; putting prose there was a mistake this SDK made
once and reverted, and the same mistake in the other direction would be no better.

What it holds is the TYPED reason's developer message and nothing else. It is not filled
from a detail this SDK BUILT ITSELF either — the content leg's sentence around an edge's
token, or the registration pre-check's around schema failures. Those carry a typed reason,
so the rule below about untyped answers would not have stopped them; what stops them is
that the words are ours, and a field that exists so a layer can attribute prose to a remote
party cannot sometimes hold our own. An answer that did
not come from a FORA service — a draining load balancer, a proxy's own page — carries no
message of its own, and the text a transport synthesizes for one is that transport's:
connect-go writes a status line where a fetch-based client writes nothing. Filling the
field from that would make its value a property of the language rather than of the answer,
which is the drift a shared corpus exists to catch and could not have caught here, because
each language would have been faithfully reporting its own transport. The synthesized text
stays reachable through the cause, where it reads as what it is.

It is unbounded, and that is a choice rather than an oversight. The contract calls the
field it comes from an easy existence oracle and places the no-secrets duty on the server,
so truncating it is a decision that belongs to whoever displays it, where the audience is
known — the same reason the typed detail's message has never been bounded here either.

One hazard is documented rather than fixed on this path. `GetAccountStatusRequest` carries
no varying field, so two calls to one Exchange inside a second sign identical bytes and a
peer screening replays on (key id, signature) refuses the second. The remedy is a monotonic
freshness window, which every language ships — but a window is ONE INSTANCE PER CLIENT
rather than one per call, since the running maximum is the whole mechanism, so the choice
belongs to whoever builds the client and no verb makes it for them. Bounding that window's
drift is a separate change: today it compounds without a ceiling, which is its own defect
and has its own answer.

## Four client defaults where the ports differ from Go on purpose

> **Superseded in part.** The `SKIP_SSRF` / `ALLOW_INSECURE` opt-out this section names
> is removed from all three SDKs; see "The SSRF guard has no switch".

> **Superseded in part.** The signature-window difference is gone: Python's default
> is now five minutes, as Go's and TypeScript's are, and every signer refuses a
> window longer than five minutes. The other three differences below still stand.
> See "Signing under the Web Bot Auth profile".

Go is the oracle and the ports mirror it, so a difference that survives review has to be
written down or it reads as drift. Four survive, and none is an API-surface divergence —
all are behaviour, so they live here rather than in `sdk/parity/symbol-map.json`, whose
allowlist is a shrink-only ratchet over SYMBOLS.

**Outbound request validation defaults ON in TypeScript and Python, and OFF in Go.** These
two SDKs are the ones handed to external partners; Go is what our own services run. A
missing recipient or idempotency key caught before anything is signed is worth more to a
partner than a matching default, and it costs nothing in safety — the Exchange enforces the
same rules whatever the client says, and the answer coming back is validated either way.
Worth knowing what "strict" buys, because it is not what it buys in Go: the generated
schema carries FIELD-level rules only, while the cross-field CEL rules stay
server-authoritative. The two checks share a name and not a scope.

**How much of the guard a caller may replace differs, and the scheme gate is the part
none of them may.** Go is strictest: `WithGuardedBaseTransport` takes what sits UNDER the
guard, and `NewGuardedTransport` says outright that the guard is not a default a caller may
replace — the only way out is the deployment-level `SKIP_SSRF` / `ALLOW_INSECURE` opt-out.
Both ports are more permissive: an injected `UnarySend` in TypeScript, or an injected
`httpx` client in Python, replaces the dial and takes the ADDRESS PIN with it. That is
deliberate — a caller who replaced the transport replaced it, and both languages need an
injectable dial far more than Go does, whose `httptest` seam is a `*http.Transport` — but it
is a real difference and it is why the scheme gate does not live in the dial. It sits above
it, in `unaryCall` and in the content leg's own pre-flight, so no injected send reaches a
plaintext endpoint carrying a signature. A signature over plaintext is not a latitude any
of the three offers. The difference in latitude is gone: Go now takes a caller's transport
in place of the guard on those legs too (`connect.WithPeerTransport`,
`resolvers.ContentFetchOptions.Transport`), under the https check, as "The SSRF guard has
no switch" records.

**The two JSON clients bound how deep an answer may nest; Go does not.** A response body
is refused past 32 nested containers in TypeScript and Python — the number the SDKs
already use for a stranger's JSON in `AccountRegistration.data_schema`, so one value
covers how deep any document these SDKs did not write may be. Go's client inherits
protojson's own limit, which is around ten thousand, and is left alone.

The ports need a bound at all because their parsers descend into a document and answer for
a deep one in a way that is not a verdict: Python's raises `RecursionError`, which is
neither what a malformed document raises nor a failure the package says it raises, and how
much nesting it survives is a property of the interpreter release rather than a decision.
The lesson recorded above under the registration schema applies directly — a bound that
comes from a runtime's remaining stack is not a bound. TypeScript's parser does not
overflow, and takes the same number anyway: two clients answering differently about one
body is the state that produces the bugs, and which of them a caller happens to be holding
is not something a peer can know.

What it costs, stated plainly because the cost is real: `ext` is a
`google.protobuf.Struct` and nothing in the contract bounds its nesting, so an Exchange may
serve a conformant answer deeper than this. The Go client reads it and the other two refuse
it. Both readers of one wire is the shape this file exists to record, and moving the number
into the contract — which would make it one rule for every implementation rather than two —
is the change that would close it rather than document it.

**The default signature validity window is five minutes in Go and TypeScript, and ten in
Python.** It has been that way since the ports were written and was recorded nowhere,
which is how it reads as drift rather than as a decision. It is a genuine difference and
not a rounding: a deployment that cares about the number sets it explicitly, and every
client now names the knob at the same tier so it can — `WithSignWindow` in Go,
`signWindow` in TypeScript, `ClientConfig.sign_window` in Python. What it costs, stated
plainly: a peer enforcing a maximum signature lifetime may accept one client's default
and refuse another's, and the two would then disagree about a request neither client
built wrongly. Moving the number into the contract is the change that would close it
rather than document it.

**The client's transport splits in two, and which leg is guarded is the same in all
three.** A plain transport carries the configured home Exchange and the Broker — an
operator that points the SDK at a private origin chose that address — and an
address-guarded one carries the offer-derived legs and the delivery fetch, whose hosts
another party named. Python briefly guarded everything, which looked safer and was not: it
refused a home Exchange the other two reach, and a caller injecting a client to get that
back disarmed the guard on the leg that needed it. An injected client now carries both
legs, because a caller who replaced the transport replaced it.

## Host anchoring compares host and port, but not scheme

A value a remote document supplies — an Exchange's advertised endpoint, a WBA
directory's revocation URL — is checked against the host that served that document
before anything signed is sent to it: it may name itself or one of its own
subdomains, and nothing else. The match is on a full dot-delimited label boundary,
so `evil-a.com` is not a subdomain of `a.com`; a bare suffix comparison gets that
wrong, and it is the mistake an attacker registers a domain to exploit.

The rule is now normative and stated where an implementer will find it: the
`WellKnownManifest.endpoint` proto comment, and the manifest page on the docs site.
It was not always — for most of this work it lived only in one client's code,
inherited from a port rather than decided, which is why an Exchange advertising a
separate domain could be conformant and then stop being so. Enforcement sits in
the shared endpoint resolver, so every consumer of that resolver inherits it. The
revocation URL's half of the rule was written down later, on the
`WBAFile.revocation_url` comment and the authentication page; the section on where a
revocation list sits says why.

The anchor is the host that SERVED the manifest, not the `domain` member inside
it. That member is self-asserted, so anchoring to it would let a hostile manifest
name whatever endpoint it liked and validate itself. For a conformant Exchange the
two agree, which is exactly why the distinction only shows against a document
worth refusing.

All three SDKs enforce it now, and closing that gap is where the rule stopped
being a Go behaviour and became a contract. For a while one SDK enforced it while
Python and TypeScript shipped endpoint resolvers that did not, and the predicate
they would have needed did not exist in either — only private near-namesakes in
their WBA modules, neither of them a counterpart. TypeScript's compared
`URL.host`; Python's compared `netloc`, which keeps an explicit `:443` verbatim
and carries any userinfo along with it. The predicate is exported in all three
languages today, the private copies collapsed into it, and the rule is
corpus-locked rather than written down three times.

Neither near-namesake could simply be promoted, and the reason generalises past
this rule: **a platform URL parser answers a question adjacent to the one being
asked.** WHATWG's `URL` folds a scheme's default port away at PARSE time, which is
earlier than this rule decides which scheme is even in play, so a TypeScript port
built on it reports `x:443` and `http://x:80` as the same place. Python's
`urlsplit` strips tabs and newlines that Go refuses outright, lowercases its
`hostname` accessor, and keeps userinfo inside `netloc`. Each of those is one
value where two conformant-looking implementations disagree, so the ports parse
the authority themselves and the shared vectors carry every crossing.

Closing the gap also surfaced a hole in the rule that had been open the whole
time. The endpoint check refused userinfo by reading `url.Parse(endpoint).User`,
while the anchor half re-read the same string through the predicate's own parse —
and the two disagreed on exactly the shape the refusal exists to stop.
`u:p@exchange.example` names no scheme, so a plain URL parse takes `u` for one and
reports no userinfo and no host at all, while the anchor parse reads the value as
https, recovers `exchange.example` and matches it. A credential-bearing endpoint
was therefore accepted, and only the spelled-out `https://u:p@host` form was
refused — a spelling check where a credential check was intended. Both halves now
read the reference once, the same way, in all three languages: the ports keep that
single reading in a module of their own, because the alternative — the rule half
scanning the authority itself while the anchor half handed the whole string back to
be parsed again — is the same two-readings shape wearing different clothes. The lesson is the smaller half of the same
one above: a rule checked on one parse and enforced on another is two rules, and
the value that separates them is the value it was written for.

The comparison includes the PORT. An earlier version of this rule ignored it, on
the reasoning that TLS binds hostnames rather than ports, so a service on another
port of the same name is not another host. That was overruled deliberately: what
is being anchored is a place a signed call is sent, another port is another
service that the party publishing the anchor need not control, and having one rule
compare the port while another ignored it was the worse outcome of the two — the
predicate existed twice in Go and the copies had already drifted apart on exactly
this question. An Exchange reachable on a non-default port now names that port on
both sides.

One detail carries the whole decision: a DEFAULT port and an omitted port are the
same port. `url.Parse` does not materialize an implicit port, so a comparison of
raw authorities would refuse an operator who merely wrote `:443` out in full — a
spelling check wearing a security check's clothes. The folding is scheme-relative,
which is also what keeps it from becoming something it is not: the scheme is still
not compared here — that is the guarded transport's decision, in one place, driven
by one flag — and `http://x` and `https://x` both reduce to no port rather than
diverging on 80 versus 443.

Scheme-relative folding needs a scheme on both sides, and both ANCHORS in this SDK
arrive without one: a WBA directory's authority and an `Offer.exchange` host are
bare `host[:port]` values. Reading those as https — the assumption that lets a bare
domain be told apart from a path — quietly broke the rule for plaintext
deployments: an anchor of `a.example:80` kept its port, because 80 is not https's
default, while the candidate `http://a.example:80` folded the same port away, so
one authority reached two answers and every plaintext WBA directory that spelled
`:80` in full stopped anchoring its own revocation URL. A skipped revocation poll
leaves a revoked key resolving, which is a great deal worse than the spelling it
was refusing. A side that named no scheme therefore borrows the other's. That
decides only WHICH port is the default, never whether two different ports are
equal: an anchor of `x:443` still refuses `http://x:80`, since 443 is not http's
default.

## What the manifest fetch does not guarantee, and why that is bounded

The address a usage report goes to is read from the issuing Exchange's own
`/.well-known/fora.json`. That fetch runs on the guarded client, which FOLLOWS up
to five redirects — re-pinning the address and re-vetting the scheme at each hop,
but not anchoring the host. So the party that answers for the manifest can be one
a redirect chose, and the answer is cached per host for the TTL.

That is deliberate and it is bounded, but the bound comes from somewhere else:
whatever the manifest says, the endpoint it advertises must still anchor to the
ORIGINAL offer domain before a signed call goes there. A redirect can therefore
change who answers the question, never where the report lands. What it can weaken
is the assumption that a manifest served over TLS from the provider's own domain
is thereby endorsed by it.

Refusing redirects on that one fetch was considered and not taken here. The
five-hop posture is stated as identical across all three languages, so a Go-only
refusal would create a divergence in the transport policy rather than remove a
risk — and the risk it removes is already contained by the anchoring above. Worth
revisiting as a three-language change.

## One agent identity, one key

> **Superseded in part.** An Exchange now verifies an acceptance against the Ed25519
> keys currently valid in the directory `Requester.domain` names, not against the
> key of whichever caller the request signature identified: on a purchase a Broker
> relays, that caller is the Broker, and `agent_identity_hash` and the delivery URL
> name the key the acceptances verify under. The sentences below about a
> separately-custodied acceptance key describe the earlier rule. The SDKs still take
> one key and offer no option for a separate acceptance key, so the key a delivery
> URL is bound to is always the key the fetch proves possession of. See "A Broker
> signs alone, because it changes what the agent signed".

The protocol carries a single agent identity and the SDK does not offer a second.
`agent_identity_hash` is defined as the RFC 7638 thumbprint of the agent's
request-signing key; an Exchange verifies the detached offer acceptance against the
key registered for whichever caller the request signature identified; and the
delivery URL is bound to that same thumbprint, which a later fetch must prove
possession of. A separately-custodied acceptance key would be refused at execute,
and any URL it did produce could never be fetched — the presented key would not
match the binding. So the client takes one Signer, and the public half of that
same key for the fetch header, which a Signer cannot yield.

One consequence for the cross-language surface: Go's `SignAgentBinding` takes a
`Signer` plus the public half, while Python's counterpart takes raw seed bytes.
The parity map records them as counterparts because the face exists in both, but
the custody posture differs — the Go seam exists precisely so the SDK never holds
key material, and closing that gap belongs with the TypeScript/Python client work.

## A delivery URL's own faults are malformed; the dial's refusals are unreachable

The content leg refuses a signed delivery URL for two quite different reasons, and a caller
acts on them oppositely: a fault in the VALUE will refuse identically forever and the
caller must fix it, while a refusal of the DIAL may not refuse next time. All three SDKs
had the split, and all three drew it in a different place — in both directions. One value
was a permanent verdict in one language and a retryable dial failure in the other two;
another was the reverse.

The cause was that the line had never been *stated*. Each language let its own URL parser
decide what "unparseable" meant, and the three disagree: Go's `net/url` rejects a malformed
percent-escape and accepts a reference naming no scheme, WHATWG `new URL` rejects the
schemeless reference and accepts the bad escape, and `httpx` accepts both — so Python
minted a proof and dialled for a URL Go refused locally, and its answer then depended on
whether the host resolved. A classification that changes with the resolver is not a
classification.

This is the same shape as the `Content-Type` reduction recorded earlier in this file, and
it takes the same fix. The rule is stated instead. A value fault is: the URL does not
parse, it names no scheme or no host, it names a port outside 1-65535, it carries a
malformed percent-escape where a parse would unescape one, or it does not re-serialize to
itself. Everything else — a scheme this SDK will not carry a proof over, an address the
guard refuses, a peer that never answers — is the dial's, and unreachable. The escape check
is read per component, admitting one in a query, exactly as the host rule already reads it:
a query is not unescaped at parse time, and a delivery URL's query is where the credential
lives.

The HOST rule is deliberately untouched. Its own corpus pins what a bare host may say, and
this is the delivery leg vetting a value it is about to dial — a different question about a
different value.

`sdk/go/resolvers/testdata/content-fetch-vectors.json` gained a second list for this, and
it is captured from the real fetcher rather than described, so the three answers are held
by the same mechanism that holds the reading of an answer.

> **Superseded in part.** A guard refusal now carries the SDK's own token, `address_refused`
> or `scheme_refused`, as the `RefusalError` in the failure's cause chain, in all three
> SDKs, so a caller tells an address-pin refusal from a momentary blip through the reason
> function (`helpers.RefusalReason`, `refusal_reason`, `refusalReason`). The `reason` field
> still holds only the peer's own token, as below.

**A refused dial carries no reason token.** TypeScript minted `ssrf_guard` on the delivery
leg, which no other language produced and which put the SDK's own verdict in a field
documented in all three as the peer's own refusal token —
`not_canonical_wire_naming` says outright that it is the one place that happens. It is
gone. The cost is worth naming: an address-pin refusal is a verdict about where a URL
points and a momentary blip is not, and nothing in the failure now tells those apart. None
of the three distinguished them, so the answer is the same everywhere rather than better in
one; distinguishing them means adding a value to the shared taxonomy, not a token in one
language.

## Bounds on a leg that dials wherever an offer points

> **Superseded in part.** The `SKIP_SSRF` / `ALLOW_INSECURE` opt-out this section names
> is removed from all three SDKs, and the rule that no option may replace the guard on
> this leg is withdrawn for SDK users: `connect.WithPeerTransport` and
> `resolvers.ContentFetchOptions.Transport` take a caller's transport in its place, under
> the https check; see "The SSRF guard has no switch".

`ReportUsage` and `Dispute` reach an Exchange named inside an offer, so the origin
is discovered at runtime and chosen by another party. Everything about that leg is
therefore bounded rather than open-ended: the response size (Connect treats an
unset cap as "any size" while compressing every exchange, so an unbounded read is
an unbounded decompression into the caller's memory), the call deadline (an
Exchange that accepts a connection and never answers would otherwise hold a call,
a goroutine and a socket indefinitely), the per-origin client pool, and the
endpoint cache beneath it. The key space for both caches is the same open-ended,
caller-influenced set of hosts, so both evict least-recently-used at a fixed cap.

The base-transport option cannot remove the guard on that leg. A caller can supply
a transport — its own connection tuning, its own client certificates — and it is
composed UNDERNEATH the address and scheme guards rather than in place of them.
The only opt-out through that seam is the deployment-level SKIP_SSRF /
ALLOW_INSECURE pair, which is one decision recorded in one place instead of a
per-caller copy of it. An option that could silently disarm the guard is exactly
how a security property becomes advisory.

Two settings on a supplied transport are dropped rather than carried, because
each would route the dial around the address check rather than under it: a proxy,
which would have the dialer resolve and vet the PROXY instead of the destination,
and a custom TLS dialer, which `net/http` prefers over the pinned dialer whenever
the scheme is https — which is every FORA leg. The second is the more dangerous
of the two because it fails silently and on the ordinary path: a transport that
carries one dials wherever it likes and no error says the pin never ran. TLS
itself stays configurable through `TLSClientConfig`, which is kept, so the
customisation the seam exists for survives and only the dialer is refused.

The claim is scoped to that seam deliberately. A caller that injects a whole
`*http.Client` into a resolver, or supplies its own endpoint resolver, has taken
ownership of that fetch and the guard is that caller's to install — which is a
different bargain from an option that quietly weakens a fetch the SDK still
performs.

## A refusal the client computed carries the same answer the Exchange would have sent

A registering client pre-checks its payload against the schema the Exchange publishes, so
a payload that will be refused is refused locally, before anything is signed. That check
produces the same structured list of offending members the Exchange produces from the same
validator — and the client flattened it into a sentence and dropped the list.

The consequence is a layer that has to parse members back out of prose, which is precisely
what the failure contract says a layer must never be asked to do. A consumer rendering
both sources through one renderer, so an agent gets the same remedy whichever side
declined, could not: it had a typed detail from the Exchange and a string from the client,
and it would have read them as two different problems. The refusal now carries the detail
beside the sentence, and the sentence stays because it is what a caller sees who never
opens the detail at all.

Its DOMAIN names the client's own tier. The Exchange never saw the request, so attributing
the verdict to it would be the same conflation the peer-message rule already refuses —
that field exists so a consumer can attribute words to a remote party, and a domain works
the same way for a surface. The value the field may carry is deliberately open in the
contract: no rule, and an EXAMPLE rather than a set, which is right for a grouping key
that would otherwise have to move every time a tier does. What the values in use actually
obey is narrower, and worth stating because nothing had: a `Service` suffix names an RPC
service the contract DEFINES, and a bare noun names a tier that is not one and appears in
no descriptor — a delivery edge, or the client itself. The suffix is what tells a reader
which they have. A conformance guard now holds every committed domain to that, and found a
vector naming a registration service the contract has never defined.

The field errors travel as PATHS wherever the three languages have to agree. Each pointer
is a projection of the payload, which all three compute identically; the constraint text
beside it comes from a different JSON Schema library in each, and the contract says so of
that field — validator-defined, not stable across implementations. Pinning the prose would
pin an accident of which library each port happens to use.

One rendering bug came out of the same place. An empty pointer addresses the whole object,
which is how a missing required member and every other whole-object failure is reported,
and the renderer wrote `path + ": " + error` unconditionally — so the most ordinary
registration failure there is rendered as a member with no name.

## Details the SDK writes itself are pinned, not just the ones it reads

Decoding a peer's `ErrorDetail` was already held to one corpus in all three languages.
Two details are not decoded at all. The content leg promotes a delivery edge's refusal
token into a typed reason and writes the envelope around it, because an edge answers a
small JSON object rather than a protobuf. The registration pre-check builds one from
failures no peer ever saw. In both, the failing surface, the sentence and the reason are
AUTHORED — three times, in three languages, from three copies of one decision — and
nothing compared them.

That is the shape that drifts without anything going red, and it had. The token table
under the edge leg is not derivable from the enum's own spelling: `expired` is
`URL_EXPIRED` and `pop_expired` is `PROOF_EXPIRED`, which is why the proto records the
token beside each value. Two of the three SDKs never read that record. They computed each
reason's name by uppercasing the token and prefixing it, which lands on the recorded value
for two of the eleven tokens and on nothing for the other nine — so nine refusals a real
edge emits carried a typed reason in one language and none in the other two, and the
inverse held too: any string whose uppercase happened to spell an enum suffix was
promoted, including spellings no edge sends. Every suite was green, because none of them
compared a language's answer to the record.

Both details are now one corpus, driven from the real client rather than described, and
every recorded token is a row — including the two that must stay UNTYPED. The protocol
records one token against TWO values, one per checker, so the body cannot say which ran
and no language may choose; and a spelling no edge emits is recorded as untyped precisely
so a port that derives names from tokens cannot come back green. A second conformance
guard reads the annotations out of the `.proto` source and holds the corpus to them, so
the record rather than any one language is what the three are measured against.

## One bootstrap coordinate, named once per language

The well-known document's path is the protocol's single bootstrap coordinate: a client
holding nothing but a hostname fetches `{scheme}://{host}{WellKnownPath}` to learn the
endpoint and the keys, and everything else in a session is reached from what that
document says. So the three SDKs agreeing on that one string is the precondition for
interop, not a tidiness concern.

It was nonetheless built inline at each call site, once per language, which is the shape
that lets one port drift without anything failing loudly. A wrong path is not a transport
error: it fetches *some other document* from the right host, and the read falls through to
a role check written to catch a different mistake. Naming the value once per language and
pinning the three against each other in the wire-constants corpus is what turns that drift
into a test failure instead of a silent misfetch.

The constant already existed when the registration-requirements reader landed, but only
two of the three endpoint resolvers read it, and the new reader is a *third* leg building
the same URL. Leaving it inline would have added a site per language while the remedy was
already exported. All four URL-building sites read the constant now — the new reader in
Go, Python and TypeScript, and the TypeScript endpoint resolver that had been left behind.
Doc comments still spell the path out; prose describing a value is not a second definition
of it.

The shared-projection argument these faces rest on depends on this. One fetch decodes the
whole well-known document and each face reads its own members off that single projection,
which is only sound while every face is fetching the same path.

## The protocol and manifest versions are written in the proto

The protocol version and the `/.well-known/fora.json` document version were written in the
hand-written SDKs, once per language, and pinned against each other by the wire-constants
corpus, the pattern the section above describes for the well-known path. That kept the three
SDKs agreeing, but it put the value one layer above the wire that defines it: the proto told
its reader that the SDK exports it, and a consumer of the generated types alone had nothing
to import and wrote `"1.0"` itself, the literal the single-constant rule exists to remove.

Each version is now a file option of `fora.proto`, `(fora.v1.protocol_version)` and
`(fora.v1.well_known_manifest_version)`, declared in `vocab.proto` beside the other options
the code generators read. A plugin, `protoc-gen-foraversion`, emits both in one pass: into
fora.v1's generated Go package, and into the wire modules of the TypeScript and Python types
exports. They are file options because neither version belongs to one message, and one option
per constant keeps the manifest version a namespace of its own, never derived from the
protocol version.

The plugin is separate from `protoc-gen-foravocab`, and both read their options through
`cmd/internal/protoopts`. The vocabulary plugin emits a token set and a membership check per
axis, and that is what `vocab/` means to its parity guard and its READMEs; a version module
there would be an axis with none of an axis's face. Neither plugin links the generated fora.v1
package, which would compile it against the output it is about to regenerate, so both resolve
the extensions from the request. The version plugin runs with `strategy: all` and refuses the
options on a second file; the conformance package holds the same rule across the whole
contract, which a plugin invoked once per directory could not.

The SDK names stay. `helpers.ProtocolVersion` and `WellKnownManifestVersion`, and their Python
and TypeScript twins, re-export the generated constants under the same names, values and
types — the Go ones stay untyped constants, so every assignment downstream still compiles —
and each SDK has a guard that its two names read the generated module rather than a literal.
So the parity map and its matrix did not change: they describe the SDK surface, and the
generated packages sit below it. Conformance reads `forav1.ProtocolVersion` directly instead
of the wire-constants corpus, since it already imports the generated package; the corpus
stays, because the Python and TypeScript suites replay it against their re-exports. The
conformance corpus generator stamps the generated constant too, and the source guard against
a `Ver:` literal walks every Go file of the module outside `gen/`, not only `sdk/go`.

A version bump is therefore one edit, to the option. What follows from it is regeneration —
`gen/`, and the corpora that record a stamped `ver` — and the `ver` field comments, which still
name the current value because an integrator reading a field should learn what to stamp; the
conformance guard names every comment that has fallen behind.

## Signing under the Web Bot Auth profile: the readings the SDKs chose

> **Superseded in part.** A reader no longer consults a key directory's response
> signature: the Go readers use every key a directory lists, the Python and TypeScript
> readers follow in the same release, and the signed response is evidence a verifier may
> keep. The paragraph on the response signature below records the earlier rule (see
> "Completing Web Bot Auth -01 in the Go SDK").

The SDKs sign and verify under the profile of draft-ietf-webbotauth-httpsig-protocol-00
that the authentication page states. The draft and the profile leave a few points to the
implementation, and the three SDKs settle them the same way.

**Which member a signature names.** The draft says the member keyed to the signature's
label must be signed, and the profile also accepts a member key that differs from the
label. Both hold for a signature that covers one member. A signature that covers an
earlier one must cover that signature's member too (WG-00 §5.2.2), so it covers several.
The verifier then follows the member keyed to the signature's own label, and refuses a
signature that covers several members none of which is keyed to its label: no reading of
the draft attributes it to one directory over another.

**Covering an earlier signature is optional, and partial coverage is refused.** The
Broker signs alone and covers nothing. A party that does cover an earlier signature must
cover its `Signature` member, its `Signature-Input` member and every component it lists,
and may only cover a signature that appears before it in `Signature-Input`; anything
else is refused before a key is fetched. Two signatures that do not cover each other
verify independently. Labels carry no meaning, so the old `sig1` to `sigN` contiguity
rule went with the forwarding chain it served.

**Five minutes is the signer's limit, not the verifier's default.** The signers refuse a
window longer than five minutes. A verifier keeps its own lifetime clamp
(`MaxSignatureAge`), unset by default, because another Web Bot Auth signer may choose a
longer window and the draft allows up to 24 hours.

**A signature is stamped at the clock's time, never ahead of it.** `MonotonicWindow`
bumped the window by one second per request inside a wall-clock second, first `expires`
alone and then `created` with it to stay under the five-minute limit. With `created`
moving, a client sending more than one request per second stamped signatures in the
future, by as many seconds as it sent requests, and they verified only because a
verifier's future-skew allowance absorbed them: a thousand requests in one second ended
999 seconds ahead. The bump never bought uniqueness the nonce does not already give,
since every signature carries 64 fresh random bytes. `MonotonicWindow` now signs at the
clock's current time, exactly as `ClockWindow`, and is deprecated in all three SDKs.

**A delivery proof covers at least the profile's components.** The verifiers once
required exactly `@method`, `@target-uri` and one `Signature-Agent` member, so a proof a
Web Bot Auth library made, covering `@authority` as well, was refused. A proof must cover
those components and may cover more; whatever else it covers enters the base like the
rest. A refusal the fetcher can fix by signing again carries `Accept-Signature`, and so
does a request or proof whose `Signature-Agent` member is not an https origin: that is a
form the client chose, not a forgery.

**No key resolver keeps a plaintext option.** The key resolver's scheme option
(Go `WBAKeyResolverOptions.Scheme`, Python `WBAKeyResolver(scheme=...)`, TypeScript
`WBAKeyResolverOptions.scheme`) let tests fetch an https origin's directory from a
plaintext server, and any production configuration could set it too. It is gone from
all three: a directory is fetched over https from the origin its signer named. Tests
serve directories over TLS and inject a client that trusts the test server; the
TypeScript tests inject a fetch that answers the https URL.

**The strict check generates no code at run time.** The TypeScript strict check compiled
each message's strict JSON Schema with ajv on first use, and ajv compiles by building code
from strings. Cloudflare Workers refuses that ("EvalError: Code generation from strings
disallowed for this context"), so every strict reader of the edge entry failed on a real
Worker, while the Workers test pool, which allows eval, passed. The schemas the SDK checks
by name are now compiled when the generated code is generated, with ajv's standalone
output, into `gen/ts/strict/`, one module per message, drift-gated like the rest of
`gen/`. A test runs the edge readers in a Node vm context with code generation from
strings disabled, which refuses eval with the same EvalError. Only a schema a caller
passes to `checkStrict` is still compiled at run time, because it is not known at build
time.

**A Worker carries only what it imports.** Importing one constant from the edge entry
carried about 0.9 MB: ajv and every strict schema, and every generated Zod schema, because
a bundler must keep a module whose import may have an effect, and must keep each Zod
schema's construction. The TypeScript packages are marked free of side effects, the
strict validators are one module per message, and each generated Zod schema is built in a
call marked pure. A guard bundles the edge entry the way a Worker is bundled and checks
what a constant, a strict reader and the WBA key resolver each carry.

**A directory response signature filters keys in the resolver and gates the reader.**
The resolvers hand out only keys the response is signed by; a listed key without a valid
signature reads as absent, the way a removed key does, so a rotation in progress or a key
whose private half was destroyed does not take the whole directory down. The public
reader checks what a party publishes, so it refuses a directory unless every listed key
signed. A directory listing no key has nothing to sign.

**No transition for the old media type.** A directory served as
`application/jwk-set+json` is refused, like the bare `Signature-Agent` value: the
profile names a hard cut, and accepting the old label would leave the reference
directories unsigned with nothing to say so.

## Revocation answers for one directory's own list

The key resolvers kept one revocation snapshot per directory host, and `Resolve` already
checked a key against its own directory's snapshot only. The public accessor beside it
did not: `Revoked(keyID)` answered true when the thumbprint appeared on any snapshot the
resolver held. It was written for a composite that resolves keys from a second source,
such as a static bootstrap copy, so a key its owner had revoked could not slip in through
the copy. But the resolver fetches whatever directory a request's `Signature-Agent` names,
before the signature is checked, and a directory listing no key needs no response
signature. Any party could therefore get a list polled that named someone else's key, and
the union then reported that key revoked to every consumer of the accessor, including the
offer-key cache it was documented for. That contradicts the protocol rule that no party's
list revokes another party's key.

The accessor now takes the directory it answers for, and the cross-directory form is
gone rather than deprecated: a caller that kept the old call would keep the old meaning,
and the point of the change is that no caller can. The offer-key cache's predicate gains
the exchange the key came from, which is exactly the accessor's shape.

The directory reference is normalized as `Resolve` normalizes a `Signature-Agent` member,
and a fetched directory spelled differently still matches under the request-recipient
identity rule: letter case folded, a port of 443 written out the same as none, a subdomain
a different party. Matching the spelling only would fail open — an offer's bare exchange
domain against a snapshot stored under an origin with `:443` would read a revoked key as
unrevoked.

Directories that list no key are still polled. With the accessor scoped, such a list can
only answer for its own directory, and a party that has removed every key from its
directory may still need its list to revoke the copies held elsewhere.

The cache's predicate knows a directory's list only once a resolver has fetched that
directory, so a predicate built on a resolver that has never fetched an Exchange's
directory screens nothing for that Exchange. The cache polling each Exchange's own list
itself would close that gap; this change leaves it as it was and only scopes the answer.

## A revocation list sits on its directory's host, at a path the protocol does not name

A key directory names its revocation list by URL, in `revocation_url`. The protocol has
never fixed a path for it: the list was a pointer before the Web Bot Auth split, as the
manifest's `invalidation_url`, and it stayed one after. The SDKs read only the pointer.

They also poll it only when it sits on the host and port that served the directory, or on
a subdomain of that host on that port. A directory is fetched from whichever host a
signature names, before the signature is checked, so a pointer allowed anywhere would let
any party aim every verifier's poller at a host of its choosing. All three SDKs enforce
that, but the protocol never said so, although it stated the same binding for an
Exchange's endpoint. A producer that read only the specification could therefore put its
list anywhere, and one did: a service that publishes a directory for each agent on the
agent's own subdomain advertised one revocation URL for all of them. That URL could
anchor to one host at most, so the other agents' lists were never polled, and a key
revoked there kept verifying until it expired. Nothing failed. The rule is now normative,
on the field and on the authentication page, in the words the endpoint rule uses.

The path is left to the publisher, and the SDK deliberately exports no constant for it.
One was proposed, so that the service publishing a list and the verifier reading it would
hold the same value. But the verifier holds no value: it reads the pointer. A constant
next to `WBADirectoryPath` would read as a second protocol path, which is the shape that
invites a verifier to build the URL itself, and it would fail the first condition of the
SDK's inclusion test (reference-implementation ADR-020 §3): that the thing be defined by the protocol. What the two
sides do share is the anchoring, and that already has one definition, `HostAnchored`, held
to the same verdicts in all three languages by the host-rule corpus. The path a deployment
serves its list at is that deployment's own constant. The SDK's test origins pick one path
for their fixtures and other fixtures use other paths; that is deliberate, since no
verifier may depend on any of them.

Two questions about the poll's fetch are left open: whether each redirect hop must stay
anchored, and whether a `revocation_url` may carry userinfo, which the endpoint rule
forbids.

## The TypeScript document reader carries its own bounds

> **Superseded in part.** The `SKIP_SSRF` / `ALLOW_INSECURE` opt-out this section names
> is removed from all three SDKs; see "The SSRF guard has no switch".

Go and Python bound a document read in the reader: Go reads the body through a limit and
puts the whole fetch under one deadline, and Python streams the body against the same cap
inside a total deadline. Whatever client a caller injects, the read stays bounded.
TypeScript had put the same bounds in its transport instead — the undici client the Node
entry defaults to capped the body, timed out the request and capped the redirect chain —
and the reader trusted whatever came back. That was invisible while every read ran on the
Node default. The edge entry made it visible: it hands the runtime's own `fetch` straight
to the readers, so a read through a Worker's fetch had no cap, no deadline, and whatever
redirect policy the runtime had, including a key-directory read whose host an
unauthenticated `Signature-Agent` names.

The read now owns its bounds on both entries. It reads the body through the stream with a
byte budget and refuses it past 1 MiB without taking the rest, puts the whole read —
every hop and the body — under one 30-second deadline, and follows redirects itself: it
asks the transport not to follow, takes the Location, resolves it against the current
URL, and refuses a hop out of http(s), from https down to plaintext http, or carrying
credentials, up to the shared cap of five. A response the transport marks as redirected
is refused, because the read asked it not to follow and could vet none of the hops it
took. What stays with the transport is the address: which hosts it will dial at all, and
TLS. The Node default keeps its SSRF guard and DNS pinning, and an edge caller keeps the
equivalent for its runtime.

The deadline needs no `AbortController`. Fastly Compute's JavaScript runtime has none, nor
`AbortSignal`, and the edge entry names Fastly among its runtimes. A read that built a
controller threw before it fetched anything, so a Fastly edge could load no key directory
at all. The deadline is a timer the read races against the transport and the body, so it
ends the read at 30 seconds whatever the transport does. Where the runtime has
`AbortController`, the transport is also handed a signal the read aborts then. On every
runtime the read cancels a body it is still reading at the deadline and refuses it,
because a cancelled stream reports an ordinary end and the read would otherwise hand back
a short document. It also releases an answer that arrives after the deadline. At the
deadline the read refuses first, and only then aborts the signal and cancels the body, so
neither a transport that fails as its signal aborts nor a body that ends because it was
cancelled can answer for the read in place of the deadline. A polyfill would have been a
new dependency for one runtime, and would have stopped nothing there, because Fastly's
`fetch` takes no signal. The Workers types and the Workers test sandbox both declare
`AbortController`, so neither could notice it was missing. A test now runs the edge
readers with only the globals Fastly Compute declares, and the edge guard fails on any
global the edge-safe code reaches that the Workers types declare and Fastly lacks, unless
the code checks for it first.

Following redirects in the reader rather than in the transport is a deliberate difference
from Go and Python, where the guarded client owns the redirect policy. TypeScript has no
transport it controls on the edge, so the reader is the one place every read passes
through. It also tightens one case on purpose: the reader refuses a step down from https
to http whatever the configuration, where Go and Python permit one when a sandbox sets
`ALLOW_INSECURE`. A sandbox that serves documents over plaintext starts the read over
plaintext, and http to http is still followed. On Node, document reads therefore no longer
follow a redirect from https to http either, which the undici redirect handler had done.

## The SSRF guard has no switch

The guarded fetch of all three SDKs once read two environment variables: `SKIP_SSRF`
dropped the dial-time address guard for the whole process, and `ALLOW_INSECURE` let the
guarded fetches, and the offer-derived and delivery legs, dial plaintext http. The SDKs'
own suites set both to reach their loopback origins, which is the shape the no-test-switch
rule forbids: a value that relaxes a security check, set by whoever controls the
environment, with production and tests on the same path.

Neither is read now, and nothing else relaxes either check. Each SDK has a structural test
that parses its own library code with its language's parser and fails on the name of any
of the language's environment readers (`sdk/go/internal/envguard`,
`sdk/python/tests/test_guards_no_environment_reads.py`,
`sdk/ts/tests/no-environment-reads.guard.test.ts`); AGENTS.md states the rule under "SDK
code", and each guard holds its set of names and its exemption table. Failing on the name
rather than on known spellings of a read means an alias, a reflective lookup or a string
key is refused too; a name assembled at run time is not caught. Every guarded fetch
refuses a reserved or non-public address and accepts https only. No argument relaxes them
either: Python's guarded factories pass on to httpx only the arguments that shape a
request, and refuse the rest, because a proxy or a mount would have httpx send requests
through a transport it builds itself, around both checks. A deployment that needs a proxy
supplies its own client. The policy for a private
or plaintext peer moves to the caller, as an injected client or transport, and the SDK's
own suites take that route: the Go and Python suites serve their origins over TLS and
inject a client that trusts them, and the TypeScript suites inject a fetch that routes the
https URL to the origin's plaintext listener, so a test exercises the production code path
and not a relaxed one.

Every network leg keeps a public way to supply the caller's own client or transport, in
all three SDKs (AGENTS.md, "SDK code"). The SDK takes care of all protection on the clients
it builds, SSRF included, but it cannot foresee every deployment, so a user may substitute
whatever networking library fits, even one without the SDK's SSRF protection. A supplied
client is used as given and is the user's responsibility; the guard and the trust parameter
apply only to the clients the SDK builds. Go's `connect.WithPeerTransport` and
`resolvers.ContentFetchOptions.Transport`, and TypeScript's `ClientOptions.contentDispatcher`,
are that way for the legs that dial a peer another party named; Python's `http=` and
TypeScript's `guardedSend` already were. On the offer-derived RPC legs and the delivery fetch
the https check stays above a supplied transport (in Go one constructor,
`sdk/go/internal/peerleg`, builds both legs), because those legs carry a signature or a proof
of possession: the check is a protocol rule, not SSRF protection. For a while during this change those options were removed instead, under a rule
that a caller supplies only what sits under the guard, never what replaces it. That rule is
withdrawn for SDK users and kept for the SDK's own tests: a test never supplies a client to
get past the guard. A test that needs a live peer is a peer test, run on a Docker network of
public address space where the SDK reaches the peer through its guarded path and trusts the
run's test CA through its trust parameter (`scripts/peer-suites.sh`), and a test whose
subject is a supplied client supplies an in-memory recorder that opens no socket. The
loopback suites described above predate that test rule; moving them to the peer suites is
separate work.

The scheme and port options that existed so a test could reach a plaintext loopback peer are
deprecated: they accept only https and its default port, and anything else is refused before
anything is dialed. `NewGuardedClientFromEnv` and `guardedFetchFromEnv` are renamed
`NewGuardedClient` and `createGuardedFetch`. The old names stay as deprecated aliases through
1.x and go in 2.0.

> **Superseded in part — the deprecated options are removed from Go.** `NewGuardedClientFromEnv`,
> the `Scheme` options and the port argument of the offer-directory fetch are gone from the Go
> SDK, and the `deprecated-option` corpus with them; a URL a reader builds is always https. The
> Python and TypeScript SDKs follow. See "The SDKs offer no way to relax a check".

> **Superseded in part — a supplied client keeps every protocol check, and reaches no plaintext
> peer.** The https check stays above a supplied client on every leg that signs, the home
> Exchange, the Broker, a catalog and the operator plane included, not only on the
> offer-derived legs and the delivery fetch, and every document read requires https on each
> hop and caps the redirects whatever client reads it. A private peer is still the caller's to
> reach through its own client; a plaintext one is refused, so it terminates TLS in front of it.
> The SDKs' own suites no longer reach a plaintext listener through an injected client: every
> test that sends a request runs on the peer network over TLS (`scripts/peer-suites.sh`). See
> "The SDKs offer no way to relax a check".

## The hop cap counts signatures; max_hops waits for multi-hop Broker discovery

Under the forwarding chain both caps bounded the chain's depth: each party that passed a
request on added a signature, so counting signatures counted hops.
`WellKnownManifest.max_intermediary_hops` was the Exchange's tolerance and
`RequestConstraints.max_hops` the agent's, and the Go SDK told an Exchange to configure
one signature more than it published. Once a Broker signs alone — it originates its
discovery queries and re-packages a purchase — every FORA request carries one signature,
and neither cap measured anything a FORA party does.

`max_intermediary_hops` is kept, with a meaning that holds without a chain: the most
signatures an Exchange accepts on a request, every signature counted whether or not it
covers another. It still bounds a third party that forwards a request unchanged and signs
it again, and it caps the work an unauthenticated request can cause, since every signature
names a directory to fetch. So the Exchange counts before it verifies any signature, and
refuses a request carrying more with `resource_exhausted` and no typed reason. The value
is the count itself: the Go guidance to add one went, which the Python and TypeScript
verifiers had never applied, and a released field changing meaning is recorded as a
behaviour change rather than a comment edit.

`max_hops` rides only on `DiscoveryRequest`, which ends at the Broker, and a Broker never
forwards the agent's request, so no party receives or enforces it. It is not deprecated.
How discovery should travel through more than one Broker is an open protocol question,
and an agent's bound on that is what this field would carry; deprecating it now would
close the option for a field that costs nothing while unused. What changed is that no
page or comment claims an Exchange enforces it.

## A relay is a requester mismatch the Exchange admits

> **Superseded in part.** A Broker refuses a mismatched requester only at
> `BrokerService.ExecuteTransaction`. At `BrokerService.Resolve` it refuses nothing
> for `requester.domain`, and every query it originates names the agent's verified
> directory; see "A Broker names the agent it verified on the queries it originates".

An Exchange receives the same `ResourceQuery` and `TransactionRequest` from an agent and
from a Broker, and the protocol gave two different rules for them: on a direct request
`Requester.domain` must name the signer's own directory, while on a request a Broker
authored it names the agent the Broker acts for. Nothing said how an Exchange tells which
rule applies, and the file header still said the Exchange does not distinguish.

The answer uses what the Exchange already verifies. It compares `Requester.domain` with
the host of the directory the verified signature's covered `Signature-Agent` member names,
by the request-recipient identity rule. Equal is a direct request. Different is a relayed
request, which the Exchange acts on only when it admits the signer as a Broker, and
otherwise refuses exactly as it refuses a direct request with a mismatched requester:
`unauthenticated` with `request_auth_failure` `SIGNATURE_INVALID`. Which Brokers it admits
is its own policy, for example the Brokers registered with it.

Several existing decisions fixed the shape of that rule:

- **Identity is the signature, never a label.** The `caller_id` deprecation and
  `Requester.id` ("never identity") already say so, and the comparison reads only what
  the signature proves.
- **A sender's own statement is not a trust anchor.** A manifest's `role` and
  `Requester.type` are both the sender's claim, so neither admits a Broker. Broker
  manifests carry `ROLE_BROKER`, which describes the document and authorizes nothing.
- **Admission is each party's own policy; the refusal is normative.** A Broker's choice
  of Exchanges is already private configuration, answered with a fixed refusal shape.
  An Exchange's choice of Brokers is the same kind of decision, so the protocol fixes the
  comparison and the refusal, and leaves the list of admitted Brokers to each Exchange.
- **No new wire discriminator.** The protocol has already retired five: in-body
  signatures, `intermediaries`, signature position, a `broker.` keyid prefix, and a
  configured set of hop keys. A field saying "this request is relayed" would be one
  more statement for the sender to make.

Two alternatives were rejected. A self-declared `ROLE_BROKER`, or a new `RequesterType`
value, would let any signer admit itself. Naming the Broker inside the signed
`AgentRequestAcceptance` would change the signed bytes, cover purchases only and leave
discovery undecided, and it would settle who owns a relayed purchase, which is a
separate decision. The rule matches what the reference Exchange does: it treats a request
as relayed only when the signer is a Broker it is configured to accept. Open Banking
providers and RFC 8693 actors follow the same pattern: the resource server admits the
actor by its own policy, and the subject's consent travels separately, here as the
acceptances.

A Broker is never relayed to: every request it receives is direct, so a mismatched
requester at a Broker is always refused. Usage reports and disputes carry no
`Requester`, so the comparison does not apply to them.

## A Broker signs alone, because it changes what the agent signed

Under the forwarding chain recorded in "Request and hop authentication: RFC 9421,
hop-by-hop", a Broker passed the agent's signed request on and added a signature
that covered it, so an Exchange verified the agent's own request signature behind
the Broker's. WG-00 §5.2.2 lets a signer cover an earlier signature only by also
covering that signature's `Signature-Input` member and every component it lists,
and it says what a signer does when it cannot: "A signer that cannot cover one of
those components, because it changed the value the inner signature was computed
over, MUST NOT cover the inner signature member. It signs the request on its own
terms, and the inner signature is left untouched."

A Broker is always that signer. On execute it builds a new `TransactionRequest` for
each Exchange and posts it to that Exchange's URL, so the body the agent's
`Content-Digest` bound and the `@target-uri` the agent signed both change: a
re-packaged body cannot travel under the agent's signature. On discovery there is no
agent request to an Exchange to pass on: the point of a Broker is that the agent
does not know the Exchanges, so the Broker chooses them and originates its own
queries. In both cases the Broker signs alone. Its signature covers its own request
components and only its own `Signature-Agent` member, the request carries no agent
signature headers, and the Exchange authenticates the caller as the Broker. A party
that forwards a request unchanged may still cover the earlier signature, and only
then do signatures form a chain; FORA's Broker never forwards that way.

The Exchange therefore takes the agent's identity from the body, from the detached
signatures that carry its consent. WG-00 says as much of coverage itself: an outer
signature that covers an inner one "does not express authorization, delegation, or
consent. Those meanings are deployment policy, or are carried in separately signed
fields." FORA's are each item's `AgentAcceptance` and the `AgentRequestAcceptance`
over the ordered set, signed over the purchase rather than over the HTTP request
that carries it, so the Broker's re-packaging leaves them intact. On a relayed
purchase they are the only agent signatures the Exchange sees, and three rules make
them carry the agent's identity:

- **They verify against the requester's directory.** An Exchange checks them against
  the Ed25519 keys currently valid in the directory `Requester.domain` names, never
  against the Broker's key.
- **The delivery URL follows them.** The request signer is the Broker, so
  `agent_identity_hash` and the URL's binding name the key the acceptances verify
  under.
- **A delegation stays sealed to the agent.** Its `cnf.jkt` is checked against that
  same key, so a relayed purchase that carries a delegation needs an
  `AgentAcceptance` on every item. A Broker is never delegated to.

On a query a Broker originated, `Requester.domain` is the Broker's statement, under
its own signature, of whom it queries for. How an agent proves a holder-of-key
entitlement at discovery time through a Broker is an open protocol question.

A request a Broker sends carries one signature and one `Signature-Agent` member, so
a single-member Web Bot Auth verifier, such as Cloudflare's `web-bot-auth` library,
accepts every Broker signature. What the hop caps count now is recorded in "The hop
cap counts signatures; max_hops waits for multi-hop Broker discovery", and how an
Exchange tells a relayed request from a direct one in "A relay is a requester
mismatch the Exchange admits".

## A verifier takes the signature algorithm from the key

> **Superseded in part.** Two of the departures listed below changed. A verifier reads a
> key's JWK `alg`, and skips a key whose `alg` names another algorithm than Ed25519; and a
> directory's response need not be signed. The departures are now listed against WG-01, two
> of them (see "Completing Web Bot Auth -01 in the Go SDK").

The profile's signers always send `alg="ed25519"`, and its verifiers refused a
signature that carried none. WG-00 does not ask for it: §5.2 requires `created`,
`expires`, `keyid` and `tag`, and both its example request in §5.2.5 and its signed
directory response in Appendix E.2.3 carry no `alg`. A Web Bot Auth library that sent
the draft's minimum was refused by every FORA verifier, with nothing in
`Accept-Signature` to say why.

RFC 9421 lets a verifier take the algorithm from the key material (§3.2, step 6.3),
and §7.3.6 advises against relying on a runtime `alg`, so that an attacker cannot
substitute the algorithm. Every key a FORA verifier resolves is Ed25519, so the key
fixes the algorithm and an absent `alg` selects nothing. The request verifier, the
delivery proof of possession and the key-directory response verifier, in all three
SDKs, now accept a signature without `alg`. An `alg` that is present must still name
`ed25519`, in any letter case, as step 6.5 requires when the algorithm is stated in
more than one place. An empty `alg` is present and names nothing, so it stays refused;
Go and Python could not tell it from a missing one, which is why their parsers now
record whether `alg` is there at all.

The signers do not change. Cloudflare's `web-bot-auth` library requires `alg` when it
verifies, and so do other deployed verifiers, so a FORA signature keeps carrying it.

The same reading showed that "a FORA verifier accepts a signature made by any WBA
library" needed qualifying beyond `alg`. FORA departs from WG-00 in three places, all
in the key directory, and a directory written to WG-00 alone fails the second and
third:

- **A key's JWK `alg` is the JOSE name `EdDSA`.** This was the one departure already
  listed. It affects only FORA's own directories, because a FORA verifier does not
  read a key's `alg`.
- **The response must be signed.** WG-00 Appendix B.1 only recommends it. FORA
  requires it because some widely deployed verifiers will not register an unsigned
  directory, and a verifier uses only the keys whose response signature verifies, over
  exactly `"@authority";req` and `content-digest`.
- **Each key must carry `not_before` and `not_after`.** A key without both bounds is
  never valid. WG-00 defines no validity members: its example directory uses `nbf` and
  `exp`, and E.2.3's key has neither, so a FORA resolver still would not use that key
  although its response signature now verifies. The bounds stay required for the
  reason recorded in "Inline keys instead of key-URI pointers": they let a verifier
  judge a key's validity from the one document it already fetched. Accepting a key with
  no bounds would change that, so the rule is listed as a departure and left in place.

Two further limits are choices WG-00 leaves to a verifier: FORA accepts only Ed25519
keys, and it ignores a `Signature-Agent` member whose `type` is not `directory`. The
authentication page lists all five under "Where FORA departs from WG-00".

## A purchase a Broker relays is the agent's

`BrokerService.ExecuteTransaction` gave FORA a purchase with two parties in it: the
Broker signs the request, and the agent signs the consent in its body. Nothing said whose
purchase it was. The account was resolved "from the verified signature", which on a
relayed purchase is the Broker's, and the idempotency key was scoped to the pair (Broker,
requester the acceptances authenticate). That scope let one signed consent execute again
under a second Broker identity, against the acceptance's own promise that it "cannot be
replayed under a different transaction".

The purchase is the agent's. An account at an Exchange belongs to the agent's key
directory, the one `Requester.domain` names: every currently valid key that directory
publishes acts for the account, a key rotation keeps the account and its `billing_ref`,
and `Requester.id` stays an attribution label. The Exchange learns the directory only
from what authenticates it: the request signature on a direct request, the agent's
acceptances on a relayed purchase. Billing, the account checks, the reporting gate,
ownership of the transaction and the right to report on it and dispute it all refer to
that account. The Exchange keeps the Broker with the transaction record for attribution,
with no wire field, and which Brokers it admits stays its own policy. The agent files its
usage reports and disputes with the issuing Exchange itself. The Broker service has no
call for either, and the report and dispute relays some pages described belonged to the
forwarding model that "A Broker signs alone, because it changes what the agent signed"
records as gone.

An idempotency key is scoped to the agent, whatever the route. The same key with the
same items in the same order is answered from the stored result, with the delivery
binding it recorded, whether it arrives directly or through any Broker the Exchange
admits, so one signed consent executes at most once at an Exchange. The Exchange
verifies the agent's authorization before it creates idempotency state or answers from
it, so a request naming another agent's domain is answered from no stored result. An
unknown outcome is settled by retrying with the same key on any route, and a new attempt
after a stored denial takes a new key, and so new acceptances, because the acceptances
sign the key.

Two alternatives were rejected. Naming the Broker inside the signed consent would also
close the replay, but it changes the signed bytes, the shared vectors and all three
SDKs, and it ties a purchase to one route; "A relay is a requester mismatch the Exchange
admits" had already declined to settle ownership through the acceptance. Making the
Broker the account holder would leave the agent unable to report on or dispute its own
purchase, since a report or a dispute is the agent's own signed request, and would let an
agent blocked for overdue reports buy around the gate through a Broker. The scope keeps
the existing tenant rule: a key used at another tenant of the same Exchange is still a
different key.

## A requester's scopes are its own statement

`Requester.scopes` was described as "the enforcement mechanism" for enterprise roles and
subscription entitlements, `LicenseTerm.scopes` said an Exchange returns an offer for a
term "iff" the requester's scopes cover the term's, and the threat model listed scope
pollution as preventable at protocol level. Nothing verifies those scopes. They are part
of the signed request, so they are attributable to the signing key, its directory and
its account, but attribution is not prevention: an Exchange that matches a term against
them is matching a statement.

The scopes are the requester's own statement: signed, attributable and unverified.
Coverage decides which terms an Exchange presents, so a requester that does not state a
scope never learns the term exists, while one that states it falsely is shown the term.
The agent's acceptance signs the scoped offer it buys, so reconciling an account's
purchases against what each term's issuer granted that account exposes a false
statement, and the account relationship and the term's contract settle it. The threat
model moves scope pollution to "Detectable via reconciliation" and "Legal/contractual
only".

An Exchange that needs prevention MAY require a verified delegation that grants a term's
scopes before it presents the term, and answers a requester that presents none as if the
term did not exist. Existence hiding already permits that silence, and an offer the
Exchange did present is still honoured until it expires.

Verifying stated scopes is deferred, not designed out. It needs a grant the Exchange can
check for every scoped term, such as a delegation from an issuer it trusts for the
scope, and, on a query a Broker originated, a way for the agent to prove it holds that
grant, which a request the Broker signs alone cannot carry. The purchase-time
entitlement denials are unchanged.

## A delegation on a query a Broker originated is not honoured

A delegation's holder binding needs a key the request proves possession of: the request
signature on a request the agent sends itself, the agent's acceptances on a purchase a
Broker relays. A query a Broker originated has neither. The Broker signs it alone, as "A
Broker signs alone, because it changes what the agent signed" records, and a Broker is
never delegated to, so no delegation on that query can pass the binding. The pages left
the outcome open, and the academic walkthrough had an Exchange verify a delegation
against the key that signed a query the Broker sent, a check that can only fail.

The Exchange does not honour such a delegation and answers as if none were present. That
gives the Broker's query exactly what a query without a delegation gets, so ignoring the
token discloses nothing, and existence hiding keeps the omission silent. Refusing the
query instead would fail every resource in it over a credential the Exchange cannot
check. A delegation still counts on a purchase through a Broker, where the holder
binding is checked against the key the acceptances verify under.

An Exchange that requires a verified delegation before it presents a scoped term
therefore presents no such term on a Broker's query. An agent that needs those terms
queries the Exchange directly, signing the query itself. How an agent proves a
holder-of-key entitlement at discovery time through a Broker remains an open protocol
question.

## A Broker names the agent it verified on the queries it originates

"A relay is a requester mismatch the Exchange admits" closed with a Broker refusing a
mismatched requester on every request it receives, `BrokerService.Resolve` included.
Before that, the protocol named only `BrokerService.ExecuteTransaction`, and the
protocol's author had decided `Resolve` the other way in the reference implementation's
conformance suite: the Broker verifies the agent's signature, refuses nothing for
`requester.domain`, and names the host of the agent's verified directory on every query
it fans out. The protocol now states that decision.

The two RPCs differ in what the agent signs. On a purchase, the agent's acceptances sign
`requester.domain`, and every Exchange resolves the acceptance keys from it, so the
Broker can neither replace a mismatched value nor pass it on: it refuses it, as every
Exchange would. On discovery, the agent signs nothing an Exchange sees. The query is the
Broker's own, and its `requester` is the Broker's statement of whom it queries for, so
the Broker states the directory it has just verified, and a host the agent wrote that
names any other directory never leaves the Broker. Either way, no request a Broker sends
names a directory it did not verify.

## A failed document read says when the answer was a 404 or a redirect

> **Superseded in part.** The Go readers no longer consult a key directory's response
> signatures or its Content-Digest, and the Python and TypeScript readers follow in the same
> release. The paragraphs below on a Content-Digest that does not match and on the caller's
> clock record the earlier rule (see "Completing Web Bot Auth -01 in the Go SDK").

Every failure of a document read was one sentinel, `ErrDirectoryUnavailable`
(`DirectoryUnavailableError`, `DirectoryUnavailable`), so a caller that answers a
missing key directory differently from an unreachable one could only read the message. A
verifier that registers an agent on first contact is such a caller: it refuses an agent
whose directory is missing or redirects, and asks one whose host is down to try again.
WG-00 draws the same line: a non-200 answer and a redirect are discovery failures
(§5.5), and network errors, TLS errors and 5xx answers are transient by default, unless
local policy says otherwise (Appendix C.5).

The reads now name two answers, each wrapped together with the sentinel they always
returned: a 404 on every document read (`ErrDocumentNotFound`), and a redirect answering
a key directory (`ErrRedirectRefused`). A check for an unavailable document still
matches both, so nothing that halted on an outage stops halting. The SDK states the
answer and leaves its meaning to the caller, as the resolvers' authority contract does:
a directory a party has yet to publish answers 404 as well, and the route tiers still
read a missing manifest as worth retrying.

**A redirect is told by its status.** Go's client consults its redirect hook only for
301, 302, 303, 307 and 308 carrying a Location, so a key directory answering 300, 304 or
a redirect with no Location read as a plain status, and a refused one carried the raw
Location, credentials included, into the error. The read now takes every answer back and
refuses any 3xx itself, as the TypeScript read already did, naming only the address it
read. A Location the HTTP client cannot parse never reaches the read in Go or Python,
because their clients reject the answer first, and it is reported as unavailable only;
nothing is fetched from it either way. `document-fetch-vectors.json` pins the verdict
for each status in all three SDKs.

**A body that is not a directory stays unavailable.** The resolvers decode a directory
leniently, so a body that does not decode is a transport failure, as an unreadable
manifest is: a proxy serving an error page under a 200 may not do so on the next
attempt. A response whose Content-Digest does not match its body is unsigned in Go too,
as Python and TypeScript already reported it.

**A directory's response signatures are judged at the caller's clock.** The
offer-directory fetch and the directory reader used the wall clock, while the key
resolver and the offer-key cache took an injected one, so a cache on a test or replay
clock selected keys at one time and checked the directory's signatures at another. Both
now take a clock. Go's fetcher takes it as an optional trailing argument, so its
released call still compiles, as the client verbs' call options were added.

## A publisher proves its domain with the manifest it serves

> **Superseded in part — the edge package no longer answers the manifest's address.** The
> manifest is a file on the publisher's origin and the package passes the address through,
> so the authorization below always lives in that file, never in the package's settings.
> The proof, the catalog key and the RPCs stand as written. See "A publisher's documents
> are files on its origin".

The contract carries `RequestDomainVerification` and `ConfirmDomainVerification`, an
ACME-style challenge in which the publisher places a token and the Exchange fetches it.
The publisher guide does not walk through them, because the console publishers onboard
through proves the domain another way: from the `fora.json` the domain serves. One fetch
of that document answers three questions at once. It shows the publisher controls the
domain, it names the account that gets paid, and it lists the catalog contributor the
publisher authorizes. The account travels as a `resource_owner_id` key in the Exchange
entry's `ext`, which the v1 contract does not define: the console writes it and its
Exchange reads it. The Exchange reads the document fresh at registration and again at
every catalog push, there through a short-lived cache, so the proof keeps being renewed
rather than being a token checked once and remembered.

The catalog key follows from who runs the import. Pages are imported automatically, by
the operator, from the sitemap the console found at registration, so the operator holds
the contributor key and serves its directory from a host of its own; the publisher
generates and uploads no key. Authorization stays with the publisher: the manifest the
domain serves names the operator's contributor host, and removing it refuses the imports
that follow, once the Exchange's cached copy has expired, with nothing on the Exchange
side able to restore it. What counts is the document the domain serves, not the file the
console hands over: an edge package in front of `/.well-known/fora.json` answers that
address itself, from the same values held in its settings, so there the authorization
lives in those settings. The edge package carries no secret either; it fetches the
Exchange's public keys.

Neither choice removes anything from the contract. The domain-verification RPCs stay in
v1 for deployments that verify that way, and a publisher that pushes its own catalog with
its own key still can, because the push path accepts the domain's own publisher as well
as any contributor its manifest names. What changed is which path the publisher guide
describes: the guide follows the console, not the other way round.

## A refusal carries its answer's header fields, and only a refusal does

A peer that refuses a call often says in its header fields what it wants next. A Web Bot
Auth verifier names the signature it requires in `Accept-Signature` (WG-00 §5.3), a
draining gateway sets `Retry-After`, and a delivery edge's 403 names the publisher's terms
and Exchange in `X-Content-Rules` and `X-FORA-Exchange`. None of the three clients handed
those fields back. A conformance suite checking a verifier's `Accept-Signature` had to post
raw HTTP and parse the raw answer, which is the work these clients exist to do for it.

Each client's failure now carries them: `CallError.headers` in Python, `ForaCallError.headers`
in TypeScript, and `CallError.Header` in Go, with `resolvers.FetchError.Header` beneath it on
the content leg.

**Only an error answer carries fields.** Status 400 or above, on either leg. A failure where
no answer arrived has none to carry, and a 2xx the client could not read is not a refusal.
A redirect is left out on purpose. Its `Location` names a URL the peer chose, credentials
included, and the SDK already withholds that target everywhere else: a signed leg refuses
the redirect and redacts its target (see "A signed leg refuses redirects; the guarded fetch
follows them"), and a key directory's refused redirect names only the address read (see "A
failed document read says when the answer was a 404 or a redirect"). Carrying the fields
would hand the target straight back. The rule has one owner per language: the failure's
constructor in Python and TypeScript, so every site passes the answer's fields and the
constructor decides; and `failure.RefusalHeader` in Go, which both legs call.

**The fields are values, never prose.** They are the peer's, unvalidated, and no client
renders them into an error message or a log line. Like `peer_message`, they are bounded
only by the HTTP client's own header limit, and truncating them is the business of
whoever displays them.

**One reading across three HTTP libraries.** net/http canonicalizes field names and keeps
each line of a repeated field; undici lowercases names and decodes values as UTF-8; httpx
keeps names as sent. A caller reads a field by any spelling of its name, and a repeated
field as one value joined with ", " (RFC 9110 §5.3). Go keeps the lines in its
`http.Header`, and `strings.Join(Header.Values(name), ", ")` reads the same value. In
TypeScript a value the Fetch `Headers` type cannot hold, a character above U+00FF, is
left out rather than thrown on, because describing a failure must not become a second
failure. `refusal-header-vectors.json` pins the reading in all three SDKs, captured from the
real Go client. It records each row's own field lines only, since `Date` and
`Content-Length` change with the run and say nothing about the rule.

**Go records the answer itself.** connect-go's `Error.Meta()` holds response headers only
when the body decoded as a Connect envelope, so a gateway's plain-text 503 and its
`Retry-After` would have carried nothing. The client's transport already recorded that a
response arrived, to tell a peer's Connect code from one connect-go derived; it now keeps
that answer's status and copied fields too. The same record fixes `CallError.Status` on the
RPC path, which its doc described and nothing set.

**The record is one request's.** An interceptor passed to `WithInterceptors` runs inside the
client's own and may call `next` again to retry a call, so one call can send several
requests. Each request clears the record, and the strict-decoding capture of its error body,
before it is sent. A failure therefore describes the last request the call sent: a transport
failure after an earlier error answer carries no code, status or header fields, and an
earlier attempt's error envelope is never judged in its place. The record is cleared before
the request rather than when no answer comes back, because a 2xx, an error body past the
read cap and one in a coding the client did not ask for all arrive and store nothing. The
record cannot tell which attempt an error came from, so an interceptor that builds its own
error, returns an earlier attempt's or sends attempts concurrently gets the last request's
record beside it: a retrying interceptor returns its last attempt's error and sends its
attempts one at a time. Tying every error to its attempt would mean threading an attempt
through each layer, and a strict-decoding refusal does not even wrap the Connect error it
judged. The Python and TypeScript clients build each failure from the response their send
returned, so a retry cannot mix two attempts there.

**A refused redirect's target stays out of Go's RPC errors, and a test now says so.**
net/http wraps the refusal in a `*url.Error` naming the raw `Location`, and the Go client
keeps that out of its errors only because connect-go discards the wrapper before the error
surfaces. A test now pins that on every RPC face, so a dependency that stopped discarding it
fails a test rather than leaking into a log.

**Differences left as they are.** TypeScript's RPC read cap refuses without a status, so
that failure carries no fields, where Python's carries both. Go reports `Status` 0 for a
refused redirect and for a 2xx it could not read, where the two JSON clients report the
status. A 2xx that is not a FORA answer is a refusal in Go, which connect-go classifies by
its content type, and malformed in Python and TypeScript. Each predates this change, and
none decides whether fields are carried.

## A signer the protocol forbids lives in a test package

fora.proto requires an acceptance to name its requester: "A signer refuses to sign bytes
that name an empty requester, and a verifier refuses an acceptance whose canonical bytes
name one, even when the signature over those bytes verifies." The SDK's acceptance signers
are that signer in all three languages, so none of them can produce the input a verifier's
refusal is tested with. The shared corpora recorded those bytes in their `refused` lists
("what a signer without the check would produce"), but only the Go vector emitter could make
them, through an unexported renderer, and a conformance suite had to write the canonical
bytes and the Ed25519 signature by hand.

The SDK now ships that signer, as test support. Each language has twins of its four
acceptance functions that skip the empty-requester refusal and nothing else: Go's
`sdk/go/helperstest`, Python's `fora_sdk.testing`, and TypeScript's
`@fora-protocol/sdk/testing`.

**Not a flag on the protocol's signer.** A parameter that turns the refusal off would leave
every production call one argument away from signing what the protocol forbids. That is the
shape this file already rules out for the SSRF guard ("An option that could silently disarm
the guard is exactly how a security property becomes advisory"), and the reasoning carries
over unchanged.

> **Superseded in part.** Go's twins moved from `sdk/go/helperstest` to the internal harness
> package `sdk/go/internal/harness/stack`, which nothing outside the module can import, so
> Go no longer ships the signer. The pre-signing hook and raw mode this section names are
> removed. See "The SDKs offer no way to relax a check".

> **Superseded in part — no SDK ships the twins.** Python's and TypeScript's went the same
> way: `fora_sdk.testing` and `@fora-protocol/sdk/testing` are gone, and the twins live in each
> test harness, `sdk/python/tests/harness/acceptance.py` (built from RFC 8785 alone, with no SDK
> renderer) and `sdk/ts/tests/harness/acceptance.ts` (rendering through the SDK's
> `src/acceptance-render.ts`). So the module and export path below, and the tests that kept
> production code from importing them, describe the earlier layout; the harness boundary checks
> now keep production code away from the harness (AGENTS.md, "Test suites").

**Not a client seam either.** The pre-signing hook and raw mode shape the message a
conforming signer then signs. Neither makes the SDK produce a signature the protocol says a
signer refuses to make. An artifact a conforming party must refuse to produce is a different
kind of thing, so it lives where production code does not reach. In Go that is a test
package, named the way `net/http/httptest` is. In Python it is a module the package root
does not re-export, and in TypeScript an export path of its own. A test in each language
fails if production code imports it.

**Only the requester check is skipped.** It is the refusal the `refused` vectors record, so
what the twins produce is pinned byte for byte in all three languages. The other refusals
stay. Skipping them would reach inputs the shared vectors do not pin, such as an empty item
list or an empty item field. Python and TypeScript build those payloads by hand, and their
omission of an empty member is pinned only for the shapes the vectors carry.

**One renderer per language serves both.** The canonical renderer takes the requester check
as a parameter and runs it where the protocol's signer does. The protocol's signers pass
their check, and the test package passes an unexported one that admits any requester, so
nothing outside it can name the bypass. In Go the renderer and the other checks moved into
`sdk/go/internal/canonicalsign`. In Python they are private functions of `fora_sdk.core`, and
in TypeScript a module neither package manifest exports. Tests pin the text and the order of
every refusal; they passed before the move and after it.

**The Go purity guards follow the code.** The IO-leaf guard and the connect-free guards of
helpers and core used to scan one directory each, so the move took the renderer out of their
reach. They now scan every package of the module their package is built from, through other
packages too, and helpers' guards pin the canonical renderer among them, so code that moves
into an internal package stays guarded. The walk reads import specs with `go/parser` and
runs no go command.

The sentence in fora.proto is unchanged, because it describes a conforming signer and the
twins are not one: an acceptance they sign is one a conforming party must never send.

## The Python client can refuse a request the strict contract does not describe

A Python verb takes a plain dict as well as the generated request model, and the models
ignore a member they do not declare (`extra="ignore"` in `gen/python/wire/base.py`, the
forward-compatible choice for reading an answer). So a misspelled key passes the default
`validation="strict"` check, which is the generated model's field-level one, and is signed
and sent. A Connect server's JSON codec discards the unknown field, and the request is
served as if the key were absent. A harness whose negative test mutates a key then has a
test that passes while testing nothing.

`ClientConfig.strict_requests` closes that with two checks, and is off by default.

**A type gate where every message enters.** Every verb that takes a dict or a model copies
it once, before it stamps the envelope, and that copy is where the switch refuses anything
but the verb's own generated model. It runs before the verb resolves an endpoint, reads a
manifest or signs, so a refused message costs nothing. A model of another message is
refused there too, and the error names the model to pass.

**The strict check on the stamped message.** The gate cannot see what the client adds
itself: `ver`, the configured `requester`, the offers a purchase reflects, and the items
and acceptances it builds. So the message as stamped is checked just before it is signed,
against the published strict JSON Schema of the request message and the cross-field rules,
by the same check strict decoding runs on an answer. The generated model's own check does
not run the cross-field rules, so a catalog push whose term carries no price is now refused
locally rather than by the server.

**Not a value of `validation`.** `Validation` is mapped across the three SDKs with the same
two values, and the switch has no counterpart in Go or TypeScript. A Go verb takes the
generated message, which has no member the proto does not declare, and
`WithValidation(ValidationStrict)` runs its rules, cross-field ones included. A TypeScript
verb is typed with the request input types, so a misspelled key in an object literal does
not compile. A third Python value would make the mapped type diverge. The switch is
therefore a field of its own, independent of `validation`: turning `validation` off leaves
it in force.

**Off by default.** A dict is the common way to build a request. A purchase also reflects
each offer exactly as discovery returned it, so an offer from a newer minor version carries
a member this SDK does not know, and under the switch that purchase is refused. That is
right for a harness and wrong as a default.

**`RawBody` is exempt.** Raw mode exists to put on the wire a message the SDK would never
build, so the switch checks nothing about it and adds nothing to it.

**The refusal names the member.** A harness has to see which key was refused, so the
refusal carries the text strict decoding gives an answer: the path and the schema's
complaint, which quotes the member's name and, when a field breaks a rule, its value. A
reflected offer's member is the Exchange's text, and a strict client already gets the same
text when the discovery answer carrying that offer is refused. It is bounded by the read
cap that answer was read under, and quoted with escapes, so it cannot break a log line.

**The gap left.** A keyword argument that a generated model's constructor does not declare
is dropped by the model before the SDK sees it, so neither check can report it. A type
checker does: the models are dataclass transforms, so ty reports the unexpected keyword
argument, and mypy reports it through its Pydantic plugin. A model built with `model_construct` skips validation and still drops an
undeclared keyword, but it renders a nested value exactly as given. The check of the stamped
message therefore refuses an unknown member inside such a value.

## The delegation chain is one nested token with a fixed profile

The holder-bound JWT chain was specified loosely: linkage by the child's `jwk` header
alone, every claim optional except `cnf`, `alg` `EdDSA` only, no size or depth limit,
and placeholder tokens in the documentation that no test could verify. An Exchange
about to verify delegations for subscription-gated terms needs one profile a verifier
can be written from, so the profile is now normative on the authentication page, the
Go SDK carries the verifier, and the shared chain cases are derived from the page.

**The parent travels inside the child.** A child carries its complete signed parent in
the `fora_parent` claim. The alternative, a list of tokens the verifier re-links by
`jwk` and `cnf.jkt`, lets a child be presented under any parent whose `cnf.jkt` names
the same principal key, so one principal's grant from issuer A could carry a child
minted under issuer B's grant. Embedding the parent puts the parent's signature inside
the child's signed payload: a child is bound to one specific parent grant, and
verification is still offline, because every token the verifier needs is inside the
one it was given. The price is size, so the chain is at most four tokens and the
complete token at most 32768 bytes, a wire rule checked before any parsing and again
on every embedded parent before it is decoded.

**Required claims, and nothing unknown.** `iss`, `aud`, `cnf.jkt` and a finite `exp`
are required, and the protected header `typ` is `fora-delegation+jwt`. `aud` is
required because a token minted for one Exchange must not be presentable to another
that trusts the same issuer; it follows the Request recipient rule the `exchange`
field already uses, so the two identities are compared the same way. `exp` is
required because an open-ended grant has no bound a verifier can return. `typ` keeps
an access token or an ID token from the same issuer from being read as a delegation.
A claim the profile does not list is refused: the earlier text let a verifier skip a
claim the issuer marked advisory, which means the issuer decides what the verifier may
ignore; now vendor metadata travels only inside the signed `fora_advisory` object,
which may not carry the name of a profile claim. The clock leeway is one number, 60
seconds, with the comparisons written out, because two verifiers that disagree by a
second at a boundary disagree on the vectors.

**Intermediate issuers name their key.** A child's `iss` is the RFC 7638 thumbprint
of its own signing key, which is also the parent's `cnf.jkt`. Any other rule would
need an input the verifier does not have, a registry of intermediate identities; this
one is checkable from the chain alone, and it makes a child whose signature and key
linkage are valid but whose `iss` claims to be someone else a refusal.

**Trust is configured, never discovered.** The root verifies with a key the Exchange
has configured for the issuer's identity, on the subscription record that owns the
gated term. `Delegation.issuer` once pointed at an OIDC issuer URL for a JWKS lookup;
a token-supplied URL is the token choosing its own verifier, and a directory fetch is a
network dependency on the issuer at request time. Both are gone. `issuer` and
`principal_domain` are mirrors of the root's `iss`, the trust anchor's identity,
never an intermediate issuer, and establish nothing; the other plaintext fields mirror
the terminal token's effective grant and cannot widen it. Removing a key from the
record is the explicit withdrawal of trust; per-token revocation through
`revocation_uri` is not part of this profile.

**Caps are refused by the verifier of this release.** `fora_max_spend_cents`,
`fora_max_accesses` and `fora_quota_period` stay profile claims, but the Go verifier
meters nothing, so a chain that carries one is refused rather than the cap dropped,
which is what fail-closed means for a restriction. An Exchange that enforces caps
verifies them in its own step. A gated offer never expires later than the chain's
effective expiry, the earliest `exp` without leeway, which the verifier returns.

**The documentation shows real tokens.** Every documented token is a case in the
shared chain file, named on the line above its fence, and a conformance test verifies
it cryptographically under that case's inputs. A page can no longer show a chain that
does not verify.

## The delegation verifier checks Ed25519 itself, under either algorithm name

The holder-bound delegation profile accepts two protected-header `alg` values for one
key type: `EdDSA`, the polymorphic name RFC 8037 registered, and `Ed25519`, the
fully-specified name RFC 9864 registered in 2025 while marking `EdDSA` deprecated. Current
issuers (panva `jose` from 5.10, `joserfc`) emit `Ed25519`; older ones emit `EdDSA`. A
verifier that accepted only one name would refuse valid chains from the other half.

**go-jose cannot be the signature check.** The pinned go-jose v4 knows only `EdDSA`. A
token whose header says `Ed25519` is refused by its parser before any key is inspected,
even when `Ed25519` is placed in the allowed-algorithms list, and its main branch has no
such algorithm either. Rewriting the header to `EdDSA` before handing the token over would
change the signed bytes, so that is not an option.

**The check is small enough to own.** A compact JWS is three base64url segments; the
signing input is the first two joined by a dot; an Ed25519 signature is 64 bytes;
`crypto/ed25519` verifies it in one call. `helpers.VerifyDelegation` therefore splits the
token, reads the protected header, and verifies the signature with the standard library
over the original bytes, under either `alg` name. go-jose keeps the two jobs it does well:
it parses the protected `jwk` header, where its OKP decoder refuses any curve but Ed25519,
and it computes the RFC 7638 thumbprint through `helpers.Thumbprint`, as it already did.

**One verifier, in Go, for now.** The Exchange imports this verifier; the TypeScript and
Python ports are deferred and recorded as a decision in the parity matrix, so the gap is
visible rather than silent. The chain cases the Go tests replay are kept outside the
`*-vectors.json` convention until those ports exist, because that convention is a promise
of tri-language replay and the corpus-contract gate enforces it without exemption.


## A publisher's documents are files on its origin

An edge package used to carry a publisher's manifest and RSL file in its settings and
answer both addresses itself. That made two copies of the document that decides who may
sell a publisher's pages: the file the console handed over and the values in the package.
A publisher who edited the file changed nothing an agent or the Exchange read, and on
CloudFront which copy answered depended on which cache behavior the function was attached
to. A publisher's own `/rsl.txt` was hidden the same way, behind a 404 from the package.

So the edge serves no publisher document. GET and HEAD of exactly `/.well-known/fora.json`
and `/rsl.txt` go to the origin for every client, AI bots included, ahead of the bot check,
the licensed-path check and signed URL verification, and the origin's answer comes back
unchanged. A bot refused at an article is told to read that document, so it has to be able
to, whatever it calls itself. The match is exact, so the rule frees nothing else.

The reasons are the ones a single file gives. There is one copy, under the publisher's
control. It behaves the same on every CDN and cache-behavior layout. A publisher adds an
Exchange or changes a contributor by editing the file, with nothing to redeploy, and nothing
drifts when another network is added. The cost is that a publisher has to place the file,
which the console's last step asks for, and that an unreachable origin is a `502`: a
document the edge made up would say nothing about the domain.

Two things left the docs with it. `/provider/{domain}/fora.json` and
`/provider/{domain}/rsl.txt` were Exchange endpoints for an edge to fetch, and an edge was
their only reader. And no `fora-cli` ever drove the domain-verification challenge, and no
edge store ever answered it. The RPC pair itself stays in the contract, for deployments
that verify that way, and a publisher answering such a challenge places the token on its
origin like any other file.

## A profile's search filter keys are a file the page renders from

The fora-music-v1 filter keys lived only in a table on the profile page. An implementation
that needed them retyped them, and FORA Server did so in three places, which drifted to
different key sets. So the keys are one hand-written file,
`schemas/music/v1/music-v1.search-filters.schema.json`, and the page's table is rendered from
it by the `::profile-filters` directive, as the proto reference tables are rendered from the
descriptor.

The file is source, not generated. The keys are not in the proto, and the proto's generator
has nothing to derive them from. It sits outside `gen/`, whose JSON Schemas are one per wire
message and checked against the descriptor. It takes the form a Broker's deployment declares
its filter vocabulary in: a draft 2020-12 object whose properties are the keys, each with a
description, a type, a value pattern and examples, and `additionalProperties: false`, with no
`$id`, reference or `default`. A key that takes one value or a list is `type: ["string",
"array"]` with the same pattern on the string and on each item, so the file needs no `oneOf`.

Each key's value rule is derived from the offer schema's rule for the field it filters, and
a test in `sdk/go/profiles/music` holds them equal: the label, identifier, IPI and language
patterns, a pattern of the energy and parental-warning enums, the `minLength` of a record
label and a publisher name, the lower bounds of `music.bpm` and `music.duration_seconds`,
two release dates for the date range, and the boolean type. Every key that takes a list has
`minItems: 1`, and a key with no derived rule fails the test. The range bounds are written
as patterns, because a JSON Schema cannot compare two numbers in one string. A duration bound
is a plain decimal (`60`, `60.5`, `0.5`); `.5`, `5.` and an exponent such as `1e2` are not.
FORA Server's tag-based Broker reads a bound with Go's `ParseFloat`, which accepts all three,
so it is looser than the schema.

The SDK's registration-schema compiler refuses the file, with the verdict `unsafe_pattern`,
for eleven keys. The eight label keys use the Unicode classes `\p{Lu}`, `\p{Lt}` and `\p{Z}`,
because the label rule is defined over Unicode categories, and those classes are outside the
portable pattern alphabet. `music.language`, `music.release_date_range` and
`music.duration_seconds_range` quantify a group whose body repeats or branches, which the
compiler refuses as a backtracking risk. FORA Server loads a deployment's filter vocabulary
with that compiler, so it cannot load the file unchanged today. Widening the alphabet, or
loading the protocol's own file by another rule, is a decision for FORA Server, not for this
file. A test records the verdict, so a change in either is noticed.

The site publishes the file at `/schemas/music/v1/`, and the Go module embeds it in package
`schemas`. The offer schema's `$id`, `https://fora-protocol.org/schemas/music/v1/music-v1.schema.json`,
names the same directory, but that URL answers 404: the offer schema exists only as the code
block on the profile page, not as a file the route can serve.

## The SDKs offer no way to relax a check

An SDK's job is to refuse what the protocol refuses. A review of all three found places
where a caller, or a test that shipped as a public symbol, could turn a check off, and where
a caller's own HTTP client escaped checks that are not about the network. Two invariants
state what was wrong:

- **I1.** The SDK offers no way to relax any check.
- **I2.** A caller may supply its own HTTP client. Then only the transport guard is the
  caller's: the address check and TLS trust. Every protocol-level check still runs.

Go is the oracle, so the Go SDK moved first, and the ports follow it. This section records
what Go does, with the reason, and the decisions the ports copy.

**Removed.** The pre-signing hook and raw mode: both alter a message after the SDK's checks
ran, so a caller who needs an unsigned header adds it in its own transport below the signer,
and a deliberately bad message goes through the L1 signing transport. The offer-verification
mode (`Strict`, `Off`) and `RejectedOffer.Unsafe`: a `VerifiedOffer` comes only from a
`Verifier`, whose constructor is `NewVerifier(resolver, now)`. The validation switch: every
client and every server handler validates requests and answers, and a client that refuses its
own message reports it as `CallMalformed`. The verify gate: replaced by
`WithRequestKeyResolver`, where the application chooses only where a request's keys come from
and every `/fora.` request is still verified. `WithClientOptions` and `WithHandlerOptions`: a
raw `WithReadMaxBytes(0)` removed the read cap; the emit-unpopulated codec stays as its own
typed option. The optional replay store: every handler constructor panics without one. The
caller-supplied directory fetch: `CachedOfferKeyResolver` reads the directory itself, with the
checks a directory has, and screens it against that exchange's own revocation list. The
writers of the verified-signature context: they live in an internal package only the verify
face can import. The poll hooks of the revocation poller, and the deprecated scheme and port
options.

**Limits no option relaxes.** A caller can tighten each of these and cannot relax it: a
signature's lifetime is at most 24 hours (`MaxAcceptedSignatureLifetime`; Web Bot Auth signers
may choose a longer window than FORA's own five minutes, and the draft allows up to 24
hours, so 24 hours keeps that interop); the number of signatures on a request is at most the
Exchange's published `max_intermediary_hops`, or 8 when it sets none; a signature may be
created at most 300 seconds ahead of the verifier's clock. A zero clock is the wall clock, so
a verifier never skips freshness for want of one. A delivery proof's window is held to the same 24
hours (`pop_lifetime`). A directory response signature has its own, longer windows and is not
held to it. The replay store is told to keep a nonce until its signature expires (expires
plus one second, because the expiry is inclusive, minus now, and at least one second); a fixed
five minutes let a signature that lives longer be replayed once the store forgot it.

**Revocation is always screened.** A directory that sets a `revocation_url` on its own host
makes the resolver fail closed with `revocation_unevaluated` until the list has been read. A
`revocation_url` on another host names no channel (the protocol says a list named anywhere
else revokes nothing), so it neither revokes nor blocks. The offer-key cache reads each
exchange's own list and clamps its TTL to five minutes, so the answer a key was selected
under is never older.

**https everywhere a document is read or a signature is sent.** A document read requires
https on the first URL and on every hop, caps the hops at five and refuses credentials in a
target, on a client the caller supplied as on one the SDK built (the address check stays the
caller's). A directory reference is an https origin or a bare host. Every leg that signs, the
home Exchange, the Broker, a catalog and the operator plane, refuses a plaintext address:
the address stays the operator's, but a signature never goes out over plaintext. An internal
`http://` Exchange or admin listener stops working, and the way to run one is to terminate TLS
in front of it. The well-known key resolver dials its configured origin with no address
guard and a redirect off that origin through the guard. Settings of a base transport that
would turn TLS verification off (`InsecureSkipVerify`, `ServerName`, a key log, a clock, a
minimum below TLS 1.2) are reset on every transport the SDK builds over a caller's base;
client certificates and root sets are kept.

**Application interceptors run outside validation.** The stack is request-id, then the
application's interceptors, then strict decoding, then validation, so what an interceptor
does to a request is validated before it is signed.

**Not changed, and why.** The key, endpoint and registration-requirements resolvers stay
replaceable: they are trust inputs, and the endpoint rule re-runs on every answer. Strict
decoding stays off by default, because the protocol is additive and strict only tightens.
`ContentFetchOptions.dispatcher` is the documented own-client seam. The L1 verifiers
(`helpers.VerifyRequest`, `VerifyAgentBinding`) stay pure and keep no state: the replay check
belongs to the faces that hold a store.

**The Ed25519 verify hook, and Fastly.** TypeScript and Python let a caller replace the
Ed25519 verify function, for a runtime without WebCrypto Ed25519. A function that returns true
disables every signature check, so the hook goes in both. Python verifies with `cryptography`.
TypeScript keeps built-in support for the Fastly Compute runtime, which has no Ed25519 in
`crypto.subtle`, through a closed path:

- Verification is one internal function over raw bytes, `verifyEd25519(publicKey, signature,
  message)`, with the 32-byte public key as `Uint8Array`, never a `CryptoKey`. Every public
  verifier calls it and no public type, option or parameter names it. The functions that took
  a `CryptoKey` from a caller's key resolver (the signed-URL verifier's `resolveKey`) take raw
  key bytes instead.
- It uses `crypto.subtle` when the runtime supports Ed25519 there, and otherwise a verifier
  bundled with the package: `@noble/curves`' `ed25519.verify` with `zip215: false` (RFC 8032
  strict), a dependency pinned to an exact version in `sdk/ts/package.json`.
- The backend is chosen once per process by a probe that takes no input from the caller: it
  imports a fixed public key with `crypto.subtle.importKey("raw", ..., "Ed25519")`. Only a
  `NotSupportedError` selects the bundled verifier; any other failure is a refusal. No option,
  parameter, environment variable or global other than `crypto.subtle` is read.
- Tests: the offer, signed-URL, delivery-proof, request and directory-response corpora run in
  `tests/edge-fastly-ed25519.test.ts`'s sandbox, which hides Ed25519 from `crypto.subtle`, and
  must give the verdicts and refusal tokens they give on WebCrypto, byte for byte. The test
  counts the calls the sandbox refuses, so it also shows that the probe is made once, however
  many rows are verified, and that a probe that fails for any reason but "not supported" refuses
  every signature instead of falling back. `tests/no-replaceable-verifier.guard.test.ts` fails on
  an exported symbol whose type takes a function that verifies a signature. Signing primitives,
  which are custody, stay injectable.

**TypeScript, where it follows Go in its own way.** The ports copy Go's behavior; where the
language gives the same rule another shape, this is the shape.

- *Typed errors for a failed read.* Go's `CachedOfferKeyResolver` returns the error of a failed
  read. The TypeScript cache throws `DirectoryUnavailable` or `RevocationUnevaluated` for it
  (the `Verifier` already turns a throwing resolver into the rejection of that one offer), and
  resolves to `undefined` only for a directory with no active, non-revoked key, as the WBA key
  resolver does for an unknown thumbprint. The old rule that a resolver never throws existed because
  the `Verifier` had no `try`; it has one, and a token has to reach the caller.
- *Cross-field rules.* Go validates requests and answers with protovalidate, whose rules include the
  proto's CEL. The TypeScript client holds every request, after its generated schema, and every
  answer, before a verb reads it, to the same rules, found by walking the message's strict schema to
  every nested message that carries any. It does not refuse a field the contract does not describe:
  that is `strict`'s job.
- *Replay.* Every server face takes a `replayStore` and throws a `TypeError` without one, and passes
  `seenOrAdd` the seconds left until the signature expires, plus one, at least one. The Hono binding
  is the face of a delivery proof, which has no key resolver: it records the proof's keyid and
  signature, which `verifyAgentBinding` returns on a verified result.
- *Numbers that are not bounds.* A TypeScript number can be `NaN` or `Infinity`, which compare false
  against every cap. A limit that a caller may tighten (`maxSignatureAge`, `maxSignatures`) reads
  any value that is not a positive number as its default; a client's size and time options raise a
  `TypeError` for one when the client is built.

## Completing Web Bot Auth -01 in the Go SDK

The Go SDK moved to the `Signature-Agent` values of draft-ietf-webbotauth-httpsig-protocol-01
(WG-01) first. Finishing that move settled six points. The Python and TypeScript SDKs followed
in the same release with the values, the tokens and the trailing dot, and the last point below
says where they keep a rule's token; their directory reads, the fourth and fifth points,
follow.

**A refusal's token lives in its error.** The five `helpers` Signature-Agent errors are each a
`RefusalError` carrying the token of its rule, as `ErrSignatureLifetime` already was. Every site
that wraps one with `%w` reports the token with no edit, and `errors.Is` keeps matching, because the
error and its token are one value: a site cannot carry the error without its token. Before, the
tokens lived in test tables and in the Broker purchase check's own mapping, and each consumer of the
refusal kept its own list of errors, which a new rule had to be added to by hand. The reader of a
`Signature-Agent` value sits in an internal package below `helpers`, and so does the refusal type,
which `helpers` names `RefusalError`. The reader's package declares all five errors with their
tokens, which `helpers` exports under its own names, and the one predicate that says which
refusals are member rules. The predicate matches the errors with `errors.Is`, so a member error
counts wherever the chain carries it, under a refusal with another token too, as the lists of
errors it replaced did. The signers and the Broker purchase check share that one reader.

**A delivery proof answers one token for its member.** A proof reads its member with the request
verifier's reader, so the same rule refuses it and the member's error carries the same token. The
proof's refusal is still `bad_signature_agent` for every member rule, with `Accept-Signature`, for
the reason the next paragraph gives for the request's wire reason. The member's error stays the
refusal's cause (`PoPError.Err`), where `helpers.RefusalReason` reads the rule's token for the
verifier's log. Its answer carries that token and no rule: the proof's own refusal without that
cause, `delivery proof refused: bad_signature_agent`. Answering the four member tokens on a proof,
as a request's error carries them, was proposed and declined.

**The member rules share the coarse wire reason and message.** A refused member is answered
`SIGNATURE_INVALID`, the reason of a signature that does not verify, with `Accept-Signature`. A
value of its own for the four rules was proposed, since they share a remedy `Accept-Signature`
cannot state, and declined. `RequestAuthFailureReason` names what the caller does next, never
which check failed, and a reason per check or per family of checks would let anyone who reads
the open-source verifier tell from the typed reason which check stopped a request. For a refused
member the next step is the one for any invalid signature: send a valid one. The rule's token
stays in the error, where `helpers.RefusalReason` reads it for the server's log; in Go, a
`connectserver.WithOnReject` observer receives that error. The refusal's message follows: it is
the message of a signature that does not verify, because a message that named the rule would give
away what the typed reason withholds. `helpers.AnswerFor` states the answer to a refused member
once, this one for a request and the one the paragraph above gives for a proof, and
`connectserver.WriteReject` writes it. It is public because a server that verifies a request and
writes its own refusal must answer the same way: without it, such a server keeps its own list of
the member errors, which falls behind a new rule, or sends its own error's text, which names the
rule. `Accept-Signature` still marks a refusal that signing again
can fix: it states the components and the form the verifier requires, and no rule. A token string
beside the enum was declined too: clients branch on the typed reason, never on a string (see
"Failure as a typed contract: `ErrorDetail`, not strings").

**The directory proof is optional.** WG-01 Appendix B.1 lets a verifier use a key it resolved
from the directory itself whether or not the response carries valid proof. A request signature
covers the `Signature-Agent` member that names the directory, an offer names the Exchange and an
acceptance the requester whose directory holds its key, and TLS authenticates the host the
directory is fetched from, so a directory gains nothing by listing a key it does not hold; a
reader that dropped every key without a valid response signature only turned a lapsed
signature into an outage. The readers use every listed key and consult neither the response
signature nor its `Content-Digest`. Signers keep signing the response, which a verifier may
keep as evidence of what a directory published and check with `VerifyDirectoryResponse`.

**A JWK's `alg` is read.** RFC 7517 §4.4 makes a JWK's `alg` the algorithm the key is used
with, WG-01 §5.5.1 has the member follow it, and one key is used with one algorithm (RFC 8725
§3.1). A key whose `alg` is absent, empty, `EdDSA` (RFC 8037) or `Ed25519` (RFC 9864) is an
Ed25519 key, and a key with any other value is skipped as one of another `kty` is. The letter case
is ignored, so `ed25519`, which directories written to WG-00 carry, needs no case of its own. RFC
7517 makes `alg` case-sensitive, but `kty` and `crv` already make the key Ed25519, `alg` only sets
aside a key meant for another algorithm, and the JOSE registry admits no two names that differ only
in letter case, short of an exception its experts state (RFC 7518 §7.1.1). The reader lowercases the
value and compares it exactly: Unicode case folding would also accept U+017F for `s`, which
lowercasing in Python and TypeScript does not, and the three SDKs have to read the same keys. The
key is skipped and the directory still counts, as WG-01 §5.5.1 asks a verifier to reject a malformed
entry, not the directory.

**A trailing dot is not an origin.** `https://agent.example.` names the host
`https://agent.example` names. WG-01 §5.5 compares identifiers after an RFC 3986 normalization
that keeps the dot, so accepting it would give one key directory two identities. The rule for a
request recipient's host already refused it, and the `Signature-Agent` reader now does, for
every face that reads the value.

**The ports keep the rule's token on the verdict.** Python and TypeScript return a verdict where
Go returns an error, so the token that a Go error carries for the log needs a field of its own.
A request's server face answers a refused member with the reason `signature`, as Go answers
`SIGNATURE_INVALID`, and TypeScript's `VerifyVerdict.refusal` carries the rule's token beside it;
Python's `verify_request` reports the token as its reason. A delivery proof's `PopResult` keeps
`bad_signature_agent` as its reason and the member rule's token in `refusal`, which is where Go
keeps it in `PoPError.Err`. The field is for the verifier's log, as Go's error is, and an answer
built from the verdict reads `reason` and `Accept-Signature` alone. Each SDK states each token
once: a Python error class carries its token, and a TypeScript `Refusal` kind is the token, so
no table maps a Signature-Agent refusal to its token. `pop-vectors.json` records the member rule's token beside
the outcome, so the three SDKs are held to the same token.
