// Package helpers is the FORA SDK low-tier L1: stateless protocol helpers
// built directly on the L0 generated wire types (github.com/FORA-Protocol/protocol/gen/go).
//
// # Layering (reference-implementation ADR-020)
//
//	L0  generated wire types          gen/go/fora/v1, gen/go/vocab/*   (consumed, never rebuilt)
//	L1  stateless protocol helpers    THIS PACKAGE                     (no IO, no state, no transport)
//	L2  transport-neutral core + Connect bindings  (state injected)
//	                                  sdk/go/core; sdk/go/connect (client), sdk/go/connectserver (server)
//	L3  framework adapters            separate packages                (convert, never replace)
//
// L1 owns exactly the protocol mechanics that are defined by the spec, are
// stateless / single-operation, and have two or more consumers (the inclusion
// test, reference-implementation ADR-020 §3): RFC 9421 request signing and verification, RFC 7638 JWK
// thumbprints, signed-URL signing/verification and proof-of-possession, money
// (canonical decimal string) parsing and formatting, the reference-implementation ADR-019 ErrorDetail
// mapping, idempotency-key minting, scope/subscription plumbing, the cross-field
// CEL validation rules, license-term canonicalisation with the ingest-tier
// registry-membership and coherence checks a publisher runs before pushing, and
// the KeyResolver abstraction with a well-known default. A shared error vocabulary
// qualifies too: RefusalError carries a reason token of sdk/parity/reasons.json,
// which the tiers above report their refusals with and the three SDKs share.
//
// # What L1 never does
//
// L1 never owns state, never custodies a secret, and never performs transport.
// Keys arrive through the Signer interface (which may be a KMS the SDK cannot
// read); verifying keys arrive through an injected KeyResolver. Everything in
// this package is a pure function over its inputs or a small value type — it is
// safe to share across goroutines and trivial to unit-test, and it is the same
// code the Go services and external Go implementors build on; the TypeScript and
// Python SDKs mirror it against the shared corpora. The request signatures, the
// key thumbprints, the well-known documents and the offer and URL signing were
// service-internal code before; this package makes them one reusable surface, and
// the crypto is kept byte-identical across the move (reference-implementation
// ADR-020 §8).
package helpers
