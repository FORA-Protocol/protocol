// sdk/ts/core — the transport-neutral L2 core (Verifier + {verified, rejected} + the
// VerifiedOffer the core mints). Mirror of sdk/go/core, translated to idiomatic TS. It imposes
// NOTHING beyond the WHATWG Fetch/WebCrypto web standard — no Hono, no Connect-ES. Framework
// bindings (sdk/ts/hono) depend one-directionally on this core, never the reverse.
//
// The Verifier splits received offers into {verified, rejected} by ed25519-
// verifying the canonical offer signature. The signed payload is RFC 8785 JCS
// over the canonical proto-JSON of the offer with signature/signature_algorithm
// cleared (docs/design-history.md, "Canonical signing: JCS over proto-JSON"):
//
//     signed_payload = JCS(protojson(offer with sig+alg cleared))
//
// so the core reproduces the exact signed bytes without a protobuf binary codec.
//
// VerifiedOffer is the TS analogue of the Go compile guard (unexported field + no exported
// constructor); its comment states what it guarantees.

import canonicalize from "canonicalize";
import { utf8Bytes } from "../src/base64url.ts";
import { hexToBytes } from "../src/hex.ts";
import { checkMeteredEstimate, checkOfferTermsUnpriced } from "../src/money.ts";
import { refusalReason } from "../src/refusal.ts";
import { makeRejected, mintVerified, type OfferGroupResult, type Result } from "./verified-offer.ts";
import { ed25519Verify } from "./verify-request.ts";

export type { DiscoveryResult, OfferGroupResult, RejectedOffer, Result, VerifiedOffer } from "./verified-offer.ts";
export { isVerifiedOffer, rejectedOffers, verifiedOffers } from "./verified-offer.ts";

// OFFER_SIGNATURE_ALGORITHM is the JOSE/JWA algorithm identifier advertised on
// signed offers. Always
// EdDSA for Ed25519 (mirror helpers.OfferSignatureAlgorithm).
export const OFFER_SIGNATURE_ALGORITHM = "EdDSA";

// Mode selects offer-verification strictness. "strict" (the default) is
// fail-closed: an offer that does not verify against the exchange's offer-signing
// key lands in rejected and cannot reach execute. "off" is the single, loud,
// named opt-out — it surfaces every offer as verified WITHOUT checking a signature.
export type Mode = "strict" | "off";

/**
 * OfferKeyResolver resolves an exchange identity to its raw 32-byte Ed25519
 * offer-signing public key. Injected — the core owns no key state. Returns
 * undefined when no key is known for the exchange (→ fail-closed reject under
 * strict).
 */
export interface OfferKeyResolver {
	resolve(exchange: string): Promise<Uint8Array<ArrayBuffer> | undefined>;
}

/**
 * Ed25519 verify primitive: (publicKey, signature, message) -> valid?. Injected
 * so a non-WebCrypto runtime can supply its own without changing the byte
 * contract. Defaults to WebCrypto crypto.subtle. Byte params are
 * `Uint8Array<ArrayBuffer>` (never SharedArrayBuffer-backed) so the default can
 * hand them to WebCrypto's BufferSource without casts.
 */
export type Ed25519Verify = (
	publicKey: Uint8Array<ArrayBuffer>,
	signature: Uint8Array<ArrayBuffer>,
	message: Uint8Array<ArrayBuffer>,
) => Promise<boolean>;

const defaultVerifyEd25519: Ed25519Verify = ed25519Verify;

// stringOr returns a wire string, or the fallback. A responder that sent the wrong JSON
// type for an enum or a URI has said nothing usable, and reading it as its own text
// would put an unvalidated value where a typed reason belongs.
function stringOr<T extends string | undefined>(value: unknown, fallback: T): string | T {
	return typeof value === "string" ? value : fallback;
}

// stringList returns the string members of a wire array; anything else contributes
// nothing.
function stringList(value: unknown): string[] {
	return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
}

/**
 * canonicalOfferPayload reproduces the signed bytes: clear signature +
 * signature_algorithm from the offer's canonical proto-JSON, then apply RFC 8785
 * JCS. MUST stay byte-identical to the Go oracle (helpers.CanonicalOfferBytes).
 * The offer is already canonical proto-JSON (snake_case, enums-as-names,
 * omit-unpopulated) — the core only clears the two signature fields and re-JCS-es.
 */
export function canonicalOfferPayload(offer: Record<string, unknown>): Uint8Array<ArrayBuffer> {
	const stripped: Record<string, unknown> = { ...offer };
	delete stripped.signature;
	delete stripped.signature_algorithm;
	const jcs = canonicalize(stripped);
	if (jcs === undefined) throw new Error("fora/core: offer is not JSON-serializable");
	return utf8Bytes(jcs);
}

/**
 * Verifier runs the per-offer authenticity + freshness check, keyed through the
 * injected KeyResolver. It is PURE apart from the resolver IO — no state, no clock
 * beyond the injected now. Transport-neutral: any Fetch/WebCrypto consumer composes
 * it directly, without any framework binding.
 */
export class Verifier {
	constructor(
		private readonly mode: Mode,
		private readonly resolver: OfferKeyResolver,
		private readonly now: () => number,
		private readonly verifyEd25519: Ed25519Verify,
	) {}

	/**
	 * sort splits offers into verified and rejected per the configured mode. Under
	 * "off" every offer is surfaced verified with no check. Under "strict" each offer
	 * is verified against its resolved exchange key and its expiry — a failure of
	 * either lands it in rejected with the reason.
	 */
	async sort(offers: unknown[]): Promise<Result> {
		const result: Result = { verified: [], rejected: [] };
		for (const offer of offers) {
			if (this.mode === "off") {
				result.verified.push(mintVerified(offer));
				continue;
			}
			// The copy is what is checked and what the VerifiedOffer is minted from, so the
			// caller's own offer can change while the check awaits without changing what
			// was verified.
			const held = structuredClone(offer);
			const refusal = await this.check(held);
			if (refusal === undefined) {
				result.verified.push(mintVerified(held));
			} else {
				result.rejected.push(makeRejected(offer, refusal.reason, refusal.token));
			}
		}
		return result;
	}

	/**
	 * sortGroups verifies every group's offers through THIS Verifier and returns the
	 * per-URI results, preserving each group's URI and its typed reasons (mirror sdk/go
	 * `Verifier.SortGroups`).
	 *
	 * One Verifier sorts every group deliberately: it is stateless apart from the
	 * injected resolver and clock, so a fresh one per group would mean N resolver caches
	 * and N clock readings for a single logical answer.
	 *
	 * A non-object element is SKIPPED rather than surfaced as an empty URI: it is not a
	 * group with no offers, it is nothing at all, and inventing an answer the responder
	 * never gave is worse than dropping a malformed one.
	 */
	async sortGroups(groups: readonly unknown[]): Promise<OfferGroupResult[]> {
		const out: OfferGroupResult[] = [];
		for (const group of groups) {
			if (typeof group !== "object" || group === null || Array.isArray(group)) {
				continue;
			}
			const rec = group as Record<string, unknown>;
			const offers = rec.offers;
			// The two optional reasons are OMITTED when the responder gave none, rather
			// than set to undefined: under exactOptionalPropertyTypes those are different
			// facts, and "the responder said nothing" is the one being preserved.
			const absenceReason = stringOr(rec.absence_reason, undefined);
			const discoveryMethod = stringOr(rec.discovery_method, undefined);
			out.push({
				uri: stringOr(rec.uri, ""),
				result: await this.sort(Array.isArray(offers) ? offers : []),
				...(absenceReason !== undefined ? { absenceReason } : {}),
				...(discoveryMethod !== undefined ? { discoveryMethod } : {}),
				restrictionFilters: stringList(rec.restriction_filters),
			});
		}
		return out;
	}

	// offerKey resolves the exchange's offer-signing key, or the reason there is none.
	private async offerKey(exchange: string): Promise<{ key: Uint8Array<ArrayBuffer> } | { reason: string }> {
		const none = `no offer-signing key for exchange ${JSON.stringify(exchange)}`;
		// A resolver that THROWS rejects this offer and nothing else. The shipped
		// resolvers raise on a network failure, and on a Broker fan-out the exchange comes
		// off a relayed offer — so one Exchange whose key endpoint hangs would otherwise
		// deny the agent every offer in the response, as an untyped exception out of a
		// call that promises a typed one. Go returns the resolver's error as this offer's
		// rejection reason and moves on.
		let key: Uint8Array<ArrayBuffer> | undefined;
		try {
			key = await this.resolver.resolve(exchange);
		} catch (cause) {
			return { reason: `${none}: ${cause instanceof Error ? cause.message : String(cause)}` };
		}
		return key ? { key } : { reason: none };
	}

	// check verifies a single offer: resolve the exchange offer-signing key, verify
	// the JCS signature, enforce the not-in-the-past expiry, require the offer's term
	// to carry no pricing, and require an estimate a metered offer states to be
	// positive. Any step
	// failing rejects the offer (fail-closed) — including an unresolvable key.
	private async check(offer: unknown): Promise<{ reason: string; token: string } | undefined> {
		if (typeof offer !== "object" || offer === null) return { reason: "offer is not an object", token: "" };
		const rec = offer as Record<string, unknown>;
		const exchange = typeof rec.exchange === "string" ? rec.exchange : "";
		const found = await this.offerKey(exchange);
		if ("reason" in found) return { reason: found.reason, token: "" };
		const pub = found.key;

		const sigHex = typeof rec.signature === "string" ? rec.signature : "";
		const sig = hexToBytes(sigHex);
		if (!sig) return { reason: "offer signature is not valid hex", token: "bad_signature_hex" };

		const payload = canonicalOfferPayload(rec);
		const valid = await this.verifyEd25519(pub, sig, payload);
		if (!valid) return { reason: "offer signature invalid", token: "offer_signature_invalid" };

		if (this.expired(rec)) return { reason: "offer expires_at is in the past", token: "offer_expired" };
		return termsRefusal(rec);
	}

	// expired mirrors the Go oracle (core.Verifier.expired), fail-closed: an offer
	// with no expires_at, or one whose expires_at cannot be parsed, is treated as
	// EXPIRED — FORA offers are minted now+TTL, so a missing/broken bound is
	// malformed bearer state, never an eternal grant. A present bound is inclusive
	// at now (strictly-before is expired). The wire form is UTC, so an offset-less
	// instant is read as UTC, not host-local.
	private expired(rec: Record<string, unknown>): boolean {
		const expiresAt = rec.expires_at;
		if (typeof expiresAt !== "string") return true;
		const ms = parseUtcMillis(expiresAt);
		if (Number.isNaN(ms)) return true;
		return ms < this.now();
	}
}

// termsRefusal is the reason an offer's terms are refused, or undefined when they are fine.
function termsRefusal(rec: Record<string, unknown>): { reason: string; token: string } | undefined {
	// An offer states its price once, in Offer.pricing; a term carrying a second
	// copy could disagree with it (fora.proto Offer).
	// A metered offer may state no estimate, but one it states is positive: a
	// zero estimate would fix a ceiling of nothing (fora.proto Offer).
	for (const check of [checkOfferTermsUnpriced, checkMeteredEstimate]) {
		try {
			check(rec);
		} catch (cause) {
			return {
				reason: cause instanceof Error ? cause.message : String(cause),
				token: refusalReason(cause),
			};
		}
	}
	return undefined;
}

// parseUtcMillis parses an RFC 3339 instant as UTC epoch-millis. An instant with
// no timezone designator (no trailing Z / ±hh:mm) is read as UTC — the protobuf
// Timestamp wire form is always UTC — rather than host-local, which is what
// Date.parse would silently assume and which diverges from Go/Python.
function parseUtcMillis(s: string): number {
	const hasTz = /[zZ]$|[+-]\d{2}:?\d{2}$/.test(s);
	return Date.parse(hasTz ? s : `${s}Z`);
}

/** Options for createVerifier (all injected — the core owns no state). */
export interface VerifierOptions {
	resolve: (exchange: string) => Promise<Uint8Array<ArrayBuffer> | undefined>;
	now: () => number;
	verifyEd25519?: Ed25519Verify;
}

/**
 * createVerifier is the transport-neutral constructor. Mirror of sdk/go
 * core.NewVerifier: the verification mode, offer KeyResolver, and clock are all
 * injected; the Ed25519 primitive defaults to WebCrypto.
 */
export function createVerifier(mode: Mode, opts: VerifierOptions): Verifier {
	const resolver: OfferKeyResolver = { resolve: opts.resolve };
	return new Verifier(mode, resolver, opts.now, opts.verifyEd25519 ?? defaultVerifyEd25519);
}
