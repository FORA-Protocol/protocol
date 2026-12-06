// The verdict types of offer verification and the brand that only a verified offer carries (see verifier.ts).

// The module-private brand, which the VerifiedOffer type names.
const VERIFIED_BRAND: unique symbol = Symbol("fora.core.VerifiedOffer");

/**
 * VerifiedOffer wraps an offer that passed the core's fail-closed verification (genuine exchange signature, not
 * expired) — OR was surfaced under mode "off" / RejectedOffer.unsafe(). The core mints it as a frozen instance
 * of a module-private class, and isVerifiedOffer accepts only a value that carries that class's private offer
 * field: a literal without the brand is not assignable to one, and a copy (a spread, structuredClone, or a clone
 * that keeps the prototype) carries none, so the purchase verbs refuse it as no_offer. Like unsafe(), code that
 * reaches the class through an instance's constructor can still mint one for any offer; the Exchange verifies
 * every offer's signature. It holds its own copy of the offer it was minted from, and `offer` returns a copy of
 * that, so neither the offer the caller passed in nor one it reads out can change what a purchase sends.
 */
export interface VerifiedOffer {
	readonly [VERIFIED_BRAND]: true;
	readonly offer: unknown;
}

/**
 * RejectedOffer is an offer the Verifier could NOT accept: the wrapped offer plus
 * the reason it failed. It is VISIBLE (the app learns which offers failed and why)
 * but not directly executable — acting on it requires the explicit .unsafe()
 * escape.
 */
export interface RejectedOffer {
	readonly offer: unknown;
	readonly reason: string;
	/** The shared reason token (sdk/parity/reasons.json) of the refusal, or "" when the refusal is
	 * not one the vocabulary names. */
	readonly token: string;
	/** The single, audit-visible escape hatch: mint an executable VerifiedOffer. */
	unsafe(): VerifiedOffer;
}

/**
 * Result is the fail-closed {verified, rejected} contract every discover/resolve
 * call returns. Neither list is silently dropped. Canonical cross-language shape
 * (mirror sdk/go core.Result).
 */
export interface Result {
	verified: VerifiedOffer[];
	rejected: RejectedOffer[];
}

// The shape both discovery verbs return.
//
// A discovery call is per-URI: an agent asks about several resources at once and the
// answer comes back grouped, one group per requested URI, each either carrying offers or
// carrying a typed reason it carries none. A flat list cannot express that. It has
// nowhere to put the reason, and a refused URI vanishes entirely — its group holds no
// offer, so nothing survives to say which resource was refused or why.
//
// That distinction is the point of the vocabulary: "not in the catalogue" means give up,
// "temporarily unavailable" means retry later, and "content blocked" means never retry.
// Flattened, all three read as "found nothing".
//
// The fail-closed {verified, rejected} split is preserved inside each group, through the
// same Verifier — not a second verification path.

/**
 * OfferGroupResult is one requested URI's answer (mirror sdk/go core.OfferGroupResult).
 *
 * `absenceReason` is undefined when the responder stated no reason — a legitimate
 * answer, not an omission: where the existence of a resource must itself stay hidden, a
 * responder MAY withhold the reason rather than confirm the resource exists. The Go
 * oracle keeps a pointer to tell that apart from the unspecified enum value; here the
 * generated enums carry no `*_UNSPECIFIED` member at all, so a present value is always a
 * real reason and undefined is the only way to say nothing.
 */
export interface OfferGroupResult {
	readonly uri: string;
	readonly result: Result;
	readonly absenceReason?: string;
	readonly discoveryMethod?: string;
	/**
	 * The restriction axes that drove a convenience pre-filter, when the absence reason
	 * is a restriction filter. Advisory diagnostics, not an enforcement verdict — but
	 * they tell an agent which axis to vary on a retry.
	 */
	readonly restrictionFilters: string[];
}

/** DiscoveryResult is what discover and resolve return (mirror sdk/go core.DiscoveryResult). */
export interface DiscoveryResult {
	/** One entry per requested URI, in the order the responder returned. */
	readonly groups: OfferGroupResult[];
	/**
	 * Why the CALL as a whole yielded nothing. Set only on that path — when any group
	 * carries offers it stays undefined, and the per-URI causes ride on each group
	 * instead. Only a Broker resolve can set it: an Exchange's own discovery response has
	 * no whole-call reason field.
	 */
	readonly absenceReason?: string;
	/**
	 * Canonical domain of the responding Exchange. Empty from a Broker resolve, whose
	 * response names no single Exchange — each offer carries its own issuing domain.
	 */
	readonly exchange: string;
	/**
	 * The caller's rate-limit standing, when the responder reported it, so an agent can
	 * throttle before a fan-out meets a hard limit. Undefined from a Broker resolve.
	 */
	readonly rateLimit?: Record<string, unknown>;
}

/**
 * Every verified offer across all groups, for a caller that does not care which URI an
 * offer answers.
 *
 * A free function rather than a method, unlike the Go and Python faces: DiscoveryResult
 * here is a plain record — what the client hands back after parsing — and putting
 * methods on the interface would force every hand-built literal to supply them. Same
 * contract, spelled the way this language spells it.
 *
 * A convenience over `groups`, never a substitute. A URI that was REFUSED contributes
 * nothing here — it has no offer to contribute — so a caller reading only this cannot
 * tell a refusal from a resource it never asked about. That is exactly the information
 * `groups` exists to keep.
 */
export function verifiedOffers(result: DiscoveryResult): VerifiedOffer[] {
	return result.groups.flatMap((g) => g.result.verified);
}

/**
 * Every rejected offer across all groups, with the reason each failed. The same caveat as
 * {@link verifiedOffers} applies: a URI that yielded no offers at all is not a rejection
 * and appears only in `groups`.
 */
export function rejectedOffers(result: DiscoveryResult): RejectedOffer[] {
	return result.groups.flatMap((g) => g.result.rejected);
}

// MintedOffer is the module-private class of every VerifiedOffer. isInstance checks for its #offer field, which
// no spread or Object.defineProperty on a frozen instance can reach; structuredClone is the runtime's deep copy.
class MintedOffer implements VerifiedOffer {
	readonly [VERIFIED_BRAND] = true as const;
	readonly #offer: unknown;
	constructor(offer: unknown) {
		this.#offer = structuredClone(offer);
		Object.freeze(this);
	}
	get offer(): unknown {
		return structuredClone(this.#offer);
	}
	static isInstance(value: unknown): value is MintedOffer {
		return typeof value === "object" && value !== null && #offer in value;
	}
}

// mintVerified is where the core mints a VerifiedOffer (the class is not exported).
export function mintVerified(offer: unknown): VerifiedOffer {
	return new MintedOffer(offer);
}

export function makeRejected(offer: unknown, reason: string, token = ""): RejectedOffer {
	return { offer, reason, token, unsafe: () => mintVerified(offer) };
}

/** Runtime check that value is an instance the core's VerifiedOffer class constructed, not a copy of one. */
export function isVerifiedOffer(value: unknown): value is VerifiedOffer {
	return MintedOffer.isInstance(value);
}
