// The words an offer is read in: use labels, enum values, prices, obligations, quotas
// and the controls an offer opens. offer-outline.mjs walks the offer with them and
// re-exports each. Pure: no DOM, no markup.

import { USE_LABELS } from "./terms-vocab.mjs";

/**
 * Canonical proto-JSON, as the Exchange sends it. fora.v1 owns the shape, and the
 * outline reads whatever arrives, so the type stays open.
 * @typedef {any} ProtoJson
 */

/** Enum prefixes proto-JSON emits, longest first so the match is unambiguous. */
const ENUM_PREFIXES = [
	"OBLIGATION_TRIGGER_",
	"OBLIGATION_KIND_",
	"RESTRICTION_KIND_",
	"DELIVERY_METHOD_",
	"PRICING_MODEL_",
	"TERM_SEMANTICS_",
	"RESOURCE_MUTABILITY_",
	"INGESTION_SOURCE_",
	"QUOTA_WINDOW_",
	"SIGNATURE_ALGORITHM_",
];

/**
 * A use token as a reader sees it.
 * @param {string} token
 */
export function useLabel(token) {
	if (USE_LABELS[token]) return USE_LABELS[token];
	return humanise(token);
}

/**
 * Whether a string is a proto-JSON enum value. They are SCREAMING_SNAKE and
 * always carry at least one underscore, which is what separates them from an
 * ordinary all-caps word like a title or a currency code.
 * @param {unknown} value
 */
export function isEnumValue(value) {
	return /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(String(value ?? ""));
}

/**
 * A field name, or any token, as words.
 * @param {unknown} token
 */
export function humanise(token) {
	const text = String(token ?? "")
		.replace(/[-_]+/g, " ")
		.trim();
	return text === "" ? "" : text.charAt(0).toUpperCase() + text.slice(1);
}

/**
 * Join a list the way a sentence does: "a, b and c".
 * @param {string[]} items
 */
export function sentenceList(items) {
	const parts = items.filter((item) => item !== "");
	if (parts.length === 0) return "";
	if (parts.length === 1) return parts[0];
	return `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
}

/**
 * An enum value as words: DELIVERY_METHOD_DIRECT reads "direct". A value whose
 * prefix this module does not know still reads, just with more of it.
 * @param {unknown} value
 */
export function enumLabel(value) {
	const text = String(value ?? "");
	if (!isEnumValue(text)) return text;
	const prefix = ENUM_PREFIXES.find((candidate) => text.startsWith(candidate));
	const rest = prefix ? text.slice(prefix.length) : text;
	if (rest === "" || rest === "UNSPECIFIED") return "not stated";
	return rest.toLowerCase().replace(/_/g, " ");
}

/**
 * The metering unit as a price reads it.
 *
 * The registered pricing units are plural -- "accesses", "fetches", "pages" --
 * because they count what was metered. A unit price talks about one of them,
 * so "EUR 0.02 per accesses" has to become "per access". The token itself is
 * untouched; this is display text, the same as a use label.
 * @param {unknown} token
 */
export function singularUnit(token) {
	const text = String(token ?? "")
		.trim()
		.replace(/-/g, " ");
	if (text === "") return "";
	if (/(?:ch|sh|s|x|z)es$/.test(text)) return text.slice(0, -2);
	if (/[^s]s$/.test(text)) return text.slice(0, -1);
	return text;
}

/**
 * A timestamp as a reader sees it, from the RFC 3339 proto-JSON emits.
 * @param {unknown} value
 */
export function timeLabel(value) {
	const text = String(value ?? "");
	const at = new Date(text);
	if (Number.isNaN(at.getTime())) return text;
	return `${at.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

/**
 * The head and tail of a long opaque value, so it is recognisable but short.
 * @param {unknown} value
 * @param {number} [keep]
 */
export function abbreviate(value, keep = 8) {
	const text = String(value ?? "");
	return text.length <= keep * 2 + 1 ? text : `${text.slice(0, keep)}…${text.slice(-4)}`;
}

/**
 * The restriction that names the uses, or the first one a term carries.
 * @param {ProtoJson} term
 * @returns {ProtoJson}
 */
function functionRestriction(term) {
	const restrictions = Array.isArray(term?.restrictions) ? term.restrictions : [];
	return (
		restrictions.find((/** @type {ProtoJson} */ r) => r?.kind === "RESTRICTION_KIND_FUNCTION") ?? restrictions[0] ?? {}
	);
}

/**
 * What a term allows and refuses, in one sentence.
 * @param {ProtoJson} term
 */
export function conditionSentence(term) {
	const functions = functionRestriction(term);
	const permitted = (Array.isArray(functions.permitted) ? functions.permitted : []).map(useLabel);
	const prohibited = (Array.isArray(functions.prohibited) ? functions.prohibited : []).map(useLabel);

	/** @type {string[]} */
	const clauses = [];
	if (permitted.length) clauses.push(`${sentenceList(permitted)} allowed`);
	if (prohibited.length) clauses.push(`${sentenceList(prohibited)} not allowed`);
	if (clauses.length === 0) return "no use restrictions stated";
	return clauses.join("; ");
}

/**
 * What the term costs, in one line.
 * @param {ProtoJson} pricing
 */
export function priceSentence(pricing) {
	if (!pricing || typeof pricing !== "object") return "not stated";
	if (pricing.model === "PRICING_MODEL_FREE") return "free";

	const model = enumLabel(pricing.model);
	const amount = [pricing.currency, pricing.rate].filter(Boolean).join(" ");
	if (amount === "") return model || "not stated";
	if (pricing.unit) return `${amount} per ${singularUnit(pricing.unit)}`;
	return model === "flat" ? `${amount}, flat fee` : amount;
}

/**
 * When an obligation bites, spelled out.
 * @type {Record<string, string>}
 */
const OBLIGATION_TRIGGERS = {
	OBLIGATION_TRIGGER_ON_USE: "on every use",
	OBLIGATION_TRIGGER_ON_PUBLICATION: "on publication",
	OBLIGATION_TRIGGER_ON_REQUEST: "on request",
};

/**
 * One obligation, as a line.
 * @param {ProtoJson} obligation
 */
export function obligationSentence(obligation) {
	const kind = enumLabel(obligation?.kind);
	const trigger = OBLIGATION_TRIGGERS[obligation?.trigger] ?? enumLabel(obligation?.trigger);
	const detail = typeof obligation?.detail === "string" ? obligation.detail.trim() : "";
	const head = [kind, trigger].filter((part) => part && part !== "not stated").join(" ");
	return detail === "" ? head : `${head} — ${detail}`;
}

/**
 * One quota, as a line.
 * @param {ProtoJson} quota
 */
export function quotaSentence(quota) {
	const metric = humanise(quota?.metric).toLowerCase();
	const limit = (quota?.limit ?? quota?.limit === 0) ? String(quota.limit) : "";
	const window = enumLabel(quota?.window);
	const head = [limit, metric].filter(Boolean).join(" ");
	return window && window !== "not stated" ? `${head} per ${window}` : head;
}

/**
 * The terms the Exchange resolved, in the shape the controls hold them.
 *
 * When a site publishes an RSL license the service reads its terms and builds the
 * offer from them, so the controls open on what the publisher already states
 * rather than on a default they never chose. Returns null when the offer
 * carries no term to read.
 * @param {ProtoJson} offer
 * @param {string[]} offeredUses
 */
export function resolvedControls(offer, offeredUses) {
	const term = Array.isArray(offer?.terms) ? offer.terms[0] : null;
	if (!term || typeof term !== "object") return null;

	const functions = functionRestriction(term);
	const permitted = new Set(Array.isArray(functions.permitted) ? functions.permitted : []);

	// An offer states its price once, in Offer.pricing; the term it sells
	// carries none, so the price is read from the offer alone.
	const pricing = offer.pricing ?? {};
	const paid = pricing.model && pricing.model !== "PRICING_MODEL_FREE";

	return {
		pricingModel: paid ? "per_unit" : "free",
		rate: paid && pricing.rate ? String(pricing.rate) : "",
		permittedFunctions: offeredUses.filter((token) => permitted.has(token)),
		attributionRequired: (Array.isArray(term.obligations) ? term.obligations : []).some(
			(/** @type {ProtoJson} */ o) => o?.kind === "OBLIGATION_KIND_ATTRIBUTION",
		),
	};
}
