// The offer an agent receives, as an outline a person can read.
//
// The Exchange answers an agent with an Offer (fora.v1.Offer): the resource,
// what may be done with it, what it costs and who signed for it. That message
// is what this page shows -- not the catalog record the ingest side stores,
// which answers a different question and is nobody's job to read here.
//
// The walk is driven by the offer itself rather than a fixed list of fields, so
// everything the Exchange sends is on screen and a field added to the message
// later appears without a change here. A handful of fields read better as prose
// than as data, and those are the ones this module knows by name.
//
// Pure: it takes the offer as canonical proto-JSON and returns plain nodes.
// Nothing here builds markup.

import {
	abbreviate,
	conditionSentence,
	enumLabel,
	humanise,
	isEnumValue,
	obligationSentence,
	priceSentence,
	quotaSentence,
	sentenceList,
	timeLabel,
} from "./offer-sentences.mjs";

/** @typedef {import("./offer-sentences.mjs").ProtoJson} ProtoJson */

// The words live in offer-sentences.mjs; this module has always been where callers import them.
export {
	abbreviate,
	conditionSentence,
	enumLabel,
	humanise,
	isEnumValue,
	obligationSentence,
	priceSentence,
	quotaSentence,
	resolvedControls,
	sentenceList,
	singularUnit,
	timeLabel,
	useLabel,
} from "./offer-sentences.mjs";

/**
 * One line of the outline: a label with a value or with children, or a bare value.
 * @typedef {object} OutlineNode
 * @property {string} [label]
 * @property {string | undefined} [value]
 * @property {OutlineNode[]} [children]
 */

/** @typedef {(key: string, value: ProtoJson, source: ProtoJson) => OutlineNode | null | undefined} FieldRenderer */

/** Field names as a reader sees them. Anything missing falls back to the name. */
/** @type {Record<string, string>} */
const FIELD_LABELS = {
	// Offer
	offer_id: "offer id",
	title: "title",
	pricing: "price",
	delivery_method: "delivery",
	reporting: "reporting",
	expires_at: "expires",
	identity: "identity",
	exchange: "sold by",
	signature: "signature",
	signature_algorithm: "signed with",
	subscription_id: "subscription",
	iab_categories: "IAB categories",
	attestations: "attestations",
	data_as_of: "data as of",
	subscription_quota: "subscription quota",
	previews: "previews",
	terms: "terms",
	ext: "extensions",
	ext_critical: "critical extensions",
	// LicenseTerm
	license: "license",
	semantics: "semantics",
	restrictions: "condition",
	quotas: "quotas",
	obligations: "obligation",
	scopes: "scopes",
	part_label: "part",
	// ResourceIdentity
	canonical_url: "canonical url",
	doi: "DOI",
	iptc_guid: "IPTC GUID",
	isni: "ISNI",
	content_hash: "content hash",
	hash_method: "hash method",
	// ReportingObligation
	required: "required",
	window: "window",
	endpoint: "endpoint",
	required_fields: "required fields",
	// License
	uri: "uri",
	id: "id",
	name: "name",
	immutable: "immutable",
	// Quota
	metric: "metric",
	limit: "limit",
	// Preview
	url: "url",
	media_type: "media type",
	width: "width",
	height: "height",
	duration: "duration",
	size: "size",
};

/** The order the offer's own fields read best in. Anything else follows. */
const OFFER_ORDER = [
	"title",
	"offer_id",
	"exchange",
	"pricing",
	"delivery_method",
	"expires_at",
	"terms",
	"identity",
	"previews",
	"reporting",
	"subscription_id",
	"subscription_quota",
	"iab_categories",
	"attestations",
	"data_as_of",
	"ext",
	"ext_critical",
	"signature_algorithm",
	"signature",
];

/** The order a term's fields read best in. */
const TERM_ORDER = ["restrictions", "pricing", "obligations", "license", "quotas", "scopes", "semantics", "part_label"];

/** Fields whose value is a hex blob nobody reads in full. */
const ABBREVIATED = new Set(["signature", "content_hash"]);

/**
 * Turn an offer into an outline.
 *
 * Returns { nodes }, where every node is { label, value } or
 * { label, children }. The caller decides how an indent looks.
 * @param {ProtoJson} offer
 * @returns {{ nodes: OutlineNode[] }}
 */
export function offerOutline(offer) {
	const safe = offer && typeof offer === "object" ? offer : {};
	const nodes = fieldNodes(safe, OFFER_ORDER, offerField);
	// Terms are what the offer is for, so the line stands even when the Exchange
	// sent none -- their absence is the thing a reader needs to see.
	if (!nodes.some((node) => node.label === label("terms"))) {
		nodes.push({ label: label("terms"), value: "none stated" });
	}
	return { nodes };
}

/**
 * Walk an object's fields in a preferred order, then whatever else it carries.
 * @param {ProtoJson} source
 * @param {string[]} order
 * @param {FieldRenderer} render
 * @returns {OutlineNode[]}
 */
function fieldNodes(source, order, render) {
	/** @type {Set<string>} */
	const seen = new Set();
	/** @type {OutlineNode[]} */
	const nodes = [];
	/** @param {string} key */
	const push = (key) => {
		if (seen.has(key)) return;
		seen.add(key);
		if (!hasValue(source[key])) return;
		const node = render(key, source[key], source);
		if (node) nodes.push(node);
	};
	for (const key of order) push(key);
	for (const key of Object.keys(source)) push(key);
	return nodes;
}

/**
 * How one of the offer's own fields renders.
 * @param {string} key
 * @param {ProtoJson} value
 * @returns {OutlineNode | null | undefined}
 */
function offerField(key, value) {
	if (key === "pricing") return { label: label(key), value: priceSentence(value) };
	if (key === "terms") return termsNode(value);
	if (key === "previews") return listNode(key, value, (p) => [p.media_type, p.size, p.url].filter(Boolean).join(" · "));
	if (key === "subscription_quota") return listNode(key, value, quotaSentence);
	if (key === "attestations") return listNode(key, value, (a) => (a?.level ? enumLabel(a.level) : summarise(a)));
	return generic(key, value);
}

/**
 * How one of a term's fields renders.
 * @param {string} key
 * @param {ProtoJson} value
 * @param {ProtoJson} term
 * @returns {OutlineNode | null | undefined}
 */
function termField(key, value, term) {
	if (key === "restrictions") return { label: label(key), value: conditionSentence(term) };
	if (key === "pricing") return { label: label(key), value: priceSentence(value) };
	if (key === "obligations") return listNode(key, value, obligationSentence);
	if (key === "quotas") return listNode(key, value, quotaSentence);
	return generic(key, value);
}

// An offer carries exactly one term: fora.v1.Offer bounds the field to one, and
// a resource licensed several ways yields one offer per term rather than one
// offer listing them all. The grouped form below is therefore not the shape to
// expect -- it is what this page does if a service pinned to an older protocol
// sends more, because showing all of them beats dropping the ones after the
// first.
/**
 * @param {ProtoJson} terms
 * @returns {OutlineNode}
 */
function termsNode(terms) {
	const list = Array.isArray(terms) ? terms : [];
	if (list.length === 0) return { label: label("terms"), value: "none stated" };
	if (list.length === 1) return { label: label("terms"), children: fieldNodes(list[0], TERM_ORDER, termField) };
	return {
		label: label("terms"),
		children: list.map((term, i) => ({
			label: `term ${i + 1}`,
			children: fieldNodes(term, TERM_ORDER, termField),
		})),
	};
}

/**
 * A repeated field. One entry becomes one line under the field's label, so the
 * reader sees each obligation or quota on its own rather than as a blob.
 * @param {string} key
 * @param {ProtoJson} entries
 * @param {(entry: ProtoJson) => string} toLine
 * @returns {OutlineNode | null}
 */
function listNode(key, entries, toLine) {
	const list = (Array.isArray(entries) ? entries : []).map(toLine).filter((line) => line !== "");
	if (list.length === 0) return null;
	if (list.length === 1) return { label: label(key), value: list[0] };
	return { label: label(key), children: list.map((line) => ({ value: line })) };
}

/**
 * Anything without its own treatment: a scalar, a list of scalars, or an object.
 * @param {string} key
 * @param {ProtoJson} value
 * @returns {OutlineNode}
 */
function generic(key, value) {
	if (Array.isArray(value)) {
		if (value.every((entry) => entry === null || typeof entry !== "object")) {
			return { label: label(key), value: sentenceList(value.map(String)) };
		}
		return { label: label(key), children: value.map((entry) => ({ children: fieldNodes(entry, [], generic) })) };
	}
	if (value && typeof value === "object") {
		return { label: label(key), children: fieldNodes(value, [], generic) };
	}
	return { label: label(key), value: scalar(key, value) };
}

/**
 * @param {string} key
 * @param {ProtoJson} value
 */
function scalar(key, value) {
	if (typeof value === "boolean") return value ? "yes" : "no";
	if (ABBREVIATED.has(key)) return abbreviate(value);
	if (key.endsWith("_at") || key === "data_as_of") return timeLabel(value);
	if (typeof value === "string" && isEnumValue(value)) return enumLabel(value);
	return String(value);
}

/** @param {ProtoJson} value */
function summarise(value) {
	if (value === null || typeof value !== "object") return String(value ?? "");
	const first = Object.values(value).find((entry) => entry !== null && typeof entry !== "object");
	return first === undefined ? "" : String(first);
}

/** @param {string} key */
function label(key) {
	return FIELD_LABELS[key] ?? humanise(key).toLowerCase();
}

/** @param {ProtoJson} value */
function hasValue(value) {
	if (value === null || value === undefined || value === "") return false;
	if (Array.isArray(value)) return value.length > 0;
	if (typeof value === "object") return Object.keys(value).length > 0;
	return true;
}
