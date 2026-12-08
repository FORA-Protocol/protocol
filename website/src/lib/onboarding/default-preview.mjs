import { cdnName } from "./cdn-integrations.mjs";

/**
 * Why the page could not be read, in the visitor's words.
 * @type {Record<string, (cdn: string) => string>}
 */
const UNREADABLE_REASONS = {
	bot_protection: (cdn) => `${cdn || "The network in front of your site"} blocked our request as automated traffic`,
	refused: (cdn) => `${cdn || "The network in front of your site"} refused our request`,
	not_found: () => "Your site answered that the page does not exist",
	server_error: () => "Your site answered with a server error",
	unexpected_status: () => "Your site answered with an unexpected response",
};
/** Reasons a retry cannot change; the note must not suggest one. */
const BLOCKED_REASONS = new Set(["bot_protection", "refused"]);

/**
 * One sentence on why the page was not read. `unreadable` is the service's
 * `{ reason, status }`; `provider` is the detected CDN token. Pure.
 * @param {{ reason?: unknown, status?: unknown } | null | undefined} unreadable
 * @param {unknown} provider
 */
export function unreadableNote(unreadable, provider) {
	const reason = String(unreadable?.reason ?? "");
	const known = Object.hasOwn(UNREADABLE_REASONS, reason) ? UNREADABLE_REASONS[reason] : undefined;
	const describe = known ?? (() => "We couldn’t read this page");
	const code = unreadable?.status;
	const status = Number.isInteger(code) ? ` (HTTP ${code})` : "";
	const next = BLOCKED_REASONS.has(reason)
		? "Trying again will give the same result."
		: "Try again or use another page.";
	return `${describe(cdnName(provider))}${status}, so we could not read the article. ${next}`;
}

/**
 * What the service answered, as far as this module reads it. The service owns the
 * shape, so the nested parts stay open.
 * @typedef {object} PreviewData
 * @property {string} [domain]
 * @property {any} [page]
 * @property {any} [offers]
 * @property {any} [offer]
 * @property {any} [steps]
 * @property {any} [terms_source]
 * @property {any} [cdn]
 * @property {any} [detected_terms]
 * @property {any} [warnings]
 */

/** Where the terms in the answer came from, in the page's words. */
const TERMS_NOTES = {
	detected: "Detected licensing terms from your site.",
	default: "",
	request: "Your preview controls override the terms shown here.",
};

/**
 * The offer the service built, or null. The offer is built from the submitted terms,
 * not the page text, so a blocked page can still carry one; only its title is then a
 * placeholder. The service sends `offers` with one entry; `offer` is the shape it sent
 * before that and goes once the deployed service has moved over.
 * @param {PreviewData} data
 */
function offerOf(data) {
	const offer = Array.isArray(data.offers) ? data.offers[0] : data.offer;
	const hasOffer = Boolean(offer && typeof offer === "object" && !Array.isArray(offer) && Object.keys(offer).length);
	return hasOffer ? offer : null;
}

/**
 * The manifest the service generated, without the per-exchange `ext` block: it holds
 * an account id placeholder that is only filled in at registration.
 * @param {PreviewData} data
 */
function shownManifestOf(data) {
	const manifestStep = Array.isArray(data.steps)
		? data.steps.find((/** @type {any} */ entry) => entry && typeof entry === "object" && entry.manifest)
		: null;
	const manifest = manifestStep?.manifest ?? null;
	return manifest && Array.isArray(manifest.exchanges)
		? { ...manifest, exchanges: manifest.exchanges.map((/** @type {any} */ { ext, ...exchange }) => exchange) }
		: manifest;
}

/**
 * The CDN evidence as [name, value] pairs.
 * @param {PreviewData} data
 * @returns {[string, string][]}
 */
function evidenceOf(data) {
	return (Array.isArray(data.cdn?.evidence) ? data.cdn.evidence : [])
		.filter((/** @type {any} */ entry) => entry && typeof entry === "object")
		.map((/** @type {any} */ entry) => [String(entry.name || entry.source || ""), String(entry.value ?? "")])
		.filter((/** @type {[string, string]} */ [name]) => name !== "");
}

/**
 * Facts displayed beside the service's package, never a substitute package.
 * @param {PreviewData} data
 * @param {string | undefined} sourceUrl
 * @param {string} checkedAt
 * @param {string} [submittedDomain] The domain the visitor submitted; the service's own when absent.
 */
export function previewDetails(data, sourceUrl, checkedAt, submittedDomain = data.domain ?? "") {
	const page = data.page;
	const source = sourceUrl || page?.url || submittedDomain || "";
	const contentRead = Boolean(page && !page.unreadable);
	const offer = offerOf(data);
	const unreadable =
		page?.unreadable && typeof page.unreadable === "object"
			? { reason: String(page.unreadable.reason ?? ""), status: page.unreadable.status ?? null }
			: null;
	// The service says where the title came from; a placeholder must never
	// pass for one read from the site.
	const titlePlaceholder = page?.title_source === "placeholder";
	return {
		sourceUrl: source,
		checkedAt,
		contentRead,
		hasOffer: offer !== null,
		unreadable,
		titlePlaceholder,
		termsNote: Object.hasOwn(TERMS_NOTES, data.terms_source)
			? TERMS_NOTES[/** @type {keyof typeof TERMS_NOTES} */ (data.terms_source)]
			: "Licensing source not reported.",
		domain: submittedDomain,
		cdn: data.cdn?.provider ?? "none",
		evidence: evidenceOf(data),
		// Preserve the service-generated file independently of CDN or page access.
		manifest: shownManifestOf(data),
		termsSource: String(data.terms_source ?? ""),
		termsDocument: String(data.detected_terms?.document_url ?? ""),
		offer,
		// The page says the title is a placeholder in its own words, above the
		// offer, so the service's sentence about it would be said twice.
		warnings: (Array.isArray(data.warnings) ? data.warnings.map(String) : []).filter(
			(/** @type {string} */ warning) => !(titlePlaceholder && /placeholder/i.test(warning)),
		),
	};
}
