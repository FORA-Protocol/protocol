import assert from "node:assert/strict";
import test from "node:test";
import { cdnPresentation } from "./cdn-integrations.mjs";
import * as preview from "./default-preview.mjs";

const SOURCE = "https://publisher.example/News/Story?x=One%2FTwo&x=3";
const CHECKED = "2026-09-21T13:00:00.000Z";
// The onboarding preview service, which is not published, owns these wire shapes;
// the fixtures here copy them.
const pricing = { model: "PRICING_MODEL_FREE", rate: "0", currency: "EUR" };
const terms = [
	{
		semantics: "TERM_SEMANTICS_ENUMERATED",
		pricing,
		restrictions: [{ kind: "RESTRICTION_KIND_FUNCTION", permitted: ["search", "ai-input"], prohibited: ["ai-train"] }],
	},
];
// An offer states its price once, in Offer.pricing; the term it sells carries none.
const offerTerms = terms.map(({ pricing: _price, ...term }) => term);
const manifest = {
	ver: "1.0",
	role: "ROLE_PUBLISHER",
	domain: "publisher.example",
	exchanges: [
		{
			domain: "exchange.example",
			endpoint: "https://exchange.example/fora",
			relationship: "PROVIDER_RELATIONSHIP_DIRECT",
			ext: { resource_owner_id: "<the account id you receive when you register>" },
		},
	],
};
// What the page shows: the same file without the per-exchange `ext` placeholder.
const shownManifest = { ...manifest, exchanges: manifest.exchanges.map(({ ext, ...exchange }) => exchange) };
/**
 * A service answer. The fixture stands for a wire shape the unpublished service owns, so
 * its parts stay open for the tests to edit.
 * @param {Record<string, any>} [overrides]
 * @returns {any}
 */
const response = (overrides = {}) => ({
	domain: "publisher.example",
	page: {
		url: SOURCE,
		canonical_url: "https://publisher.example/canonical",
		title: "  A real headline  ",
		source: "article_url",
	},
	cdn: { provider: "none", integration: "contact_us", evidence: null },
	warnings: null,
	offers: [
		{
			exchange: "exchange.example",
			title: "A real headline",
			pricing,
			terms: offerTerms,
			delivery_method: "DELIVERY_METHOD_INSTRUCTIONS",
			identity: {
				canonical_url: "https://publisher.example/canonical",
				resource_mutability: "RESOURCE_MUTABILITY_STATIC",
			},
		},
	],
	detected_terms: null,
	sample_feed: `${JSON.stringify({
		domain: "publisher.example",
		path: "/canonical",
		title: "A real headline",
		terms: [
			{
				semantics: "enumerated",
				pricing: { model: "free", rate: "0", currency: "EUR" },
				functions: ["search", "ai-input"],
				prohibited_functions: ["ai-train"],
			},
		],
	})}\n`,
	steps: [
		{ id: "manifest", title: "Publish discovery", summary: "Serve the discovery document.", manifest },
		{ id: "edge", title: "Connect your network", summary: "Contact us.", integration: "contact_us" },
	],
	vocabulary: {
		pricing_models: ["free", "per_unit"],
		permitted_functions: ["search", "ai-input", "ai-index", "ai-train", "crawl"],
		currency: "EUR",
		unit: "fetches",
	},
	terms_source: "default",
	...overrides,
});
/**
 * @param {any} data
 * @param {string} [sourceUrl]
 */
const details = (data, sourceUrl = SOURCE) => {
	assert.equal(typeof preview.previewDetails, "function");
	return preview.previewDetails(data, sourceUrl, CHECKED);
};

test("preview metadata preserves the submitted source and observed check time, not the canonical URL", () => {
	const data = response();
	data.page.url = "https://publisher.example/redirected";
	const result = details(data);
	assert.equal(result.sourceUrl, SOURCE);
	assert.equal(result.checkedAt, CHECKED);
	assert.equal(result.contentRead, true);
	assert.equal(result.hasOffer, true);
});

test("missing submitted URLs fall back to page URL and then domain", () => {
	const data = response({ page: { url: SOURCE, canonical_url: "https://publisher.example/canonical", title: "  " } });
	assert.equal(details(data, "").sourceUrl, SOURCE);
	const missing = details(response({ page: null, offers: [] }), "");
	assert.equal(missing.sourceUrl, "publisher.example");
	assert.equal(missing.contentRead, false);
	assert.equal(missing.hasOffer, false);
});

test("robustness: absent or malformed offers never fabricate a package", () => {
	for (const offers of [undefined, null, [], [null], [{}], [[]], ["not an offer"], "not a list", {}]) {
		const result = details(response({ offers }));
		assert.equal(result.contentRead, true, JSON.stringify(offers));
		assert.equal(result.hasOffer, false, JSON.stringify(offers));
		assert.equal(result.offer, null, JSON.stringify(offers));
	}
	// The shape before `offers`, kept until the deployed service moves over.
	const legacy = details(response({ offers: undefined, offer: response().offers[0] }));
	assert.equal(legacy.hasOffer, true);
	assert.equal(legacy.offer.title, "A real headline");
});

test("licensing provenance distinguishes detected, demo defaults, visitor controls and unknown", () => {
	/** @param {string | undefined} terms_source */
	const noteFor = (terms_source) => details(response({ terms_source, offers: [] })).termsNote;
	const detected = noteFor("detected");
	const defaulted = noteFor("default");
	const requested = noteFor("request");
	const unknown = noteFor(undefined);
	const notes = [detected, defaulted, requested, unknown];
	assert.match(detected, /detect/i);
	assert.equal(defaulted, "", "Demo-default notices are intentionally omitted");
	assert.match(requested, /(?:your|visitor).*(?:control|override|term)/i);
	assert.match(unknown, /(?:unknown|not (?:reported|available|identified))/i);
	assert.equal(new Set(notes).size, 4);
	for (const note of notes) assert.doesNotMatch(note, /no licen[sc]e|no licensing|no terms (?:exist|found)/i);
});

/** @typedef {[string, string, string, string | null, RegExp]} CdnCase */

/** @type {CdnCase[]} */
const cdnCases = [
	["CloudFront", "cloudfront", "edge_package", "x-amz-cf-id", /Lambda@Edge/],
	["Cloudflare", "cloudflare", "edge_package", "cf-ray", /worker/i],
	["Fastly", "fastly", "edge_package", "x-served-by", /FORA Edge package/],
	["Akamai", "akamai", "contact_us", "akamai-grn", /doesn’t run on Akamai today/],
	[
		"unknown CDN",
		"none",
		"contact_us",
		null,
		/The console sets up CloudFront and Cloudflare for you, and we help Fastly sites connect/,
	],
	// Controlled-origin scenario is test provenance, never a service assertion:
	// the same none payload cannot distinguish direct origin from an unknown CDN.
	[
		"known direct origin",
		"none",
		"contact_us",
		null,
		/The console sets up CloudFront and Cloudflare for you, and we help Fastly sites connect/,
	],
];
/**
 * @param {CdnCase} row
 * @param {Record<string, any>} [overrides]
 * @returns {any}
 */
function cdnResponse([, provider, integration, header], overrides = {}) {
	const data = response(overrides);
	return {
		...data,
		cdn: {
			provider,
			integration,
			evidence: header ? [{ provider, source: "header", name: header, value: "present" }] : null,
		},
		steps: data.steps.map((/** @type {any} */ step) => (step.id === "edge" ? { ...step, integration } : step)),
	};
}

test("service CDN fixtures retain configuration and map recognized and unknown presentation", () => {
	for (const row of cdnCases) {
		const [label, provider, , header, description] = row;
		const data = cdnResponse(row);
		const result = preview.previewDetails(data, SOURCE, CHECKED, "submitted.example");
		assert.equal(result.cdn, provider, label);
		assert.deepEqual(result.manifest, shownManifest, label);
		assert.equal(result.offer, data.offers[0], label);
		assert.equal(result.domain, "submitted.example");
		assert.equal(result.sourceUrl, SOURCE);
		assert.equal(result.checkedAt, CHECKED);
		assert.equal(result.hasOffer, true);
		assert.equal(result.termsSource, "default");
		assert.equal(result.termsDocument, "");
		assert.deepEqual(result.evidence, header ? [[header, "present"]] : []);
		assert.deepEqual(result.warnings, []);
		const ui = cdnPresentation(result.cdn);
		assert.match(ui.description, description, label);
		assert.equal(ui.tone, provider === "none" ? "none" : "ok");
		if (provider !== "none") assert.ok(ui.badge.includes(label));
		else assert.deepEqual(ui, cdnPresentation("none"));
	}
});

test("unreadable service fixtures retain configuration and detected provenance for every CDN and reason", () => {
	for (const row of cdnCases)
		for (const [reason, status] of [
			["bot_protection", 403],
			["refused", 401],
			["not_found", 404],
			["server_error", 500],
			["unexpected_status", 300],
		]) {
			const data = cdnResponse(row, {
				page: { url: SOURCE, canonical_url: SOURCE, title: "", source: "article_url", unreadable: { reason, status } },
				offers: [],
				sample_feed: "",
				terms_source: "detected",
				detected_terms: {
					source: "rsl",
					document_url: "https://publisher.example/rsl.txt",
					content_url: "https://publisher.example/*",
					terms,
					warnings: null,
				},
				warnings: ["The page could not be read."],
			});
			const result = details(data);
			assert.deepEqual(result.manifest, shownManifest, `${row[0]}: ${reason}`);
			assert.equal(result.cdn, row[1]);
			assert.equal(result.contentRead, false);
			assert.deepEqual(result.unreadable, { reason, status });
			assert.equal(result.hasOffer, false);
			assert.equal(result.offer, null);
			assert.deepEqual(result.warnings, data.warnings);
			assert.equal(result.termsSource, "detected");
			assert.equal(result.termsDocument, data.detected_terms.document_url);
			assert.match(result.termsNote, /detect/i);
		}
});

test("null and empty lists normalize equally and unavailable manifests are never fabricated", () => {
	for (const list of [null, []]) {
		const data = response({ cdn: { provider: "none", integration: "contact_us", evidence: list }, warnings: list });
		const result = details(data);
		assert.deepEqual(result.evidence, []);
		assert.deepEqual(result.warnings, []);
		assert.equal(result.domain, data.domain);
	}
	const data = response();
	data.steps = data.steps.map((/** @type {any} */ { manifest, ...step }) => step);
	data.warnings = ["the discovery document could not be built for this preview"];
	assert.equal(details(data).manifest, null);
});

test("a blocked page keeps the offer the service built from the terms, marked unreadable", () => {
	const offer = { ...response().offers[0], title: "[Placeholder] Article title" };
	const blockedRow = cdnCases[3];
	assert.ok(blockedRow);
	const data = cdnResponse(blockedRow, {
		page: {
			url: SOURCE,
			canonical_url: SOURCE,
			title: "",
			source: "article_url",
			unreadable: { reason: "bot_protection", status: 403 },
		},
		offers: [offer],
	});
	data.page.title = "[Placeholder] Article title";
	data.page.title_source = "placeholder";
	const result = details(data);
	assert.equal(result.contentRead, false);
	assert.deepEqual(result.unreadable, { reason: "bot_protection", status: 403 });
	assert.equal(result.titlePlaceholder, true);
	assert.equal(result.hasOffer, true);
	assert.equal(result.offer, offer);
	const readable = details(response());
	assert.equal(readable.unreadable, null, "a readable page carries no unreadable block");
	assert.equal(readable.titlePlaceholder, false, "a title read from the site is not a placeholder");
	const untitled = details(
		response({
			page: { ...response().page, title: "Your article title", title_source: "placeholder" },
			warnings: [
				"the page gave no title, so the offer carries a placeholder in its place",
				"no licensing document was found",
			],
		}),
	);
	assert.equal(untitled.contentRead, true);
	assert.equal(untitled.titlePlaceholder, true, "a readable page with no title still marks the placeholder");
	assert.deepEqual(
		untitled.warnings,
		["no licensing document was found"],
		"the placeholder sentence is said once, by the page",
	);
	assert.deepEqual(
		details(response({ warnings: ["a placeholder mention on a titled page"] })).warnings,
		["a placeholder mention on a titled page"],
		"nothing is dropped when the title was read",
	);
	for (const title_source of [undefined, "page", "PLACEHOLDER", "constructor"]) {
		assert.equal(
			details(response({ page: { ...response().page, title_source } })).titlePlaceholder,
			false,
			String(title_source),
		);
	}
});

test("the unreadable note names the CDN and status, and only suggests a retry when one can help", () => {
	const blocked = preview.unreadableNote({ reason: "bot_protection", status: 403 }, "akamai");
	assert.match(blocked, /^Akamai blocked our request as automated traffic \(HTTP 403\)/);
	assert.doesNotMatch(blocked, /try again/i);
	assert.match(
		preview.unreadableNote({ reason: "refused", status: 401 }, "none"),
		/^The network in front of your site refused our request \(HTTP 401\)/,
	);
	const missing = preview.unreadableNote({ reason: "not_found", status: 404 }, "cloudflare");
	assert.match(missing, /does not exist \(HTTP 404\)/);
	assert.match(missing, /try again or use another page/i);
	for (const unreadable of [null, {}, { reason: "something_new" }, { reason: "__proto__", status: "x" }]) {
		const note = preview.unreadableNote(unreadable, "fastly");
		assert.match(note, /^We couldn’t read this page, so we could not read the article/);
		assert.doesNotMatch(note, /HTTP/);
	}
});
