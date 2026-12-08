import assert from "node:assert/strict";
import test from "node:test";
import * as integrations from "./cdn-integrations.mjs";

const MAY_BE_EMPTY = new Set(["guidance", "contact"]);

/** @param {unknown} provider */
function presentation(provider) {
	assert.equal(typeof integrations.cdnPresentation, "function", "CDN presentation must expose a pure provider mapping");
	const result = integrations.cdnPresentation(provider);
	/** @type {(keyof typeof result)[]} */
	const fields = ["badge", "tone", "title", "description", "guidance", "contact"];
	for (const field of fields) {
		assert.equal(typeof result[field], "string", `${field} must be text`);
		if (!MAY_BE_EMPTY.has(field)) assert.ok(result[field].trim(), `${field} must not be empty`);
	}
	return result;
}

test("supported providers identify their distinct integration and promise future instructions", () => {
	const descriptions = new Set();
	/** @type {[string, string, RegExp][]} */
	const supported = [
		["cloudfront", "CloudFront", /Lambda@Edge/],
		["cloudflare", "Cloudflare", /worker/i],
		["fastly", "Fastly", /FORA Edge package/],
	];
	for (const [provider, name, integration] of supported) {
		const result = presentation(provider);
		assert.ok(result.badge.includes(name), `${provider} badge must name its CDN`);
		assert.match(result.description, integration);
		assert.match(result.guidance, /packages?/i);
		assert.match(result.guidance, /instructions?|guide you/i);
		assert.match(result.guidance, /will|[’']ll|later|future/i);
		assert.doesNotMatch(result.guidance, /\bdownload\b|\bdeploy\b|follow the deployment guide|publisher console/i);
		descriptions.add(result.description);
	}
	assert.equal(descriptions.size, 3);
});

test("CloudFront preserves both verification choices without selecting a default", () => {
	const result = presentation("cloudfront");
	assert.equal(result.title, "Integration path: Edge verification or RSA signed URLs");
	assert.equal(
		result.description,
		"The Exchange signs delivery URLs. Your Lambda@Edge function can verify them using the Exchange’s Ed25519 public key, or CloudFront can verify RSA signed URLs natively through a trusted key group configured in your AWS account.",
	);
	assert.doesNotMatch(result.guidance, /default|recommend.*RSA|use RSA/i);
});

test("Akamai is named as detected, said to be unsupported, and promised no integration", () => {
	const result = presentation("akamai");
	assert.match(result.badge, /Akamai/);
	assert.equal(result.tone, "ok");
	assert.equal(result.title, "Akamai isn’t supported today");
	assert.match(result.description, /sets up Cloudflare and CloudFront/);
	assert.match(result.description, /doesn’t run on Akamai today/);
	assert.equal(result.guidance, "");
	assert.doesNotMatch(
		`${result.title} ${result.description}`,
		/integration path|we’ll (?:provide|configure)|\bpackage\b/i,
	);
	assert.notEqual(result.badge, presentation("none").badge);
	assert.doesNotMatch(result.description, /\bdownload\b|\bdeploy\b|start registration/i);
});

test("absent, unexpected, prototype and hostile provider tokens share an honest unknown outcome", () => {
	const unknown = presentation("none");
	assert.equal(unknown.badge, "We couldn’t identify your CDN");
	assert.match(unknown.description, /write to us/i);
	assert.doesNotMatch(unknown.description, /\bbelow\b|leave your email/i, "The page has no form below to point at");
	assert.equal(unknown.guidance, "", "Unknown CDN guidance is included in the main paragraph");
	assert.doesNotMatch(`${unknown.title} ${unknown.description} ${unknown.guidance}`, /start registration/i);
	for (const provider of [
		undefined,
		null,
		"",
		"unknown",
		"unexpected-provider",
		"constructor",
		"toString",
		"__proto__",
		"<img src=x onerror=alert(1)>",
	]) {
		assert.deepEqual(
			presentation(provider),
			unknown,
			`Unexpected provider ${String(provider)} must not be echoed or treated as detected`,
		);
	}
});

test("Fastly, Akamai and an unidentified CDN offer the contact link, and the mapping carries no address", () => {
	for (const provider of ["cloudfront", "cloudflare"]) {
		assert.equal(presentation(provider).contact, "", `${provider} needs no contact link`);
	}
	const fastly = presentation("fastly");
	const unknown = presentation("none");
	assert.equal(integrations.CONTACT_LABEL, "Write to us");
	assert.equal(fastly.contact, integrations.CONTACT_LABEL, "The console routes Fastly publishers to us");
	assert.match(fastly.guidance, /sets up Cloudflare and CloudFront/);
	const akamai = presentation("akamai");
	assert.equal(akamai.contact, integrations.CONTACT_LABEL, "The console routes Akamai publishers to us");
	assert.equal(unknown.contact, integrations.CONTACT_LABEL, "One label for every contact link on the page");
	for (const value of [...Object.values(fastly), ...Object.values(akamai), ...Object.values(unknown)]) {
		assert.doesNotMatch(value, /mailto:|https?:\/\//, "The page supplies the contact address, never the mapping");
	}
});

test("cdnName gives the visitor-facing name for recognized providers and nothing for the rest", () => {
	assert.equal(integrations.cdnName("cloudflare"), "Cloudflare");
	assert.equal(integrations.cdnName("akamai"), "Akamai");
	for (const provider of [undefined, "none", "unexpected-provider", "constructor", "__proto__"]) {
		assert.equal(integrations.cdnName(provider), "", String(provider));
	}
});
