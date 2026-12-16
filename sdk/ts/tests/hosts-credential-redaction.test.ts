// No refusal message carries a credential.
//
// Mirrors the Python sibling sdk/python/tests/test_hosts_credential_redaction.py.
//
// The endpoint rule refuses a credential and says so WITHOUT naming the value,
// because the value is the credential. That intent only holds if it survives every
// other way the same reference can be refused: a control character, a backslash in
// the userinfo, a malformed escape. Each of those is a parse failure, and a parse
// failure that named the reference put the credential back into the message — into
// the logs of every consumer resolving a manifest whose operator mistyped one.
//
// The redaction lives in the parse's error constructor rather than in the rule, so
// it also covers hostOf and hostAnchored, which this SDK exports.
//
// Message text is deliberately per-language — the shared corpus records a verdict
// and never a message — so this is a behavioural test in each language rather than a
// vector. The Go sibling is sdk/go/helpers/hosts_redaction_test.go; all three assert
// the same property in their own words.

import { describe } from "vitest";
import { createWellKnownEndpointResolver } from "../resolvers/index.ts";
import { hostAnchored, hostOf } from "../src/hosts.ts";
import { refusalReason } from "../src/refusal.ts";
import { Answer } from "./harness/answers.ts";
import { rejection, thrown } from "./harness/client.ts";
import { MANIFEST_HEADERS, manifestJson, type Origin } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

const SECRET = "s3cr3t";
/** The host the shapes below name, and the one their test titles show. */
const HOST = "exchange.test";

/** The resolver over `origin`, which serves a manifest advertising `endpoint`. */
function resolverAdvertising(origin: Origin, endpoint: string) {
	origin.manifest(Answer.bytes(manifestJson(endpoint), 200, MANIFEST_HEADERS));
	return createWellKnownEndpointResolver({ ca: origin.trust });
}

// Every shape that refuses a credential-bearing reference. The first parses and is
// refused BY THE RULE; the rest fail to parse, which is the path that leaked.
const credentialRefs = (host: string) => [
	`https://u:${SECRET}@${host}/v1`,
	`https://u:${SECRET}@${host}\n/v1`,
	`https://u:${SECRET}\\@evil.example/v1`,
	`https://u%zz:${SECRET}@${host}/v1`,
	`u:${SECRET}@${host}`,
	`https://u:${SECRET}@`,
	// Every shape above carries a well-formed prefix, so none of them can reach a
	// redactor that disagrees with the parse about where the authority starts. These
	// are that class: a "://" that is not a scheme separator, and an authority opened
	// by a bare "//" with no "://" in the reference at all.
	`u:${SECRET}@evil.example/x://a.example`,
	`ftp:${SECRET}@a.example://x`,
	`u:${SECRET}@a.example?q=x://y`,
	`u:${SECRET}@a.example#f://y`,
	`//u:${SECRET}@a.example`,
	// A scheme may not begin with a digit, so the parse refuses this outright — but
	// the credential still sits behind a "://" that a laxer reader would take for a
	// separator. Pinned because a redactor that reads ONLY by the parse's rule
	// leaves it untouched.
	`1https://u:${SECRET}@a.example/`,
];

describe("a refusal never names a credential", () => {
	for (const [i, titled] of credentialRefs(HOST).entries()) {
		test(`the endpoint rule keeps ${JSON.stringify(titled)} out of its message`, async ({ origin }) => {
			const ref = credentialRefs(origin.host)[i] as string;
			const r = resolverAdvertising(origin, ref);
			const err = await rejection(r.resolveEndpoint(origin.host), Error);
			expect(String(err)).not.toContain(SECRET);
		});

		// The rule is not the only caller: these are public faces of this SDK.
		test(`the exported predicates keep ${JSON.stringify(titled)} out of theirs`, () => {
			expect(String(thrown(() => hostOf(titled)) ?? "")).not.toContain(SECRET);
			expect(String(thrown(() => hostAnchored(HOST, titled)) ?? "")).not.toContain(SECRET);
		});
	}

	// Redaction must not flatten every refusal into one shape. A value that PARSES
	// and carries userinfo is refused by the rule, and its message names the reason
	// rather than the reference — which is what it did before, and what the
	// parse-failure path was quietly bypassing.
	test("a well-formed credential still gets the rule's own message", async ({ origin }) => {
		const r = resolverAdvertising(origin, `https://u:${SECRET}@${origin.host}/v1`);
		const { message } = await rejection(r.resolveEndpoint(origin.host), Error);
		expect(message).toBe(`host="${origin.host}" advertises an endpoint carrying userinfo`);
	});

	// The SERVING HOST, not the advertised endpoint. Every case above feeds the
	// credential in as the endpoint, and no arrangement of them reaches this branch:
	// a host carrying userinfo is not a bare domain, so isBareDomain answers false, and
	// the refusal that names it is the resolver's own. That value is
	// network-supplied in the real flow — it is the exchange domain an offer named.
	for (const host of [`user:${SECRET}@${HOST}`, `u:${SECRET}@${HOST}:8443`]) {
		test(`keeps a credential in the serving host ${JSON.stringify(host)} out of the refusal`, async ({ origin }) => {
			const r = resolverAdvertising(origin, `https://${origin.host}`);
			const err = await rejection(r.resolveEndpoint(host), Error);
			expect(err.message).not.toContain(SECRET);
			expect(refusalReason(err)).toBe("invalid_host");
			expect(origin.requests, "refused before the network, so the fetch is never reached").toEqual([]);
		});
	}

	// The redaction is conservative, not indiscriminate: a path is not a credential.
	test("leaves an @ outside the authority alone", () => {
		expect(String(thrown(() => hostOf(`https://${HOST}/p%zz@x`), Error))).toContain("p%zz@x");
	});
});
