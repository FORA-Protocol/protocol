// Content-leg parity (TypeScript side) — replay of the shared Go-oracle corpus.
//
// Mirrors the sdk/python sibling test_content_fetch_parity.py and the Go leg
// sdk/go/resolvers/content_fetch_corpus_test.go.
//
// The delivery fetch is the one leg where the peer's own words are promoted over the
// SDK's classification: an edge that refuses a bound GET answers a small JSON object, and
// the token in it becomes the reason a caller branches on. Three things therefore have to
// agree across the languages — which answers are a refusal, which tokens the SDK is
// willing to repeat, and what a Content-Type reduces to — and none of them is obvious
// from reading one side alone.
//
// Go folds this leg into its own FetchError; TypeScript and Python fold it into the
// client's ForaCallError, so a caller branches on one failure type for every verb. The
// projection the corpus records is the same either way, which is what makes the fold a
// spelling difference rather than a divergence.

import { describe } from "vitest";
import vectorsFile from "../../go/resolvers/testdata/content-fetch-vectors.json";
import { mimeTypeOf } from "../client/content.ts";
import { Answer } from "./harness/answers.ts";
import { callError } from "./harness/client.ts";
import { ACCEPTED, outcomeOf } from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";

type ContentFetchVector = {
	name: string;
	status: number;
	body: string;
	content_type: string;
	/** accepted, or refused:<what ForaCallError.reasonOf() reports>. */
	outcome: string;
	/** The failure class (the shared kind) of a refusal, "" for an accepted read. */
	failure_class: string;
	/** The token the peer's edge wrote and the SDK repeats, "" when it repeats none. */
	edge_reason: string;
	mime_type: string;
};
type URLRefusalVector = {
	name: string;
	url: string;
	outcome: string;
	failure_class: string;
};
const doc = vectorsFile as {
	vectors: ContentFetchVector[];
	url_refusals: URLRefusalVector[];
};
const vectors = doc.vectors;
const urlRefusals = doc.url_refusals;

const PATH = "/asset";

describe("sdk/ts reads a delivery answer the way the sdk/go oracle does", () => {
	test("content-fetch vector set is non-empty", () => {
		expect(vectors.length).toBeGreaterThan(0);
	});

	for (const v of vectors) {
		test(`extracts the Go projection: ${v.name}`, async ({ peer, client }) => {
			// What is under test is the READING of an answer; the address rule has its own corpus.
			peer.answer(Answer.bytes(v.body, v.status, v.content_type !== "" ? { "content-type": v.content_type } : {}));

			const call = client(peer).fetch(peer.urlFor(PATH));

			if (v.outcome === ACCEPTED) {
				const content = await call;
				expect(new TextDecoder().decode(content.body)).toBe(v.body);
				// The charset belongs to whoever decodes the bytes; the content carries
				// the media type alone, and a header with no usable one is labelled
				// rather than sniffed.
				expect(content.mimeType).toBe(v.mime_type);
				return;
			}

			const err = await callError(call);
			expect(err.kind).toBe(v.failure_class);
			// The empty token is the SDK declining to repeat what the publisher wrote.
			expect(err.reason ?? "").toBe(v.edge_reason);
			expect(outcomeOf(false, err.reasonOf())).toBe(v.outcome);
		});
	}

	// The media-type rule, exercised directly as well as through a fetch: it is the one
	// part of this leg a caller can reach without a socket, and the corpus's own edges are
	// what made it worth stating rather than delegating to a parser.
	test("reduces a Content-Type by the stated rule", () => {
		for (const v of vectors.filter((x) => x.outcome === ACCEPTED)) {
			expect(mimeTypeOf(v.content_type === "" ? undefined : v.content_type)).toBe(v.mime_type);
		}
	});
});

// The other half of this leg: URLs declined before any dial, and which of them is the
// VALUE's own permanent fault rather than a dial that did not happen. The three languages
// each shipped a different answer here, in both directions — the rule is stated now rather
// than left to whichever URL parser the language happens to ship, and this is where it is
// held.
describe("sdk/ts declines a URL the way the sdk/go oracle declines it", () => {
	test("url-refusal vector set is non-empty", () => {
		expect(urlRefusals.length).toBeGreaterThan(0);
	});

	for (const v of urlRefusals) {
		test(`${v.name}: ${v.outcome}`, async ({ peer, client }) => {
			const err = await callError(client(peer).fetch(v.url));

			expect(err.kind).toBe(v.failure_class);
			expect(outcomeOf(false, err.reasonOf())).toBe(v.outcome);
			// The refusal reaches a log, and a delivery URL's query is a live credential.
			expect(String(err.cause ?? "")).not.toContain(v.url);
		});
	}
});
