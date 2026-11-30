// Cross-language fetcher-level host+port parity (TypeScript side).
//
// The pure URL builder is already pinned by wba-url-vectors.json, which takes the host
// as it is. sdk/go/resolvers/testdata/wba-join-vectors.json pins what the offer-directory
// fetch builds its URL from: the domain an offer names, its own port included, with the
// deprecated `port` option accepting only https's default. The Go emitter writes each
// row by driving its NewWBADirectoryFetcher, and this suite replays it. Each vector is
// {label, domain, port, expected_host, outcome}.
//
// Asserted through createWBAOfferDirectoryFetch with an injected FetchLike that records
// the URL it is handed: the fetch really builds its URL from the shared wbaDirectoryURL
// builder rather than from a string of its own.
//
// Which rows the fetch dials comes from the corpus's `outcome` column, so the replays
// restate no rule of their own. A row naming a port other than https's default is
// refused:port_refused, and one whose domain does not form a URL is
// refused:malformed_url; for both NOTHING is dialled and the failure is contained as
// undefined. The fetch answers undefined for every failure, so the refusal token is not
// visible here, and this replay checks only that nothing was dialled; Go's replay
// compares the token. The document read parses the URL before it calls the transport,
// so a domain that does not form a URL never reaches the recorder.
import { describe, expect, it } from "vitest";

import corpus from "../../go/resolvers/testdata/wba-join-vectors.json";
import { createWBAOfferDirectoryFetch, wbaDirectoryURL } from "../resolvers/index.ts";
import { recordingFetch, urlsOf } from "./recorders.ts";

interface WbaJoinVector {
	label: string;
	domain: string;
	port: string;
	expected_host: string;
	outcome: string;
}
interface WbaJoinCorpus {
	note: string;
	vectors: WbaJoinVector[];
}

const c = corpus as WbaJoinCorpus;

// Each vector carries `outcome`: the fetcher's decision. An accepted row dials
// https://expected_host; a refused one dials nothing and answers undefined. Which behaviors
// the corpus must cover is the Go oracle's list (requiredJoinLabels in
// sdk/go/resolvers/wba_join_corpus_test.go): all three replays read this one file, so a
// thinner corpus fails Go's suite.

describe("WBA fetcher host+port parity with the Go oracle", () => {
	it("the corpus is non-empty", () => {
		expect(c.vectors.length).toBeGreaterThan(0);
	});

	for (const vec of c.vectors) {
		it(`dials the host the Go oracle dials: ${vec.label}`, async () => {
			// The recorder's empty body is enough: the fetch's decode arm turns it into
			// undefined, and this suite asserts on the URL rather than on the decoded
			// directory.
			const recorder = recordingFetch();
			const dialled = recorder.calls;

			const fetch = createWBAOfferDirectoryFetch({
				fetch: recorder.fetch,
				scheme: "https",
				port: vec.port,
			});
			const result = await fetch(vec.domain);

			if (vec.outcome !== "accepted") {
				expect(
					urlsOf(dialled),
					`${vec.label}: domain=${vec.domain} port=${vec.port} is ${vec.outcome} — the fetch must dial nothing`,
				).toEqual([]);
				expect(result, `${vec.label}: a refused fetch must be contained as undefined`).toBeUndefined();
				return;
			}

			expect(urlsOf(dialled)).toEqual([wbaDirectoryURL("https", vec.expected_host)]);
		});
	}
});
