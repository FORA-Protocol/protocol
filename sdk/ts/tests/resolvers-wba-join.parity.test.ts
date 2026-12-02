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
// Which rows the fetch dials comes from the corpus's `outcome` column. A row naming a
// port other than https's default is refused:port_refused: the deprecated option is
// refused when the fetch is built, so this replay compares that token. A row whose domain
// does not form a URL is refused:malformed_url, a failure of a fetch, which the fetch
// contains as undefined, so this replay checks only that nothing was dialled; Go's replay
// compares that token. The document read parses the URL before it calls the transport,
// so a domain that does not form a URL never reaches the recorder.
import { describe, expect, it } from "vitest";

import corpus from "../../go/resolvers/testdata/wba-join-vectors.json";
import type { FetchLike } from "../resolvers/fetch.ts";
import { createWBAOfferDirectoryFetch, type OfferDirectoryFetch, wbaDirectoryURL } from "../resolvers/index.ts";
import { recordingFetch, urlsOf } from "./recorders.ts";
import { outcomeOf } from "./resolvers-harness.ts";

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

/** The one failure of a fetch the corpus records. The fetch contains it as undefined, so its
 * token is not visible here; every other refused row is refused when the fetch is built. */
const CONTAINED = "refused:malformed_url";

/** Build the fetch over `fetch` with the row's deprecated port: the fetch, or the error
 * building it was refused with. */
function build(vec: WbaJoinVector, fetch: FetchLike): { built?: OfferDirectoryFetch; err?: unknown } {
	try {
		return { built: createWBAOfferDirectoryFetch({ fetch, scheme: "https", port: vec.port }) };
	} catch (err) {
		return { err };
	}
}

// Each vector carries `outcome`: the fetcher's decision. An accepted row dials
// https://expected_host; a refused one dials nothing. Which behaviors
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

			const { built, err } = build(vec, recorder.fetch);
			if (built === undefined) {
				expect(outcomeOf(err), `${vec.label}: built with ${String(err)}`).toBe(vec.outcome);
				expect(urlsOf(dialled), `${vec.label}: a refused fetch must dial nothing`).toEqual([]);
				return;
			}
			const result = await built(vec.domain);

			if (vec.outcome !== "accepted") {
				expect(vec.outcome, `${vec.label}: the row is ${vec.outcome}, but the fetch was built`).toBe(CONTAINED);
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
