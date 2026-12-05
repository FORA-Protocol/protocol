// Cross-language fetcher-level host+port parity (TypeScript side).
//
// The pure URL builder is already pinned by wba-url-vectors.json, which takes the host
// as it is. sdk/go/resolvers/testdata/wba-join-vectors.json pins what the offer-directory
// fetch builds its URL from: the domain an offer names, its own port included, with the
// deprecated `port` option accepting only https's default. The Go emitter writes each
// row by driving its NewWBADirectoryFetcher, and this suite replays it. Each vector is
// {label, domain, port, expected_host, outcome}.
//
// Asserted through createWBAOfferDirectoryFetch, never through the join helper itself, which
// stays module-private so it cannot become a TypeScript-only public symbol. The fetch runs
// against the `peer`, reached through `ownClient`, a client a user supplies, which dials the
// peer for any URL whatever host it names. The corpus fixes each domain and port, and its
// domains are not the cast's names (`exchange.example`, `::1`), so the peer cannot be given
// the vector's name: the fetch is handed the corpus's own values, and the peer reports the
// authority it received (the Host header the join produced) in `request.url`. The fetch
// really builds its URL from the shared wbaDirectoryURL builder rather than from a string of
// its own.
//
// Which rows the fetch dials comes from the corpus's `outcome` column. A row naming a
// port other than https's default is refused:port_refused: the deprecated option is
// refused when the fetch is built, so this replay compares that token. A row whose domain
// does not form a URL is refused:malformed_url, a failure of a fetch, which the fetch
// contains as undefined, so this replay checks only that nothing was dialled (ADR-002
// rule 4). The document read parses the URL before it calls the transport, so a domain
// that does not form a URL never reaches the peer. The positive control of that absence is
// the test that the same path does reach the peer for a domain it can be given.
import { describe } from "vitest";
import corpus from "../../go/resolvers/testdata/wba-join-vectors.json";
import type { FetchLike } from "../resolvers/fetch.ts";
import { createWBAOfferDirectoryFetch, type OfferDirectoryFetch, wbaDirectoryURL } from "../resolvers/index.ts";
import { Answer } from "./harness/answers.ts";
import { refusalOutcome } from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";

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
 * token is not visible here (ADR-002 rule 4); every other refused row is refused when the
 * fetch is built. */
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
	test("the corpus is non-empty", () => {
		expect(c.vectors.length).toBeGreaterThan(0);
	});

	test("a domain the peer can be given reaches it, through the same path", async ({ peer, ownClient }) => {
		peer.answer(Answer.bytes("", 200));
		const fetch = createWBAOfferDirectoryFetch({ fetch: ownClient(peer).fetch, scheme: "https" });
		await fetch(peer.host);
		expect(peer.only().url).toBe(wbaDirectoryURL("https", peer.host));
	});

	for (const vec of c.vectors) {
		test(`dials the host the Go oracle dials: ${vec.label}`, async ({ peer, ownClient }) => {
			// An empty body is enough: the fetch's decode arm turns it into undefined, and this
			// suite asserts on the URL rather than on the decoded directory.
			peer.answer(Answer.bytes("", 200));

			const { built, err } = build(vec, ownClient(peer).fetch);
			if (built === undefined) {
				expect(refusalOutcome(err), `${vec.label}: built with ${String(err)}`).toBe(vec.outcome);
				expect(peer.connections, `${vec.label}: a refused fetch must dial nothing`).toBe(0);
				return;
			}
			const result = await built(vec.domain);

			if (vec.outcome !== "accepted") {
				expect(vec.outcome, `${vec.label}: the row is ${vec.outcome}, but the fetch was built`).toBe(CONTAINED);
				expect(
					peer.connections,
					`${vec.label}: domain=${vec.domain} port=${vec.port} is ${vec.outcome} — the fetch must dial nothing`,
				).toBe(0);
				expect(result, `${vec.label}: a refused fetch must be contained as undefined`).toBeUndefined();
				return;
			}

			expect(peer.only().url).toBe(wbaDirectoryURL("https", vec.expected_host));
		});
	}
});
