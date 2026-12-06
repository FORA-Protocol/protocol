// Cross-language directory-read parity (TypeScript side).
//
// The pure URL builder is already pinned by wba-url-vectors.json, which takes the host
// as it is. sdk/go/resolvers/testdata/wba-join-vectors.json pins what the offer-directory
// read builds its URL from: the domain an offer names, its own port included, over https
// alone. The Go emitter writes each row by driving its CachedOfferKeyResolver, and this
// suite replays it. Each vector is {label, domain, expected_host, outcome}.
//
// Asserted through createWBAOfferDirectoryFetch, never through the join helper itself, which
// stays module-private so it cannot become a TypeScript-only public symbol. The fetch runs
// against the `peer`, reached through `ownClient`, a client a user supplies, which dials the
// peer for any URL whatever host it names. The corpus fixes each domain, and its domains are
// not the cast's names (`exchange.example`, `::1`), so the peer cannot be given the vector's
// name: the fetch is handed the corpus's own values, and the peer reports the authority it
// received (the Host header the join produced) in `request.url`. The fetch really builds its
// URL from the shared wbaDirectoryURL builder rather than from a string of its own.
//
// Which rows the fetch dials comes from the corpus's `outcome` column. A row whose domain
// does not form a URL is refused:malformed_url, a failure of a fetch, which the fetch
// contains as undefined, so this replay checks only that nothing was dialled (ADR-002
// rule 4). The document read parses the URL before it calls the transport, so a domain
// that does not form a URL never reaches the peer. The positive control of that absence is
// the test that the same path does reach the peer for a domain it can be given. A row this
// port does not meet is held to the outcome its expected-failure entry records.
import { describe } from "vitest";
import corpus from "../../go/resolvers/testdata/wba-join-vectors.json";
import { createWBAOfferDirectoryFetch, wbaDirectoryURL } from "../resolvers/index.ts";
import { Answer } from "./harness/answers.ts";
import { cases, expectedOutcome, ownResultApplies } from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";

interface WbaJoinVector {
	label: string;
	domain: string;
	expected_host: string;
	outcome: string;
}
interface WbaJoinCorpus {
	note: string;
	vectors: WbaJoinVector[];
}

const c = corpus as WbaJoinCorpus;

/** The one failure of a fetch the corpus records. The fetch contains it as undefined, so its
 * token is not visible here (ADR-002 rule 4): a row the port refuses is read as this one. */
const CONTAINED = "refused:malformed_url";

// Each vector carries `outcome`: the read's decision. An accepted row dials
// https://expected_host; a refused one dials nothing. Which behaviors
// the corpus must cover is the Go oracle's list (requiredJoinLabels in
// sdk/go/resolvers/wba_join_corpus_test.go): all three replays read this one file, so a
// thinner corpus fails Go's suite.

describe("WBA directory read host parity with the Go oracle", () => {
	test("the corpus is non-empty", () => {
		expect(c.vectors.length).toBeGreaterThan(0);
	});

	test("a domain the peer can be given reaches it, through the same path", async ({ peer, ownClient }) => {
		peer.answer(Answer.bytes("", 200));
		const fetch = createWBAOfferDirectoryFetch({ fetch: ownClient(peer).fetch });
		await fetch(peer.host);
		expect(peer.only().url).toBe(wbaDirectoryURL("https", peer.host));
	});

	test.for(cases("wba-join", c.vectors))("dials the host the Go oracle dials: $pointer", async ({ pointer, row }, {
		peer,
		ownClient,
	}) => {
		// An empty body is enough: the fetch's decode arm turns it into undefined, and this
		// suite asserts on the URL rather than on the decoded directory.
		peer.answer(Answer.bytes("", 200));
		const want = expectedOutcome(pointer, row.outcome);

		const result = await createWBAOfferDirectoryFetch({ fetch: ownClient(peer).fetch })(row.domain);

		if (!ownResultApplies(pointer)) {
			// A row this port does not meet: the entry records that it dials, and the row's
			// own expected host is the oracle's, not this port's.
			expect(want).toBe("accepted");
			expect(peer.connections, `${pointer}: the port dials where the Go oracle refuses`).toBeGreaterThan(0);
			return;
		}
		if (want !== "accepted") {
			expect(want, `${pointer}: the row is ${want}, but the fetch was built`).toBe(CONTAINED);
			expect(peer.connections, `${pointer}: domain=${row.domain} is ${want} — the fetch must dial nothing`).toBe(0);
			expect(result, `${pointer}: a refused fetch must be contained as undefined`).toBeUndefined();
			return;
		}

		expect(peer.only().url).toBe(wbaDirectoryURL("https", row.expected_host));
	});
});
