// Cross-language directory-read parity (TypeScript side).
//
// The pure URL builder is already pinned by wba-url-vectors.json, which takes the host
// as it is. sdk/go/resolvers/testdata/wba-join-vectors.json pins what the offer-directory
// read builds its URL from: the domain an offer names, its own port included, over https
// alone, and refuses a reference that names another scheme. The Go emitter writes each row by
// driving its CachedOfferKeyResolver, and this suite replays it. Each vector is
// {label, domain, expected_host, outcome}.
//
// Asserted through createCachedOfferKeyResolver, never through the join helper itself, which
// stays module-private so it cannot become a TypeScript-only public symbol. The resolver runs
// against the `peer`, reached through `ownClient`, a client a user supplies, which dials the
// peer for any URL whatever host it names. The corpus fixes each domain, and its domains are
// not the cast's names (`exchange.example`, `::1`), so the peer cannot be given the vector's
// name: the resolver is handed the corpus's own values, and the peer reports the authority it
// received (the Host header the join produced) in `request.url`. The resolver really builds its
// URL from the shared wbaDirectoryURL builder rather than from a string of its own.
//
// Which rows the resolver dials comes from the corpus's `outcome` column. A row whose domain
// does not form a URL or names plaintext is refused with its token, a DirectoryUnavailable
// whose cause carries it, before anything is dialled: the document read parses the URL before it
// calls the transport. The positive control of that absence is the test that the same path does
// reach the peer for a domain it can be given.
import { describe } from "vitest";
import corpus from "../../go/resolvers/testdata/wba-join-vectors.json";
import { createCachedOfferKeyResolver, DirectoryUnavailable, wbaDirectoryURL } from "../resolvers/index.ts";
import { Answer } from "./harness/answers.ts";
import { rejection } from "./harness/client.ts";
import { ACCEPTED, cases, expectedOutcome, refusalOutcome } from "./harness/corpus.ts";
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
		await rejection(createCachedOfferKeyResolver({ fetch: ownClient(peer).fetch }).resolve(peer.host));
		expect(peer.only().url).toBe(wbaDirectoryURL("https", peer.host));
	});

	test.for(cases("wba-join", c.vectors))("dials the host the Go oracle dials: $pointer", async ({ pointer, row }, {
		peer,
		ownClient,
	}) => {
		// An empty body is enough: the read refuses it as no directory, and this suite asserts on
		// the URL rather than on the decoded directory.
		peer.answer(Answer.bytes("", 200));
		const want = expectedOutcome(pointer, row.outcome);

		const err = await rejection(createCachedOfferKeyResolver({ fetch: ownClient(peer).fetch }).resolve(row.domain));

		if (want === ACCEPTED) {
			expect(peer.only().url, pointer).toBe(wbaDirectoryURL("https", row.expected_host));
			return;
		}
		expect(err, `${pointer}: a refused domain is refused as an unavailable directory`).toBeInstanceOf(
			DirectoryUnavailable,
		);
		expect(refusalOutcome(err), pointer).toBe(want);
		expect(peer.connections, `${pointer}: domain=${row.domain} is ${want} — the read must dial nothing`).toBe(0);
	});
});
