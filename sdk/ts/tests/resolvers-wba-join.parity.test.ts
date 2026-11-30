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

// The corpus MUST cover exactly these behaviors (stated here as the contract so a
// thinner corpus fails this suite, not just the corpus-contract gate):
//   - empty-port           : the domain is dialled as it is
//   - default-port         : "443", https's default, is accepted and adds nothing
//   - domain-with-port-default-port : so a domain carrying its own port keeps it
//   - plain-domain         : a port other than 443 is refused
//   - bare-ipv6            : a port other than 443 is refused, for an IPv6 literal too
//   - bracketed-ipv6       : and for a bracketed one
//   - domain-with-port     : and for a domain that carries its own port
//   - empty-port-bare-ipv6 : a bare IPv6 literal does not form a URL
// Each vector also carries `outcome`: the fetcher's decision. An accepted row dials
// https://expected_host; a refused one dials nothing and answers undefined.
const REQUIRED_LABELS = [
	"empty-port",
	"default-port",
	"domain-with-port-default-port",
	"plain-domain",
	"bare-ipv6",
	"bracketed-ipv6",
	"domain-with-port",
	"empty-port-bare-ipv6",
];

describe("WBA fetcher host+port parity with the Go oracle", () => {
	it("the corpus is non-empty", () => {
		expect(c.vectors.length).toBeGreaterThan(0);
	});

	it("the corpus covers every required behavior", () => {
		const labels = new Set(c.vectors.map((v) => v.label));
		const missing = REQUIRED_LABELS.filter((l) => !labels.has(l));
		expect(missing).toEqual([]);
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
