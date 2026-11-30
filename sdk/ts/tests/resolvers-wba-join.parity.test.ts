// Cross-language fetcher-level host+port join parity (TypeScript side).
//
// The pure URL builder is already pinned by wba-url-vectors.json, but that corpus
// takes an ALREADY-JOINED host. The join that produces the host lives in each
// language's directory fetcher, and it was hand-written three times: Go used
// net.JoinHostPort, TypeScript interpolated without bracketing, and Python
// bracketed only an unbracketed literal. The three disagreed on an IPv6 host, so
// one exchange domain resolved to different URLs depending on the SDK.
//
// sdk/go/resolvers/testdata/wba-join-vectors.json is what ends that. It is emitted
// by RUNNING the Go joinDirectoryHost oracle, and this suite replays it. Each
// vector is {label, domain, port, expected_host, outcome}.
//
// Asserted through createWBAOfferDirectoryFetch with an injected FetchLike that
// records the URL it is handed, never through the join helper itself, which stays
// module-private so it cannot become a TypeScript-only public symbol. Two things
// are proved that way instead of one: the join agrees with Go, AND the fetch really
// builds its URL from the shared wbaDirectoryURL builder rather than from a string
// of its own.
//
// Which rows the fetch dials comes from the corpus's `outcome` column, which the Go
// emitter decides the way its fetcher does, so the replays restate no rule of their
// own. A row naming a port other than https's default is refused:port_refused, and one
// whose joined authority does not form a URL is refused:malformed_url; for both
// NOTHING is dialled and the failure is contained as undefined. The fetch answers
// undefined for every failure, so the refusal token is not visible here. The injected
// fetch parses the URL with `new URL()` and throws a TypeError before recording,
// which is what globalThis fetch does with an unformable URL; a recorder that only
// appended the string could never reach the refusal it is supposed to prove.
import { describe, expect, it } from "vitest";

import corpus from "../../go/resolvers/testdata/wba-join-vectors.json";
import { createWBAOfferDirectoryFetch, wbaDirectoryURL } from "../resolvers/index.ts";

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
//   - empty-port           : the domain passes through so the scheme default applies
//   - default-port         : "443", https's default, is not joined either
//   - domain-with-port-default-port : so a domain carrying its own port keeps it
//   - plain-domain         : an ordinary domain gains :port
//   - bare-ipv6            : an unbracketed IPv6 literal gains brackets before the port
//   - bracketed-ipv6       : an already-bracketed literal is bracketed AGAIN, as
//                            net.JoinHostPort does
//   - domain-with-port     : a domain already carrying a port is treated as a
//                            colon-bearing host and bracketed
//   - empty-port-bare-ipv6 : an empty port wins over the colon rule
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

describe("WBA fetcher host+port join parity with the Go oracle", () => {
	it("the corpus is non-empty", () => {
		expect(c.vectors.length).toBeGreaterThan(0);
	});

	it("the corpus covers every required behavior", () => {
		const labels = new Set(c.vectors.map((v) => v.label));
		const missing = REQUIRED_LABELS.filter((l) => !labels.has(l));
		expect(missing).toEqual([]);
	});

	for (const vec of c.vectors) {
		it(`dials the host the Go oracle joins: ${vec.label}`, async () => {
			const dialled: string[] = [];
			const recordingFetch = async (url: string) => {
				// Parse before recording, the way globalThis fetch does: an authority
				// no URL parser accepts never becomes a request, and the TypeError is
				// what the fetcher's catch arm contains as undefined.
				new URL(url);
				dialled.push(url);
				// An empty body is enough: the fetch's decode arm turns it into
				// undefined, and this suite asserts on the URL rather than on the
				// decoded directory.
				return { status: 200, text: async () => "" };
			};

			const fetch = createWBAOfferDirectoryFetch({
				fetch: recordingFetch,
				scheme: "https",
				port: vec.port,
			});
			const result = await fetch(vec.domain);

			if (vec.outcome !== "accepted") {
				expect(
					dialled,
					`${vec.label}: domain=${vec.domain} port=${vec.port} (joined ${vec.expected_host}) ` +
						`is ${vec.outcome} — the fetch must dial nothing`,
				).toEqual([]);
				expect(result, `${vec.label}: a refused fetch must be contained as undefined`).toBeUndefined();
				return;
			}

			expect(dialled).toEqual([wbaDirectoryURL("https", vec.expected_host)]);
		});
	}
});
