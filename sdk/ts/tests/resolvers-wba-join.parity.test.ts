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
// vector is {label, domain, port, expected_host, dialable}.
//
// Asserted through createWBAOfferDirectoryFetch, never through the join helper itself, which
// stays module-private so it cannot become a TypeScript-only public symbol. The fetch runs
// against the `peer`, reached through `ownClient`, a client a user supplies, which dials the
// peer for any URL whatever host it names. The corpus fixes each domain and port, and its
// domains are not the cast's names (`exchange.example`, `::1`), so the peer cannot be given
// the vector's name or port: the fetch is handed the corpus's own values, and the peer reports
// the authority it received (the Host header the join produced) in `request.url`. Two things
// are proved that way instead of one: the join agrees with Go, AND the fetch really builds its
// URL from the shared wbaDirectoryURL builder rather than from a string of its own.
//
// Three of the oracle's answers do not form a URL at all, and for those the contract is that
// NOTHING is dialled and the failure is contained as undefined: the peer sees no connection.
// Which vectors those are comes from the corpus's `dialable` field rather than from a check
// written in this file, so all three replays branch on one value. The positive control of
// that absence is the test that the same path does reach the peer for a name and port it can
// serve, and the dialable vectors beside it. Before that, this suite asserted the malformed
// string IS dialled while the Python suite asserted it is not, and the corpus written to end
// a three-way split held two answers.
import { describe } from "vitest";
import corpus from "../../go/resolvers/testdata/wba-join-vectors.json";
import { createWBAOfferDirectoryFetch, wbaDirectoryURL } from "../resolvers/index.ts";
import { Answer } from "./harness/answers.ts";
import { missingLabels } from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";

interface WbaJoinVector {
	label: string;
	domain: string;
	port: string;
	expected_host: string;
	dialable: boolean;
}
interface WbaJoinCorpus {
	note: string;
	vectors: WbaJoinVector[];
}

const c = corpus as WbaJoinCorpus;

// The corpus MUST cover exactly these behaviors (stated here as the contract so a
// thinner corpus fails this suite, not just the corpus-contract gate):
//   - empty-port           : the domain passes through so the scheme default applies
//   - plain-domain         : an ordinary domain gains :port
//   - bare-ipv6            : an unbracketed IPv6 literal gains brackets before the port
//   - bracketed-ipv6       : an already-bracketed literal is bracketed AGAIN, as
//                            net.JoinHostPort does
//   - domain-with-port     : a domain already carrying a port is treated as a
//                            colon-bearing host and bracketed
//   - empty-port-bare-ipv6 : an empty port wins over the colon rule
// Each vector also carries `dialable`: whether that joined authority forms a URL a
// transport accepts. Three of the six do not, and the contract for those is that the
// fetch dials nothing and returns undefined.
const REQUIRED_LABELS = [
	"empty-port",
	"plain-domain",
	"bare-ipv6",
	"bracketed-ipv6",
	"domain-with-port",
	"empty-port-bare-ipv6",
];

describe("WBA fetcher host+port join parity with the Go oracle", () => {
	test("the corpus is non-empty", () => {
		expect(c.vectors.length).toBeGreaterThan(0);
	});

	test("the corpus covers every required behavior", () => {
		expect(missingLabels(c.vectors, REQUIRED_LABELS)).toEqual([]);
	});

	test("a name and port the peer serves reach it, through the same path", async ({ peer, ownClient }) => {
		peer.answer(Answer.bytes("", 200));
		const fetch = createWBAOfferDirectoryFetch({
			fetch: ownClient(peer).fetch,
			scheme: "https",
			port: String(peer.portNumber),
		});
		await fetch(peer.name);
		expect(peer.only().url).toBe(wbaDirectoryURL("https", peer.host));
	});

	for (const vec of c.vectors) {
		test(`dials the host the Go oracle joins: ${vec.label}`, async ({ peer, ownClient }) => {
			// An empty body is enough: the fetch's decode arm turns it into undefined, and this
			// suite asserts on the URL rather than on the decoded directory.
			peer.answer(Answer.bytes("", 200));

			const fetch = createWBAOfferDirectoryFetch({
				fetch: ownClient(peer).fetch,
				scheme: "https",
				port: vec.port,
			});
			const result = await fetch(vec.domain);

			if (!vec.dialable) {
				expect(
					peer.connections,
					`${vec.label}: the Go oracle joins domain=${vec.domain} port=${vec.port} to ` +
						`${vec.expected_host}, which is not a valid authority — the fetch must dial nothing`,
				).toBe(0);
				expect(result, `${vec.label}: an unformable URL must be contained as undefined`).toBeUndefined();
				return;
			}

			expect(peer.only().url).toBe(wbaDirectoryURL("https", vec.expected_host));
		});
	}
});
