// The guarded fetch has no switch. SKIP_SSRF and ALLOW_INSECURE once turned its two checks
// off for a whole process; they are set here to prove nothing reads them any more. Every
// refused row of the shared address corpus is refused with the token the row records, or
// with the outcome this port's expected-failure file (sdk/ts/tests/expected-failures.json)
// records for it, and a plaintext URL with scheme_refused; a loopback origin standing in
// for the target records that no connection was made. This is the replay of the corpus's
// refused rows through the guarded fetch; its accepted rows are public addresses, which a
// guarded fetch would dial, so they are replayed at the classifier
// (resolvers-ssrf.parity.test.ts). Nothing here needs a network: a refusal for the wrong
// reason fails offline. Mirrors sdk/go/resolvers/guardedclient_test.go.
//
// A URL cannot carry every refused row as the corpus writes it: the WHATWG URL parser
// rewrites an IPv6 literal (::ffff:10.0.0.1 becomes ::ffff:a00:1) and refuses a zone. So
// the rows are also replayed as the resolver's answer for a name, exactly as written,
// which is how such a form reaches the address check in production. `lookup` from
// node:dns/promises answers from the harness's table (dns-answers.ts); node:dns is a
// library the SDK depends on, and nothing in the SDK is replaced.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("node:dns/promises", async (importOriginal) =>
	(await import("./dns-answers.ts")).dnsModule(await importOriginal<typeof import("node:dns/promises")>()),
);

import { DirectoryUnavailable } from "../resolvers/errors.ts";
import { createGuardedFetch, guardedFetch, guardedFetchFromEnv, SsrfBlockedError } from "../resolvers/http.ts";
import { createWBAKeyResolver } from "../resolvers/index.ts";
import { refusalReason } from "../src/refusal.ts";
import { type DnsAnswer, dnsAnswers, dnsAsked, resetDns } from "./dns-answers.ts";
import { startOrigin } from "./loopback-origin.ts";
import { RESERVED_ROWS, type ReservedRow, urlHost } from "./resolvers-harness.ts";

/** The environment variables that used to relax the guard. */
const RETIRED_SWITCHES = ["SKIP_SSRF", "ALLOW_INSECURE"];

/** Assert that `outcome` refused the reserved `row` with the outcome its row records, or
 * the one the expected-failure file lists for it, by the token it carries. The file lists
 * the zoned literals, which the WHATWG URL parser refuses, so the guarded fetch refuses
 * them as malformed URLs and its address check never sees the zone. */
function expectReservedRefusal(row: ReservedRow, outcome: unknown): void {
	expect(outcome, row.name).toBeInstanceOf(SsrfBlockedError);
	expect(`refused:${refusalReason(outcome)}`, row.name).toBe(row.expected ?? row.outcome);
}

/** GET `url` through `fetchFn` with a short deadline, answering with what it rejected
 * with, or the response. */
function settle(fetchFn: ReturnType<typeof createGuardedFetch>, url: string): Promise<unknown> {
	return fetchFn(url, { signal: AbortSignal.timeout(2000) }).catch((e: unknown) => e);
}

beforeEach(resetDns);

describe("the guarded fetch, with the retired switches set", () => {
	afterEach(() => {
		vi.unstubAllEnvs();
	});

	// Every reserved row is refused with its row's token, except the rows the
	// expected-failure file lists, which are refused with the outcome the entry records, so
	// an entry fails when its row starts passing and when the port fails it differently.
	// The plaintext URL names the origin, an address the address check also refuses, so
	// only the token tells the two checks apart.
	it("refuses every reserved address for its address and a plaintext URL for its scheme, without a connection", async () => {
		expect(RESERVED_ROWS.length, "the corpus has no reserved row").toBeGreaterThan(0);
		expect(
			RESERVED_ROWS.some((row) => row.expected !== undefined),
			"the expected-failure file lists no address row",
		).toBe(true);
		for (const name of RETIRED_SWITCHES) vi.stubEnv(name, "true");
		const origin = await startOrigin();
		try {
			// The deprecated name and the module's shared instance are the same fetch, so they
			// are held to the same refusals.
			for (const fetchFn of [createGuardedFetch(), guardedFetchFromEnv(), guardedFetch]) {
				const get = (url: string) => settle(fetchFn, url);
				for (const row of RESERVED_ROWS) {
					expectReservedRefusal(row, await get(`https://${urlHost(row.addr)}:${origin.port}/`));
				}
				expect(refusalReason(await get(`${origin.url}/`)), origin.url).toBe("scheme_refused");
			}
			expect(origin.connections(), "a refused target is never dialed").toBe(0);
		} finally {
			await origin.close();
		}
	}, 60_000);

	// A set HTTP(S)_PROXY does not take a dial around the address guard. The proxy is a
	// loopback origin that counts connections. A guarded fetch that honoured the proxy
	// would dial it, so the refusal must name the target and the proxy see no connection.
	it("a set HTTP(S)_PROXY does not tunnel past the address guard", async () => {
		const proxy = await startOrigin();
		for (const name of ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"]) {
			vi.stubEnv(name, `http://${proxy.host}`);
		}
		try {
			const outcome = await createGuardedFetch()("https://10.0.0.1/", { signal: AbortSignal.timeout(2000) }).catch(
				(e: unknown) => e,
			);
			expect(outcome).toBeInstanceOf(SsrfBlockedError);
			expect(String(outcome)).toContain("10.0.0.1");
			expect(proxy.connections(), "the guarded fetch must not dial the proxy").toBe(0);
		} finally {
			await proxy.close();
		}
	});

	// The key resolver's default is the module's shared guarded transport; this pins that
	// the resolver really dials through it: a plaintext directory is refused for its
	// scheme, before the address check would refuse the loopback host.
	it("the WBA key resolver's default refuses a plaintext directory for its scheme", async () => {
		for (const name of RETIRED_SWITCHES) vi.stubEnv(name, "true");
		const origin = await startOrigin();
		const { port } = origin;
		try {
			const err = await createWBAKeyResolver()
				.resolve("tp", `http://127.0.0.1:${port}`)
				.catch((e: unknown) => e);
			expect(err).toBeInstanceOf(DirectoryUnavailable);
			expect(refusalReason(err)).toBe("scheme_refused");
			expect(origin.connections(), "a refused directory is never dialed").toBe(0);
		} finally {
			await origin.close();
		}
	});
});

describe("the guarded fetch, on a resolver's answer", () => {
	// Every reserved row, the zoned ones included, is refused with its row's token when the
	// resolver answers a name with it exactly as the corpus writes it. Only the address
	// check can refuse: the name forms a URL, and the check sees the written form. Mirrors
	// Python's test_every_reserved_row_as_a_resolver_answer_is_refused.
	it("refuses every reserved row as a resolver's answer, as written, without a connection", async () => {
		expect(
			RESERVED_ROWS.some((row) => row.addr.includes("%")),
			"the corpus has no zoned row",
		).toBe(true);
		const answered = RESERVED_ROWS.map((row, i) => ({ row, name: `row-${i}.peer.example` }));
		for (const { row, name } of answered) dnsAnswers.set(name, [row.addr]);
		const origin = await startOrigin();
		try {
			const fetchFn = createGuardedFetch();
			for (const { row, name } of answered) {
				const outcome = await settle(fetchFn, `https://${name}:${origin.port}/`);
				expect(`refused:${refusalReason(outcome)}`, `${row.name} (${row.addr})`).toBe(row.outcome);
			}
			// Each name was asked, so each refusal is of its answer.
			expect(dnsAsked).toEqual(answered.map(({ name }) => name));
			expect(origin.connections(), "a refused target is never dialed").toBe(0);
		} finally {
			await origin.close();
		}
	});

	// The address check refuses a name the same way whatever its answer: a reserved
	// address, an answer with no address, or no answer at all. One token and one message,
	// so the refusal tells a caller nothing about the name's DNS. The reserved answer is the
	// origin's own address, so a check that let it through would reach the origin.
	it("refuses a name with one token and one message for a reserved, an empty and no answer", async () => {
		const name = "oracle.peer.example";
		const answers: readonly DnsAnswer[] = [["127.0.0.1"], [], "unresolvable"];
		const origin = await startOrigin();
		try {
			const refusals: unknown[] = [];
			for (const answer of answers) {
				dnsAnswers.set(name, answer);
				refusals.push(await settle(createGuardedFetch(), `https://${name}:${origin.port}/`));
			}
			expect(dnsAsked).toEqual(answers.map(() => name));
			for (const [i, refusal] of refusals.entries()) {
				expect(refusalReason(refusal), String(answers[i])).toBe("address_refused");
				expect(String(refusal), String(answers[i])).toBe(`SsrfBlockedError: SSRF guard: refusing to dial ${name}`);
			}
			expect(origin.connections(), "a refused target is never dialed").toBe(0);
		} finally {
			await origin.close();
		}
	});
});
