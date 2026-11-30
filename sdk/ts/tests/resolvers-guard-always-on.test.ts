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

import { afterEach, describe, expect, it, vi } from "vitest";

import { DirectoryUnavailable } from "../resolvers/errors.ts";
import { createGuardedFetch, guardedFetch, guardedFetchFromEnv, SsrfBlockedError } from "../resolvers/http.ts";
import { createWBAKeyResolver } from "../resolvers/index.ts";
import { refusalReason } from "../src/refusal.ts";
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
				const get = (url: string) => fetchFn(url, { signal: AbortSignal.timeout(2000) }).catch((e: unknown) => e);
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
