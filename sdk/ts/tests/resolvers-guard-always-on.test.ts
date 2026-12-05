// The guarded fetch has no switch. Every refused row of the shared address corpus is
// refused with the token the row records, or with the outcome this port's expected-failure
// file (sdk/ts/tests/expected-failures.json) records for it, and a plaintext URL with
// scheme_refused; the `blocked` fixture, a reserved address that fails its test at teardown
// if it sees a connection, stands in for the target and records that no connection was made.
// This is the replay of the corpus's refused rows through the guarded fetch; its accepted
// rows are public addresses, which a guarded fetch would dial, so they are replayed at the
// classifier (resolvers-ssrf.parity.test.ts). A refusal for the wrong reason fails offline.
// Mirrors sdk/go/resolvers/guardedclient_test.go.
//
// That nothing reads SKIP_SSRF or ALLOW_INSECURE is held by no-environment-reads.guard.test.ts,
// which refuses any environment reader in the SDK, and not by a test that sets them: a test
// patches nothing. The run itself sets the proxy variables (scripts/peer-suites.sh) and
// fails when a connection reaches its proxy listener (harness/peernet-proxy.ts).
//
// A name that resolves to a reserved address is a name of the run's hosts file
// (RESERVED_NAMES in the harness), and a name it does not hold does not resolve.

import { DirectoryUnavailable } from "../resolvers/errors.ts";
import { createGuardedFetch, guardedFetchFor, guardedFetchFromEnv, SsrfBlockedError } from "../resolvers/http.ts";
import { createWBAKeyResolver } from "../resolvers/index.ts";
import { refusalReason } from "../src/refusal.ts";
import { rejection } from "./harness/client.ts";
import { expectReservedRefusal, RESERVED_ROWS, urlHost } from "./harness/corpus.ts";
import { RESERVED_NAMES } from "./harness/peer-material.ts";
import { expect, test } from "./harness/test.ts";

/** What a GET of `url` through `fetchFn`, with a short deadline, rejects with, or undefined
 * when it answers (the harness's `rejection`). */
function refusalOf(fetchFn: ReturnType<typeof createGuardedFetch>, url: string): Promise<unknown> {
	return rejection(fetchFn(url, { signal: AbortSignal.timeout(2000) }));
}

/** The port a fixture's URL names. */
function portOf(url: string): string {
	return new URL(url).port;
}

// Every reserved row is refused with its row's token, except the rows the expected-failure
// file lists, which are refused with the outcome the entry records, so an entry fails when
// its row starts passing and when the port fails it differently. The plaintext URL names an
// address the address check also refuses, so only the token tells the two checks apart.
test("refuses every reserved address for its address and a plaintext URL for its scheme, without a connection", async ({
	blocked,
}) => {
	expect(RESERVED_ROWS.length, "the corpus has no reserved row").toBeGreaterThan(0);
	expect(
		RESERVED_ROWS.some((row) => row.expected !== undefined),
		"the expected-failure file lists no address row",
	).toBe(true);
	// The deprecated name and the module's shared instance are the same fetch, so they are
	// held to the same refusals.
	for (const fetchFn of [createGuardedFetch(), guardedFetchFromEnv(), guardedFetchFor({})]) {
		const get = (url: string) => refusalOf(fetchFn, url);
		for (const row of RESERVED_ROWS) {
			expectReservedRefusal(row, await get(`https://${urlHost(row.addr)}:${portOf(blocked.url)}/`));
		}
		expect(refusalReason(await get(`${blocked.url}/`)), blocked.url).toBe("scheme_refused");
	}
});

// The run sets the proxy variables, each naming a listener that counts the connections it
// accepts and fails the run on one. A guarded fetch that honoured the proxy would dial it,
// so the refusal must name the target.
test("a set HTTP(S)_PROXY does not tunnel past the address guard", async () => {
	const outcome = await refusalOf(createGuardedFetch(), "https://10.0.0.1/");
	expect(outcome).toBeInstanceOf(SsrfBlockedError);
	expect(String(outcome)).toContain("10.0.0.1");
});

// The key resolver's default is the module's shared guarded transport; this pins that the
// resolver really dials through it: a plaintext directory is refused for its scheme, before
// the address check would refuse the loopback host.
test("the WBA key resolver's default refuses a plaintext directory for its scheme", async ({ blocked }) => {
	const err = await createWBAKeyResolver()
		.resolve("tp", `http://127.0.0.1:${portOf(blocked.url)}`)
		.catch((e: unknown) => e);
	expect(err).toBeInstanceOf(DirectoryUnavailable);
	expect(refusalReason(err)).toBe("scheme_refused");
});

// Every name of the hosts file that resolves to a reserved address is refused with the
// address token. Only the address check can refuse: the name forms a URL and the guard sees
// the address the name resolves to.
for (const { label, host, address } of RESERVED_NAMES) {
	test(`refuses a name that resolves to a ${label} address, without a connection`, async ({ blocked }) => {
		const outcome = await refusalOf(createGuardedFetch(), `https://${host}:${portOf(blocked.url)}/`);
		expect(refusalReason(outcome), `${host} (${address})`).toBe("address_refused");
	});
}

// The address check refuses a name the same way whatever its answer: a reserved address or
// no answer at all. One token and one message, so the refusal tells a caller nothing about the
// name's DNS.
test("refuses a name with one token and one message for a reserved and for no answer", async ({ blocked }) => {
	const reserved = RESERVED_NAMES[0]?.host ?? "";
	const names = [reserved, "unresolvable.fora.test"];
	const refusals: unknown[] = [];
	for (const name of names) {
		refusals.push(await refusalOf(createGuardedFetch(), `https://${name}:${portOf(blocked.url)}/`));
	}
	for (const [i, refusal] of refusals.entries()) {
		expect(refusalReason(refusal), String(names[i])).toBe("address_refused");
		expect(String(refusal), String(names[i])).toBe(`SsrfBlockedError: refusing to dial "${names[i]}" (SSRF guard)`);
	}
});
