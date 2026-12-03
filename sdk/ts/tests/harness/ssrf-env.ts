// The SSRF environment a test runs under: the proxy variables a suite's own fetch must not
// inherit, and the system resolver's answer, as a test chooses it.

import type * as dns from "node:dns/promises";

import { afterEach, beforeEach, vi } from "vitest";

/** The proxy variables Node's global fetch reads, on a Node release that honours
 * NODE_USE_ENV_PROXY, when that is set. The suites' own loopback fetches (loopbackFetch
 * and httpsToLoopback in origin.ts) run on the global fetch, so a developer's proxy could
 * carry their requests. The SDK reads none of these variables: every transport it builds,
 * the plain one included, dials its own undici Agent. */
export const SSRF_ENV = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"];

/** Clear every SSRF_ENV variable before each test of the calling file or describe block
 * and restore the shell's values after it. An empty value is unset to every reader:
 * Node's env proxy ignores an empty URL. It matters only to a test that fetches through
 * Node's global fetch (loopbackFetch, httpsToLoopback); the SDK's own transports read
 * none of these variables. */
export function isolateSsrfEnv(): void {
	beforeEach(() => {
		for (const name of SSRF_ENV) vi.stubEnv(name, "");
	});
	afterEach(() => {
		vi.unstubAllEnvs();
	});
}

// The system resolver's answer. The SDK's guarded connector asks `lookup` from
// node:dns/promises for a name's addresses and refuses a reserved one. A test file
// replaces that module with the one dnsModule builds, which answers each name in
// `dnsAnswers` exactly as written (an IPv6 zone is kept, which a platform's resolver may
// drop from a literal) and resolves every other name for real:
//
//   vi.mock("node:dns/promises", async (importOriginal) =>
//     (await import("./harness/ssrf-env.ts")).dnsModule(
//       await importOriginal<typeof import("node:dns/promises")>()));
//
// vi.mock is hoisted above the file's imports, so the factory imports this module itself;
// it is the same instance the test file imports, so the answers it sets are the ones the
// replacement reads. node:dns is a library the SDK depends on, not the SDK, and nothing
// in the SDK is replaced. This module imports nothing from the SDK.

/** A name's answer: its addresses, as written ([] is an answer with no address), or
 * "unresolvable", a lookup that fails as a name that does not exist fails. */
export type DnsAnswer = readonly string[] | "unresolvable";

/** The answer each name gets; a name not here is resolved for real. */
export const dnsAnswers = new Map<string, DnsAnswer>();

/** Every name the replacement was asked, in order. */
export const dnsAsked: string[] = [];

/** Forget every answer and every name asked, for the next test. */
export function resetDns(): void {
	dnsAnswers.clear();
	dnsAsked.length = 0;
}

/** The error a lookup of a name that does not exist fails with. */
function notFound(host: string): NodeJS.ErrnoException {
	const err: NodeJS.ErrnoException = new Error(`getaddrinfo ENOTFOUND ${host}`);
	err.code = "ENOTFOUND";
	return err;
}

/** node:dns/promises with its `lookup` answering from dnsAnswers. */
export function dnsModule(actual: typeof dns) {
	const lookup = (async (host: string, opts?: unknown) => {
		dnsAsked.push(host);
		const answer = dnsAnswers.get(host);
		if (answer === undefined) return actual.lookup(host, opts as never);
		if (answer === "unresolvable") throw notFound(host);
		return answer.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
	}) as typeof actual.lookup;
	return { ...actual, lookup, default: { ...actual, lookup } };
}
