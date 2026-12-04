// The SSRF environment a test runs under.

import { afterEach, beforeEach, vi } from "vitest";

/** What decides a resolver's transport outcome from the environment, and so what a test
 * of that outcome must not inherit from the shell that runs it. SKIP_SSRF and
 * ALLOW_INSECURE are the two flags guardedFetchFromEnv reads. Every transport the SDK
 * builds, the plain one included, dials its own undici Agent and reads no proxy
 * variable. The proxy variables are cleared too because the suites' own loopback fetches
 * (loopbackFetch and httpsToLoopback in origin.ts) run on Node's global fetch, which reads
 * them on a Node release that honours NODE_USE_ENV_PROXY when that is set. */
export const SSRF_ENV = ["SKIP_SSRF", "ALLOW_INSECURE", "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"];

/** One of the two flags guardedFetchFromEnv reads. */
export type SsrfFlag = "SKIP_SSRF" | "ALLOW_INSECURE";

/** Both flags: a client with them set dials a loopback, plaintext target. */
const LOOPBACK: readonly SsrfFlag[] = ["SKIP_SSRF", "ALLOW_INSECURE"];

/** Clear every SSRF_ENV variable before each test of the calling file or describe block
 * and restore the shell's values after it. A test that needs a flag sets it with
 * vi.stubEnv, which the same restore undoes. An empty value is unset to every reader:
 * the two flags read only "1" and "true", and Node's env proxy ignores an empty URL. */
export function isolateSsrfEnv(): void {
	beforeEach(() => {
		for (const name of SSRF_ENV) vi.stubEnv(name, "");
	});
	afterEach(() => {
		vi.unstubAllEnvs();
	});
}

/** Set `flags`, both by default, to `value`, "true" by default, with vi.stubEnv.
 * isolateSsrfEnv's restore undoes them when the test ends. */
export function setSsrfFlags(flags: readonly SsrfFlag[] = LOOPBACK, value = "true"): void {
	for (const name of flags) vi.stubEnv(name, value);
}

/** Set `flags`, both by default, for the duration of `run`, and give each its previous
 * value back when `run` settles. */
export async function withLoopback<T>(run: () => Promise<T>, flags: readonly SsrfFlag[] = LOOPBACK): Promise<T> {
	const previous = flags.map((name) => [name, process.env[name]] as const);
	setSsrfFlags(flags);
	try {
		return await run();
	} finally {
		for (const [name, value] of previous) vi.stubEnv(name, value);
	}
}
