// The SSRF environment a test runs under.

import { afterEach, beforeEach, vi } from "vitest";

/** What decides a resolver's transport outcome from the environment, and so what a test
 * of that outcome must not inherit from the shell that runs it. SKIP_SSRF and
 * ALLOW_INSECURE are the two flags guardedFetchFromEnv reads. The plain transport is
 * Node's global fetch, which reads the proxy variables on a Node release that honours
 * NODE_USE_ENV_PROXY when that is set, so they are cleared too; the guarded transports
 * dial their own undici Agent and read none. */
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

/** Set `flags`, both by default, to "true" with vi.stubEnv for the rest of the calling
 * test. Only isolateSsrfEnv's restore undoes them, so a file that calls this calls
 * isolateSsrfEnv. */
export function setSsrfFlags(flags: readonly SsrfFlag[] = LOOPBACK): void {
	for (const name of flags) vi.stubEnv(name, "true");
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
