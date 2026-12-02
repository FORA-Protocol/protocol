// The SSRF environment isolation every resolver-transport suite shares, and the SDK's two
// deployment flags. Kept out of resolvers-harness.ts so each module stays under the
// file-length limit. Only in-process tests import this module: a peer test that set a flag
// could turn off the guard the peer suite exercises. Review enforces that, not a check.

import { afterEach, beforeEach, vi } from "vitest";

/** The SDK's two deployment flags, the only environment variables it reads. */
export const FLAGS = ["SKIP_SSRF", "ALLOW_INSECURE"] as const;

/** A deployment flag the SDK reads from the environment. */
export type Flag = (typeof FLAGS)[number];

/** The value that leaves a flag off: every reader treats an empty value as unset. */
export const OFF = "";

/** The value that turns a flag on. */
export const ON = "true";

/** Sets each flag in `names` to `value` (on by default) through vi.stubEnv, so a
 * vi.unstubAllEnvs after the test restores it: isolateSsrfEnv's, or the calling file's own. */
export function stubFlags(names: readonly Flag[], value: string = ON): void {
	for (const name of names) vi.stubEnv(name, value);
}

/** What decides a resolver's transport outcome from the environment, and so what a test
 * of that outcome must not inherit from the shell that runs it. SKIP_SSRF and
 * ALLOW_INSECURE are the two flags guardedFetchFromEnv reads. Every transport the SDK
 * builds, the plain one included, dials its own undici Agent and reads no proxy
 * variable. The proxy variables are cleared too because the suites' own loopback fetches
 * (resolvers-harness.ts) run on Node's global fetch, which reads them on a Node release
 * that honours NODE_USE_ENV_PROXY when that is set. */
export const SSRF_ENV = [...FLAGS, "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"];

/** Clear every SSRF_ENV variable before each test of the calling file or describe block
 * and restore the shell's values after it. A test that needs a flag sets it with
 * stubFlags, which the same restore undoes. An empty value is unset to every reader:
 * the two flags read only "1" and "true", and Node's env proxy ignores an empty URL. */
export function isolateSsrfEnv(): void {
	beforeEach(() => {
		for (const name of SSRF_ENV) vi.stubEnv(name, OFF);
	});
	afterEach(() => {
		vi.unstubAllEnvs();
	});
}
