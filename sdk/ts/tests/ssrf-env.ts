// The SSRF environment isolation every resolver-transport suite shares. Kept out of
// resolvers-harness.ts so each module stays under the file-length limit.

import { afterEach, beforeEach, vi } from "vitest";

/** What decides a resolver's transport outcome from the environment, and so what a test
 * of that outcome must not inherit from the shell that runs it. The SDK reads no switch,
 * and every transport it builds, the plain one included, dials its own undici Agent and
 * reads no proxy variable. The proxy variables are cleared because the suites' own
 * loopback fetches (resolvers-harness.ts) run on Node's global fetch, which reads them on
 * a Node release that honours NODE_USE_ENV_PROXY when that is set. */
export const SSRF_ENV = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"];

/** Clear every SSRF_ENV variable before each test of the calling file or describe block
 * and restore the shell's values after it. An empty value is unset to every reader:
 * Node's env proxy ignores an empty URL. */
export function isolateSsrfEnv(): void {
	beforeEach(() => {
		for (const name of SSRF_ENV) vi.stubEnv(name, "");
	});
	afterEach(() => {
		vi.unstubAllEnvs();
	});
}
