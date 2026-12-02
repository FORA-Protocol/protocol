// The SDK's two deployment flags, SKIP_SSRF and ALLOW_INSECURE, set around one call of an
// in-process test that dials a loopback origin over plaintext. A client test that needs
// both runs the call inside withLoopback; a delivery test that must keep the shared
// dispatcher guarded runs it inside withPlaintext, which sets ALLOW_INSECURE alone. A
// suite that sets a flag for a whole test instead sets it with vi.stubEnv and undoes it
// with vi.unstubAllEnvs after the test, as isolateSsrfEnv (ssrf-env.ts) does. Only
// in-process tests import this module. The peer harness and the peer run's global setup
// never do, so no peer test can turn off the guard the peer suite exists to exercise. It
// imports vitest, which a module the global setup loads could not.

import { vi } from "vitest";

/** A deployment flag the SDK reads from the environment. */
export type Flag = "SKIP_SSRF" | "ALLOW_INSECURE";

/** Runs `run` with each flag in `names` set to "true" and, once `run` settles, sets each
 * back to the value it had before (unset, when it had none). Both steps go through
 * vi.stubEnv, so a vi.unstubAllEnvs after the test (isolateSsrfEnv's) still restores the
 * values the shell set. */
export async function withFlags<T>(names: readonly Flag[], run: () => Promise<T>): Promise<T> {
	const before = names.map((name) => process.env[name]);
	for (const name of names) vi.stubEnv(name, "true");
	try {
		return await run();
	} finally {
		for (const [i, name] of names.entries()) vi.stubEnv(name, before[i]);
	}
}

/** Runs `run` with SKIP_SSRF and ALLOW_INSECURE set, the two flags that let a client dial a
 * loopback origin over plaintext. */
export function withLoopback<T>(run: () => Promise<T>): Promise<T> {
	return withFlags(["SKIP_SSRF", "ALLOW_INSECURE"], run);
}

/** Runs `run` with ALLOW_INSECURE set, and never SKIP_SSRF: the delivery leg's shared
 * dispatcher caches SKIP_SSRF's value at first use and would then impose it on every later
 * test in the file. A case that uses it passes its own dispatcher instead. */
export function withPlaintext<T>(run: () => Promise<T>): Promise<T> {
	return withFlags(["ALLOW_INSECURE"], run);
}
