// Real-dial tests for the ONE env-driven best-effort guarded fetch factory,
// TypeScript side (mirror of the Go reference guardedclient_fromenv_internal_test.go).
//
// The SDK exposes EXACTLY ONE public guarded-fetch construction path —
// guardedFetchFromEnv() — driven by two orthogonal env flags:
//
//   - SKIP_SSRF toggles the dial-time ADDRESS guard (default: on).
//   - ALLOW_INSECURE toggles the SCHEME guard (default: https-only).
//
// The two dimensions are independent, so each pillar sets the OTHER flag to the
// permissive value to isolate the dimension under test. These are the TypeScript
// mirror of the four Go reference pillars, 1:1.
//
// Real-dial ONLY — an in-process 127.0.0.1 server, mirroring resolvers-http-wiring.test.ts.
// Each refusing case asserts the refusal of the guard it isolates, so a guard refusing
// for the other's reason fails it.

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import type { FetchResponse } from "../resolvers/fetch.ts";
import { guardedFetchFromEnv, SsrfBlockedError } from "../resolvers/http.ts";
import { rejection } from "./harness/client.ts";
import { LOOPBACK_REFUSAL, listenAnswering } from "./harness/loopback.ts";

const ENV_SKIP_SSRF = "SKIP_SSRF";
const ENV_ALLOW_INSECURE = "ALLOW_INSECURE";
const TOUCHED = [ENV_SKIP_SSRF, ENV_ALLOW_INSECURE, "HTTP_PROXY", "HTTPS_PROXY"];
/** The scheme guard's refusal of plaintext http. */
const SCHEME_REFUSAL = "SSRF guard: refusing disallowed scheme http:";

let saved: Record<string, string | undefined>;

beforeEach(() => {
	saved = {};
	for (const k of TOUCHED) {
		saved[k] = process.env[k];
		delete process.env[k];
	}
});

afterEach(() => {
	for (const k of TOUCHED) {
		if (saved[k] === undefined) delete process.env[k];
		else process.env[k] = saved[k];
	}
});

/** `read` of a fresh guarded fetch of a loopback server that answers 200. */
async function dialLoopback<T>(read: (dial: Promise<FetchResponse>) => Promise<T>): Promise<T> {
	const server = await listenAnswering(200, "ok");
	try {
		return await read(guardedFetchFromEnv()(`${server.url}/`));
	} finally {
		await server.stop();
	}
}

/** The status a dial reached. */
const reached = async (dial: Promise<FetchResponse>): Promise<number> => (await dial).status;
/** The SsrfBlockedError a dial was refused with. */
const refused = (dial: Promise<FetchResponse>): Promise<SsrfBlockedError> => rejection(dial, SsrfBlockedError);

describe("guardedFetchFromEnv (the one env-driven guarded fetch factory)", () => {
	it("guarded fetch blocks loopback by default", async () => {
		// Pillar 1: address guard on (SKIP_SSRF unset); ALLOW_INSECURE set so the http
		// scheme is not the refuser — the ADDRESS guard is isolated.
		process.env[ENV_ALLOW_INSECURE] = "true";
		expect(await dialLoopback(refused)).toMatchObject({ message: LOOPBACK_REFUSAL });
	});

	it("SKIP_SSRF reaches loopback", async () => {
		// Pillar 2: SKIP_SSRF drops the address guard; ALLOW_INSECURE permits http.
		process.env[ENV_SKIP_SSRF] = "true";
		process.env[ENV_ALLOW_INSECURE] = "true";
		expect(await dialLoopback(reached)).toBe(200);
	});

	it("refuses http by default", async () => {
		// Pillar 3: ALLOW_INSECURE unset → https-only refuses http for scheme;
		// SKIP_SSRF set so the address guard cannot be the refuser.
		process.env[ENV_SKIP_SSRF] = "true";
		expect(await dialLoopback(refused)).toMatchObject({ message: SCHEME_REFUSAL });
	});

	it("ALLOW_INSECURE permits http", async () => {
		// Pillar 4: ALLOW_INSECURE permits the http scheme; SKIP_SSRF set so the
		// address guard is out of the way.
		process.env[ENV_SKIP_SSRF] = "true";
		process.env[ENV_ALLOW_INSECURE] = "true";
		expect(await dialLoopback(reached)).toBe(200);
	});

	it("a set HTTP(S)_PROXY does not tunnel a loopback target past the guard", async () => {
		// Mirror of Go TestGuardedClientNoProxyTunnel: address guard on + proxy set;
		// ALLOW_INSECURE set so the http scheme reaches the transport and the
		// address/proxy dimension is isolated.
		process.env[ENV_ALLOW_INSECURE] = "true";
		process.env.HTTP_PROXY = "http://127.0.0.1:9";
		process.env.HTTPS_PROXY = "http://127.0.0.1:9";
		expect(await dialLoopback(refused)).toMatchObject({ message: LOOPBACK_REFUSAL });
	});
});
