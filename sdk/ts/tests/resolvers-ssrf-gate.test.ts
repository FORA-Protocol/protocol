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
// Real-dial ONLY — an in-process 127.0.0.1 server (node:http createServer),
// mirroring resolvers-http-wiring.test.ts.

import { createServer, type Server } from "node:http";

import { describe, expect, it, vi } from "vitest";

import { guardedFetchFromEnv, SsrfBlockedError } from "../resolvers/http.ts";
import { withServer } from "./loopback-listener.ts";
import { isolateSsrfEnv } from "./ssrf-env.ts";

isolateSsrfEnv();

function okServer(): Server {
	return createServer((_req, res) => {
		res.writeHead(200);
		res.end("ok");
	});
}

describe("guardedFetchFromEnv (the one env-driven guarded fetch factory)", () => {
	it("guarded fetch blocks loopback by default", async () => {
		// Pillar 1: address guard on (SKIP_SSRF unset); ALLOW_INSECURE set so the http
		// scheme is not the refuser — the ADDRESS guard is isolated.
		vi.stubEnv("ALLOW_INSECURE", "true");
		await withServer(okServer(), "/", async (url) => {
			const fetchFn = guardedFetchFromEnv();
			await expect(fetchFn(url)).rejects.toBeInstanceOf(SsrfBlockedError);
		});
	});

	it("refuses http by default", async () => {
		// Pillar 3: ALLOW_INSECURE unset → https-only refuses http for scheme;
		// SKIP_SSRF set so the address guard cannot be the refuser.
		vi.stubEnv("SKIP_SSRF", "true");
		// The URL is http://127.0.0.1:<port>/.
		await withServer(okServer(), "/", async (url) => {
			const fetchFn = guardedFetchFromEnv();
			await expect(fetchFn(url)).rejects.toBeInstanceOf(SsrfBlockedError);
			await expect(fetchFn(url)).rejects.toThrow(/scheme|https/i);
		});
	});

	it("SKIP_SSRF reaches loopback, and ALLOW_INSECURE permits http", async () => {
		// Pillars 2 and 4 set the same two flags and read the same answer, so one test
		// covers both: SKIP_SSRF drops the address guard, and ALLOW_INSECURE permits the
		// http scheme. Pillar 1 shows the address guard refusing without SKIP_SSRF, and
		// pillar 3 the scheme check refusing without ALLOW_INSECURE.
		vi.stubEnv("SKIP_SSRF", "true");
		vi.stubEnv("ALLOW_INSECURE", "true");
		await withServer(okServer(), "/", async (url) => {
			const resp = await guardedFetchFromEnv()(url);
			expect(resp.status).toBe(200);
		});
	});

	it("a set HTTP(S)_PROXY does not tunnel a loopback target past the guard", async () => {
		// Mirror of Go TestGuardedClientNoProxyTunnel: address guard on + proxy set;
		// ALLOW_INSECURE set so the http scheme reaches the transport and the
		// address/proxy dimension is isolated.
		vi.stubEnv("ALLOW_INSECURE", "true");
		vi.stubEnv("HTTP_PROXY", "http://127.0.0.1:9");
		vi.stubEnv("HTTPS_PROXY", "http://127.0.0.1:9");
		await withServer(okServer(), "/", async (url) => {
			const fetchFn = guardedFetchFromEnv();
			await expect(fetchFn(url)).rejects.toBeInstanceOf(SsrfBlockedError);
		});
	});
});
