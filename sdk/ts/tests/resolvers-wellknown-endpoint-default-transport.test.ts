// The endpoint resolver's transport, as a peer sees it: an injected transport used exactly as
// given, and the guarded default built once per resolver rather than per resolve.

import { describe } from "vitest";
import { createWellKnownEndpointResolver, EndpointRefused } from "../resolvers/index.ts";
import { WellKnownPath } from "../src/wire.ts";
import { rejection } from "./harness/client.ts";
import { manifest } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

describe("createWellKnownEndpointResolver default transport", () => {
	test("uses an injected transport exactly as given, with no guard of its own", async ({ origin, ownClient }) => {
		const endpoint = `${origin.url}/fora.v1.ExchangeService`;
		origin.manifest(manifest(endpoint));
		const own = ownClient(origin);
		const asked: string[] = [];
		const r = createWellKnownEndpointResolver({
			fetch: (url, init) => {
				asked.push(url);
				return own.fetch(url, init);
			},
		});
		expect(await r.resolveEndpoint(origin.host)).toBe(endpoint);
		expect(asked).toEqual([`${origin.url}${WellKnownPath}`]);
		expect(origin.requests).toHaveLength(1);
	});

	test("builds its guarded transport once per resolver, not once per resolve", async ({ origin }) => {
		// The default transport holds a connection pool, so a default built per resolve would
		// dial a new connection each time. A refusal is never cached, so each of the resolves
		// below goes back to the transport. One pool serves all of them over one kept-alive
		// connection; undici may open a second beside it, never one per resolve.
		const resolves = 6;
		origin.manifest(manifest("https://cdn.other.example/fora.v1.ExchangeService"));
		const r = createWellKnownEndpointResolver({ ca: origin.trust });
		for (let i = 0; i < resolves; i++) {
			await rejection(r.resolveEndpoint(origin.host), EndpointRefused);
		}
		expect(origin.hits(WellKnownPath), "every resolve reached the peer").toBe(resolves);
		expect(origin.connections, "one pool, not a pool per resolve").toBeLessThanOrEqual(2);
	});
});
