// A refusal above the read must still release the socket behind the body it refused.
//
// Every guard in the client tier that rejects an answer before reading it — the coding
// check, the redirect class — throws while the response is mid-stream. undici cannot
// return a connection whose body nobody consumed, so without an explicit release the
// socket stays open until the peer hangs up, and the peer is the party the guard exists to
// contain. On the delivery leg the dispatcher is shared process-wide, so they accumulate.
//
// WHY THESE BODIES ARE BIG AND RANDOM. A small answer is already buffered whole by the
// time the refusal runs, so no socket can be stranded and the test would pass against the
// unfixed code — a probe built that way is what made an earlier review round conclude,
// wrongly, that there was nothing here. Compressible bytes fail the same way on the coding
// leg: two mebibytes of one repeated byte is about two kilobytes on the wire. So the body
// has to be large enough to still be in flight AND incompressible.
//
// WHAT IS ASSERTED, AND WHY NOT THE OBVIOUS THING. Counting how many connections the
// server accepted cannot tell the two states apart: a stranded socket is never reused, so
// the next request opens a fresh one and the totals match either way. What separates them
// is whether the sockets that CARRIED a refused answer were closed. The server records
// each socket a request arrived on, and the test waits for the close event of every one
// of them. With the release in place each one closes within milliseconds. Without it none
// does, because this server never hangs up, and the wait fails at its deadline.
//
// The test does not count the sockets that are still open, and it does not wait a fixed
// time first. undici's pool opens connections of its own when bodies are torn down one
// after another: it ends up with more clients than requests in flight, and each extra
// client holds a fresh connection that never carries a request. Plain undici shows it with
// no SDK code involved: forty destroyed bodies on one Agent leave three or four pool
// clients and two or three idle connections, depending on timing. That count does not
// grow with the refusals (six, thirty and sixty all end at two or three), and undici
// closes those connections after about three seconds idle. An earlier version bounded the
// open count at two after a 250 ms pause. It failed whenever the pool held a third idle
// connection: about one run in three alone, and every full-suite run with Zod 4
// installed. Those idle connections carry no answer, so they cannot be stranded, and
// waiting on the sockets that did carry one is both deterministic and the property.
//
// The last delivery case asserts what a caller actually feels instead: with the pool
// bounded to one connection, a single unreleased socket means nothing afterwards can dial
// at all.
//
// The delivery leg dials through the SSRF guard, so its cases run against a live edge, in
// client-refusal-reclaim.peer.test.ts. The RPC leg's case is here: its configured leg
// dials the loopback listener as given. The shared vantage point is tests/socket-release.ts.

import { createServer } from "node:http";

import { describe, expect, it } from "vitest";

import { createUnarySend } from "../client/send.ts";
import type { UnaryRequest } from "../client/transport.ts";
import { listenLoopback } from "./loopback-harness.ts";
import { BIG_GZIP, REFUSALS, RELEASE_DEADLINE_MS, tracking, WEDGED, within } from "./socket-release.ts";

describe("a refusal above the read", () => {
	// The RPC leg builds its own dispatcher and takes no seam for one, so this case cannot
	// bound the pool the way the last delivery case does. The server-side close is the whole
	// signal.
	it("does not strand the socket behind a refused coding on the RPC leg", async () => {
		const [listener, sockets] = tracking(() => ({
			status: 200,
			headers: { "content-encoding": "gzip" },
			body: BIG_GZIP,
		}));
		const server = createServer(listener);
		const base = `http://127.0.0.1:${await listenLoopback(server)}`;
		try {
			const send = createUnarySend({ guarded: false });
			for (let i = 0; i < REFUSALS; i++) {
				const req: UnaryRequest = {
					url: `${base}/fora.v1.ExchangeService/DiscoverResources`,
					headers: { "content-type": "application/json" },
					body: new TextEncoder().encode("{}"),
					signal: new AbortController().signal,
					maxBytes: 1 << 20,
					op: "discover",
				};
				const failure = await send(req).catch((e: unknown) => e);
				expect(failure).toBeInstanceOf(Error);
			}
			expect(
				await within(RELEASE_DEADLINE_MS, sockets.released()),
				"a refused coding never released its socket",
			).not.toBe(WEDGED);
			expect(sockets.served()).toBe(REFUSALS);
		} finally {
			server.closeAllConnections();
			await new Promise<void>((done) => server.close(() => done()));
		}
	}, 30000);
});
