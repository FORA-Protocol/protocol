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
// The last case asserts what a caller actually feels instead: a fetch after a refusal still
// goes through, and the sockets that carried the refusal are closed.

import { gzipSync } from "node:zlib";
import { describe } from "vitest";
import { Answer, incompressible } from "./harness/answers.ts";
import { callError } from "./harness/client.ts";
import type { Peer, Responder } from "./harness/peers.ts";
import { expect, type Fixtures, test } from "./harness/test.ts";

/** Incompressible, and past any read buffer: see the header. */
const BIG = incompressible(2 << 20);
const BIG_GZIP = new Uint8Array(gzipSync(BIG));

/**
 * How long the release may take before the test calls it stranded. A released socket
 * closes within milliseconds; a stranded one never closes, because this server never
 * hangs up. The bound turns that hang into a failure and does not pace a passing run.
 */
const RELEASE_DEADLINE_MS = 5000;

/** A sentinel that beats a call which never settles, so a wedge fails rather than hangs. */
const WEDGED = Symbol("wedged");
async function within<T>(ms: number, call: Promise<T>): Promise<T | typeof WEDGED> {
	return await Promise.race([call, new Promise<typeof WEDGED>((done) => setTimeout(() => done(WEDGED), ms))]);
}

const REFUSALS = 6;

/** Every socket that carried a request under `prefix` closes within the deadline. */
async function expectReleased(peer: Peer, message: string, prefix = "/"): Promise<void> {
	expect(await within(RELEASE_DEADLINE_MS, peer.released(prefix)), message).not.toBe(WEDGED);
}

const REDIRECT: Responder = () => Answer.bytes(BIG, 302, { location: "https://elsewhere.test/x" });
const GZIPPED: Responder = () => Answer.bytes(BIG_GZIP, 200, { "content-encoding": "gzip" });

/** REFUSALS delivery fetches of `peer` are each refused, and each refused answer releases
 * its socket. */
async function refuseOnDelivery(peer: Peer, client: Fixtures["client"], answer: Responder, message: string) {
	peer.answer(answer);
	for (let i = 0; i < REFUSALS; i++) {
		await callError(client(peer, { contentTimeoutMs: 5000 }).fetch(peer.urlFor(`/a${i}`)));
	}
	await expectReleased(peer, message);
	expect(peer.carriedBy()).toBe(REFUSALS);
}

/** REFUSALS RPC requests to `peer`, through the send the leg builds itself, are each refused,
 * and each refused answer releases its socket. */
async function refuseOnRpc(peer: Peer, client: Fixtures["client"], answer: Responder, message: string) {
	peer.answer(answer);
	for (let i = 0; i < REFUSALS; i++) {
		await callError(client(peer).discover({ exchange: peer.host }));
	}
	await expectReleased(peer, message);
	expect(peer.carriedBy()).toBe(REFUSALS);
}

describe("a refusal above the read", () => {
	test("does not strand the socket behind a refused redirect", async ({ peer, client }) => {
		await refuseOnDelivery(peer, client, REDIRECT, "a refused redirect never released its socket");
	}, 30000);

	test("does not strand the socket behind a refused content coding", async ({ peer, client }) => {
		await refuseOnDelivery(peer, client, GZIPPED, "a refused coding never released its socket");
	}, 30000);

	// The server-side close is the whole signal.
	test("does not strand the socket behind a refused coding on the RPC leg", async ({ peer, client }) => {
		await refuseOnRpc(peer, client, GZIPPED, "a refused coding never released its socket");
	}, 30000);

	// What a caller actually feels: after a refusal, an ordinary fetch still goes through.
	test("leaves the connection pool usable, so an ordinary fetch still goes through", async ({ peer, client }) => {
		peer.answer((req) =>
			req.path.startsWith("/ok") ? Answer.bytes("hi", 200, { "content-type": "text/plain" }) : REDIRECT(req),
		);
		const fetching = client(peer, { contentTimeoutMs: 5000 });
		await callError(fetching.fetch(peer.urlFor("/refuse")));

		const answer = await within(6000, fetching.fetch(peer.urlFor("/ok")));
		expect(answer, "the refusal wedged the pool: nothing after it can dial").not.toBe(WEDGED);
		await expectReleased(peer, "the refused redirect never released its socket", "/refuse");
		expect(peer.carriedBy("/refuse")).toBe(1);
	}, 30000);
});
