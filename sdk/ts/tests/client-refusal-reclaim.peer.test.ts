// A refusal above the read must still release the socket behind the body it refused: the
// delivery leg's cases, against a live edge (tests/peernet.ts). Why the bodies are big
// and random, and what is asserted and why, is in client-refusal-reclaim.test.ts, which
// holds the RPC leg's case; the shared vantage point is tests/socket-release.ts.
//
// The delivery fetch reaches the edge through its own guarded dispatcher, trusting the
// run's test CA. The pool case bounds the pool to one connection with an Agent of the
// test's own whose connector is the SDK's guard (ssrfGuard), so the address check runs on
// every dial there too.

import { Agent } from "undici";
import { describe, expect, it } from "vitest";

import { createContentFetch } from "../client/content.ts";
import { ssrfGuard } from "../resolvers/index.ts";
import { agentKeys } from "./agent-keys.ts";
import { servePeer } from "./peernet.ts";
import {
	type Answer,
	BIG,
	BIG_GZIP,
	REFUSALS,
	RELEASE_DEADLINE_MS,
	tracking,
	WEDGED,
	within,
} from "./socket-release.ts";

/** Fetch REFUSALS deliveries from an edge answering with `answer`, each refused above the
 * read, and assert every socket was released and every request reached the edge. */
async function refusedRepeatedly(answer: Answer, stranded: string): Promise<void> {
	const [listener, sockets] = tracking(answer);
	const edge = await servePeer(listener);
	const fetch = createContentFetch({ ca: edge.ca });
	const keyPair = await agentKeys();
	for (let i = 0; i < REFUSALS; i++) {
		const opts = { keyPair, signatureAgent: "https://agent.test", timeoutMs: 5000 };
		const failure = await fetch(`${edge.url}/a${i}`, opts).catch((e: unknown) => e);
		expect(failure).toBeInstanceOf(Error);
	}
	expect(await within(RELEASE_DEADLINE_MS, sockets.released()), stranded).not.toBe(WEDGED);
	expect(sockets.served()).toBe(REFUSALS);
}

describe("a refusal above the read, on the delivery leg", () => {
	it("does not strand the socket behind a refused redirect", async () => {
		await refusedRepeatedly(
			() => ({ status: 302, headers: { location: "https://elsewhere.test/x" }, body: BIG }),
			"a refused redirect never released its socket",
		);
	}, 30000);

	it("does not strand the socket behind a refused content coding", async () => {
		await refusedRepeatedly(
			() => ({ status: 200, headers: { "content-encoding": "gzip" }, body: BIG_GZIP }),
			"a refused coding never released its socket",
		);
	}, 30000);

	// What a caller actually feels. One refusal is enough: the stranded socket is the only
	// one the pool is allowed, so everything after it queues behind a request that will
	// never complete — and the client's own timeout does not break it, because the call
	// waiting on the pool was never dispatched.
	it("leaves the connection pool usable, so an ordinary fetch still goes through", async () => {
		const [listener, sockets] = tracking((path) =>
			path.startsWith("/ok")
				? { status: 200, headers: { "content-type": "text/plain" }, body: Buffer.from("hi") }
				: { status: 302, headers: { location: "https://elsewhere.test/x" }, body: BIG },
		);
		const edge = await servePeer(listener);
		const dispatcher = new Agent({ connections: 1, connect: ssrfGuard({ ca: edge.ca }) });
		const fetch = createContentFetch({});
		try {
			const opts = { keyPair: await agentKeys(), signatureAgent: "https://agent.test", dispatcher, timeoutMs: 5000 };
			const refused = await fetch(`${edge.url}/refuse`, opts).catch((e: unknown) => e);
			expect(refused).toBeInstanceOf(Error);

			const answer = await within(6000, fetch(`${edge.url}/ok`, opts));
			expect(answer, "the refusal wedged the pool: nothing after it can dial").not.toBe(WEDGED);
			expect(
				await within(RELEASE_DEADLINE_MS, sockets.released("/refuse")),
				"the refused redirect never released its socket",
			).not.toBe(WEDGED);
			expect(sockets.served("/refuse")).toBe(1);
		} finally {
			await dispatcher.destroy();
		}
	}, 30000);
});
