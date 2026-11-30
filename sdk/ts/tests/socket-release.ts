// What a server saw happen to the connections that carried a request: the vantage point of
// the suites that check a refusal above the read releases its socket, in process
// (client-refusal-reclaim.test.ts) and against a live edge
// (client-refusal-reclaim.peer.test.ts). Why the bodies are big and random, and why the
// sockets that carried an answer are what is waited on, is in the in-process suite's
// header.

import { randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Socket } from "node:net";
import { gzipSync } from "node:zlib";

/** Incompressible, and past any read buffer. */
export const BIG = randomBytes(2 << 20);
export const BIG_GZIP = gzipSync(BIG);

/** How many refusals each repeated case drives. */
export const REFUSALS = 6;

/**
 * How long the release may take before the test calls it stranded. A released socket
 * closes within milliseconds; a stranded one never closes, because the server never
 * hangs up. The bound turns that hang into a failure and does not pace a passing run.
 */
export const RELEASE_DEADLINE_MS = 5000;

/** What a server answers a request with, given its path. */
export type Answer = (path: string) => { status: number; headers: Record<string, string>; body: Buffer };

/** What the server saw happen to the connections that carried a request. */
export interface Sockets {
	/** How many distinct sockets carried a request whose path starts with the prefix. */
	served: (prefix?: string) => number;
	/**
	 * Resolves once every socket that carried such a request has closed. Idle connections
	 * the pool opened and never used are not counted: they carry no answer to strand.
	 */
	released: (prefix?: string) => Promise<void>;
}

/**
 * tracking returns a request listener that serves `answer`, with a content-length, and
 * reports what the sockets that carried those requests are doing.
 *
 * The counter is on the SERVER side deliberately: it is the one vantage point available
 * for every leg, including the RPC send, which builds its dispatcher internally and
 * exposes no seam a test could bound.
 */
export function tracking(answer: Answer): [(req: IncomingMessage, res: ServerResponse) => void, Sockets] {
	// Each socket's close is captured on the first request it carries, which is before it
	// can close, so a socket that closes before the test starts waiting has already
	// settled its promise rather than being missed.
	const served = new Map<Socket, { path: string; closed: Promise<void> }>();
	const listener = (req: IncomingMessage, res: ServerResponse) => {
		const path = String(req.url ?? "/");
		if (!served.has(req.socket)) {
			const closed = new Promise<void>((done) => req.socket.once("close", () => done()));
			served.set(req.socket, { path, closed });
		}
		const reply = answer(path);
		res.writeHead(reply.status, { ...reply.headers, "content-length": String(reply.body.length) });
		res.end(reply.body);
	};
	const carrying = (prefix: string) => [...served.values()].filter(({ path }) => path.startsWith(prefix));
	return [
		listener,
		{
			served: (prefix = "/") => carrying(prefix).length,
			released: async (prefix = "/") => {
				await Promise.all(carrying(prefix).map(({ closed }) => closed));
			},
		},
	];
}

/** A sentinel that beats a call which never settles, so a wedge fails rather than hangs. */
export const WEDGED = Symbol("wedged");

/** Settles with `call`, or with WEDGED after `ms`. */
export async function within<T>(ms: number, call: Promise<T>): Promise<T | typeof WEDGED> {
	return await Promise.race([call, new Promise<typeof WEDGED>((done) => setTimeout(() => done(WEDGED), ms))]);
}
