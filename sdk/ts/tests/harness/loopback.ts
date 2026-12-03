// Loopback servers and fixed answers, what a server saw happen to the sockets that carried
// a request, and the guard's refusal of a loopback dial. Nothing here imports vitest, so
// the peer run's global setup (peernet-proxy.ts) loads it too.

import { randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type RequestListener, type Server, type ServerResponse } from "node:http";
import type { AddressInfo, Server as NetServer, Socket } from "node:net";
import { gzipSync } from "node:zlib";

import { type Dispatcher, MockAgent } from "undici";

import type { FetchInit } from "../../resolvers/fetch.ts";
import { refusalReason } from "../../src/refusal.ts";
import { ContentTypeJSON } from "../../src/wire.ts";

/** The address a test's own server listens on unless it names another. */
const LOOPBACK_ADDRESS = "127.0.0.1";

/** A started server: a loopback server unless listenOn was given another address. */
export interface Loopback<S extends NetServer = Server> {
	server: S;
	/** `<address>:<port>`, 127.0.0.1 unless listenOn was given another address. */
	host: string;
	/** `http://<host>`. */
	url: string;
	/** Close every connection the server holds, and resolve once it has stopped listening. */
	stop: () => Promise<void>;
}

/** Close `server` and resolve once it has stopped listening. An http or https server first
 * drops the connections it still holds, so a client that keeps a socket open, idle in its
 * pool or stalled mid-answer, does not hold the close open. */
export function stopServer(server: NetServer): Promise<void> {
	if ("closeAllConnections" in server) (server as Server).closeAllConnections();
	return new Promise<void>((done) => server.close(() => done()));
}

/** Start `server` on a free port of `address`, 127.0.0.1 unless given. */
export async function listenOn<S extends NetServer>(server: S, address = LOOPBACK_ADDRESS): Promise<Loopback<S>> {
	await new Promise<void>((done) => server.listen(0, address, () => done()));
	const host = `${address}:${(server.address() as AddressInfo).port}`;
	return { server, host, url: `http://${host}`, stop: () => stopServer(server) };
}

/** Start a real server on 127.0.0.1 at a free port. */
export function listenLoopback(handler: RequestListener): Promise<Loopback> {
	return listenOn(createServer(handler));
}

/** Count the TCP connections `server` accepts from now on, and return what reads the count.
 * A dial refused before it connects adds none, so the count, not a request count, tells a
 * refused dial from one that reached the server and then failed (on a TLS handshake, say). */
export function countConnections(server: NetServer): () => number {
	let connections = 0;
	server.on("connection", () => {
		connections += 1;
	});
	return () => connections;
}

/** The first error in `err`'s cause chain, `err` included, that `match` accepts, or
 * undefined. The chain follows `cause` while it holds an Error, and stops at a link it has
 * seen, so a cycle ends it. */
export function causedBy(err: unknown, match: (e: Error) => boolean): Error | undefined {
	const seen = new Set<Error>();
	for (let e: unknown = err; e instanceof Error && !seen.has(e); e = e.cause) {
		if (match(e)) return e;
		seen.add(e);
	}
	return undefined;
}

/** Report whether `err` is the address check's refusal, by the token in its cause chain:
 * every leg keeps it, the delivery leg too, which redacts the rest of its cause. */
export function refusedByGuard(err: unknown): boolean {
	return refusalReason(err) === "address_refused";
}

/** The relative Location of the hop at `path` in a redirect chain where /n redirects to
 * /(n-1), or undefined at /0, the end of the chain, and at any path that is not a number. */
export function countdownLocation(path: string): string | undefined {
	const n = Number.parseInt(path.slice(1), 10) || 0;
	return n > 0 ? `/${n - 1}` : undefined;
}

/** Start a loopback server whose `/<n>` answers a 302 to `/<n-1>` and whose `/0`, or any
 * path that is not a number, answers 200 with `{}`. */
export function listenRedirectChain(): Promise<Loopback> {
	return listenLoopback((req, res) => {
		const location = countdownLocation(req.url ?? "/");
		writeAnswer(
			res,
			location === undefined
				? { status: 200, body: "{}", headers: JSON_TYPE }
				: { status: 302, body: "", headers: { location } },
		);
	});
}

/** Response header fields; a header given as an array goes out as one field line per value. */
export type Fields = Record<string, string | string[]>;

/** What a server answers a request with: its status, its body and its header fields. */
export interface Answer {
	status: number;
	body: string | Uint8Array;
	headers?: Fields;
}

/** Write `answer` to `res`, with a content-length of its body unless its fields name one. */
export function writeAnswer(res: ServerResponse, answer: Answer): void {
	const body = typeof answer.body === "string" ? Buffer.from(answer.body) : answer.body;
	const headers = answer.headers ?? {};
	const sized = Object.keys(headers).some((name) => name.toLowerCase() === "content-length");
	res.writeHead(answer.status, sized ? headers : { ...headers, "content-length": String(body.length) });
	res.end(body);
}

/** The header of a JSON answer: the SDK's ContentTypeJSON. */
export const JSON_TYPE: Readonly<Fields> = { "content-type": ContentTypeJSON };

/** Start a loopback server that answers every request with `status`, `body` and `headers`,
 * and keeps each request it answered in `seen`. */
export async function listenAnswering(
	status: number,
	body: Answer["body"] = "",
	headers: Fields = {},
): Promise<Loopback & { seen: IncomingMessage[] }> {
	const seen: IncomingMessage[] = [];
	const loopback = await listenLoopback((req, res) => {
		seen.push(req);
		writeAnswer(res, { status, body, headers });
	});
	return { ...loopback, seen };
}

/** listenAnswering of `status` and the JSON text of `answer`, under JSON_TYPE and then
 * `headers`. */
export function listenJson(
	answer: unknown = {},
	headers: Fields = {},
	status = 200,
): Promise<Loopback & { seen: IncomingMessage[] }> {
	return listenAnswering(status, JSON.stringify(answer), { ...JSON_TYPE, ...headers });
}

/** A fetch answering WHATWG Responses, as a runtime's own fetch does; it is a FetchLike. */
export type ResponseFetch = (url: string, init?: FetchInit) => Promise<Response>;

/** A fetch that answers each request with what `route` answers for its URL and init, and keeps
 * each request's URL in `seen` and its URL and init in `calls`. */
export function fetchRouting(route: (url: string, init?: FetchInit) => Response | Promise<Response>): {
	fetch: ResponseFetch;
	seen: string[];
	calls: { url: string; init: FetchInit | undefined }[];
} {
	const seen: string[] = [];
	const calls: { url: string; init: FetchInit | undefined }[] = [];
	const fetch: ResponseFetch = async (url, init) => {
		seen.push(url);
		calls.push({ url, init });
		return route(url, init);
	};
	return { fetch, seen, calls };
}

/** A Response with `status`, `body` and `headers`. An empty body is no body, as a 304 or a
 * 3xx carries. */
function response(status: number, body: string | Uint8Array<ArrayBuffer>, headers: Fields): Response {
	const lines = Object.entries(headers).flatMap(([name, value]) =>
		(Array.isArray(value) ? value : [value]).map((v): [string, string] => [name, v]),
	);
	return new Response(body.length === 0 ? null : body, { status, headers: lines });
}

/** fetchRouting, answering every request with `status`, `body` and `headers`. */
export function fetchAnswering(status: number, body: string | Uint8Array<ArrayBuffer> = "", headers: Fields = {}) {
	return fetchRouting(() => response(status, body, headers));
}

/** fetchRouting, answering each URL in `docs` with its body and header fields, and every other
 * URL with a 404. */
export function fetchServing(docs: Record<string, { body: string; headers?: Fields }>) {
	return fetchRouting((url) => {
		const doc = docs[url];
		return doc === undefined ? response(404, "", {}) : response(200, doc.body, doc.headers ?? {});
	});
}

/** An undici dispatcher that opens no socket: it records the URL of every GET it is handed
 * for `origin`, then answers it with a 200 carrying `body` as text/plain. Its network
 * connections are disabled, so a request for any other origin is refused unrecorded. */
export function recordingDispatcher(origin: string, body: string): { dispatcher: Dispatcher; urls: string[] } {
	const agent = new MockAgent();
	agent.disableNetConnect();
	const urls: string[] = [];
	agent
		.get(origin)
		.intercept({ path: () => true, method: "GET" })
		.reply((opts) => {
			urls.push(`${origin}${opts.path}`);
			return { statusCode: 200, data: body, responseOptions: { headers: { "content-type": "text/plain" } } };
		})
		.persist();
	return { dispatcher: agent, urls };
}

// What a server saw happen to the connections that carried a request: the vantage point
// of the suites that check a refusal above the read releases its socket, in process
// (client-refusal-reclaim.test.ts) and against a live edge
// (client-refusal-reclaim.peer.test.ts). Why the bodies are big and random, and why the
// sockets that carried an answer are what is waited on, is in the in-process suite's
// header.

let big: { big: Buffer; bigGzip: Buffer } | undefined;

/** Bytes that are incompressible and past any read buffer, and their gzip coding. They are
 * made on the first call, so a test that never asks for them does not pay for them. */
export function bigBodies(): { big: Buffer; bigGzip: Buffer } {
	if (big === undefined) {
		const raw = randomBytes(2 << 20);
		big = { big: raw, bigGzip: gzipSync(raw) };
	}
	return big;
}

/** How many refusals each repeated case drives. */
export const REFUSALS = 6;

/**
 * How long the release may take before the test calls it stranded. A released socket
 * closes within milliseconds; a stranded one never closes, because the server never
 * hangs up. The bound turns that hang into a failure and does not pace a passing run.
 */
export const RELEASE_DEADLINE_MS = 5000;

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
 * tracking returns a request listener that serves `answer`, through writeAnswer, and
 * reports what the sockets that carried those requests are doing.
 *
 * The counter is on the SERVER side deliberately: it is the one vantage point available
 * for every leg, including the RPC send, which builds its dispatcher internally and
 * exposes no seam a test could bound.
 */
export function tracking(
	answer: (path: string) => Answer,
): [(req: IncomingMessage, res: ServerResponse) => void, Sockets] {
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
		writeAnswer(res, answer(path));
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
