// Loopback servers and fixed answers, and the guard's refusal of a loopback dial. Nothing
// here imports vitest, so the peer run's global setup (peernet-proxy.ts) loads it too.

import { createServer, type IncomingMessage, type RequestListener, type Server } from "node:http";
import type { AddressInfo, Server as NetServer } from "node:net";

import type { FetchInit } from "../../resolvers/fetch.ts";
import { SsrfBlockedError } from "../../resolvers/http.ts";
import { ContentTypeJSON } from "../../src/wire.ts";

/** The address a test's own server listens on unless it names another. */
const LOOPBACK_ADDRESS = "127.0.0.1";

/** What the address guard's refusal says before the host it refused to dial. */
const GUARD_REFUSAL = "SSRF guard: refusing to dial ";

/** What the guarded fetch's address guard says when it refuses to dial 127.0.0.1. */
export const LOOPBACK_REFUSAL = `${GUARD_REFUSAL}${LOOPBACK_ADDRESS}`;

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

/** Start `server` on `port` of `address`: a free port of 127.0.0.1 unless given. The start
 * fails with the server's error, such as a port already taken, instead of never settling. */
export async function listenOn<S extends NetServer>(
	server: S,
	address = LOOPBACK_ADDRESS,
	port = 0,
): Promise<Loopback<S>> {
	await new Promise<void>((done, fail) => {
		server.once("error", fail);
		server.listen(port, address, () => {
			server.off("error", fail);
			done();
		});
	});
	const host = `${address}:${(server.address() as AddressInfo).port}`;
	return { server, host, url: `http://${host}`, stop: () => stopServer(server) };
}

/** Start a real server on 127.0.0.1 at a free port. */
export function listenLoopback(handler: RequestListener): Promise<Loopback> {
	return listenOn(createServer(handler));
}

/** The path `req` asked for, without its query. */
export function requestPath(req: IncomingMessage): string {
	return (req.url ?? "").split("?")[0] ?? "";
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

/** Report whether `err`, or an error in its cause chain, is the guard's refusal: an
 * SsrfBlockedError, or an error whose message is the refusal's, as the delivery leg keeps
 * it. That leg redacts its cause to a plain Error carrying the message alone, because a
 * delivery URL holds a credential. */
export function refusedByGuard(err: unknown): boolean {
	return causedBy(err, (e) => e instanceof SsrfBlockedError || e.message.startsWith(GUARD_REFUSAL)) !== undefined;
}

/** Start a loopback server whose `/<n>` answers a 302 to `/<n-1>` and whose `/0`, or any
 * path that is not a number, answers 200 with `{}`. */
export function listenRedirectChain(): Promise<Loopback> {
	return listenLoopback((req, res) => {
		const n = Number.parseInt((req.url ?? "/").slice(1), 10) || 0;
		if (n > 0) {
			res.writeHead(302, { location: `/${n - 1}` });
			res.end();
			return;
		}
		res.writeHead(200, JSON_TYPE);
		res.end("{}");
	});
}

/** Response header fields; a header given as an array goes out as one field line per value. */
export type Fields = Record<string, string | string[]>;

/** The header of a JSON answer: the SDK's ContentTypeJSON. */
export const JSON_TYPE: Readonly<Fields> = { "content-type": ContentTypeJSON };

/** Start a loopback server that answers every request with `status`, `body` and `headers`,
 * and keeps each request it answered in `seen`. */
export async function listenAnswering(
	status: number,
	body: string | Uint8Array<ArrayBuffer> = "",
	headers: Fields = {},
): Promise<Loopback & { seen: IncomingMessage[] }> {
	const seen: IncomingMessage[] = [];
	const loopback = await listenLoopback((req, res) => {
		seen.push(req);
		for (const [name, value] of Object.entries(headers)) res.setHeader(name, value);
		res.writeHead(status);
		res.end(body);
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
function answer(status: number, body: string | Uint8Array<ArrayBuffer>, headers: Fields): Response {
	const lines = Object.entries(headers).flatMap(([name, value]) =>
		(Array.isArray(value) ? value : [value]).map((v): [string, string] => [name, v]),
	);
	return new Response(body.length === 0 ? null : body, { status, headers: lines });
}

/** A served body that yields `first`, when given, and then never another chunk, recording
 * whether its reader cancelled it: what a document read meets from an origin that stops
 * sending, before or after its first bytes. */
export function stalledBody(first?: Uint8Array): { stream: ReadableStream<Uint8Array>; cancelled: () => boolean } {
	let cancelled = false;
	let sent = false;
	const stream = new ReadableStream<Uint8Array>({
		pull(controller) {
			if (first !== undefined && !sent) {
				sent = true;
				controller.enqueue(first);
				return;
			}
			return new Promise<void>(() => undefined);
		},
		cancel() {
			cancelled = true;
		},
	});
	return { stream, cancelled: () => cancelled };
}

/** fetchRouting, answering every request with `status`, `body` and `headers`. */
export function fetchAnswering(status: number, body: string | Uint8Array<ArrayBuffer> = "", headers: Fields = {}) {
	return fetchRouting(() => answer(status, body, headers));
}

/** fetchRouting, answering each URL in `docs` with its body and header fields, and every other
 * URL with a 404. */
export function fetchServing(docs: Record<string, { body: string; headers?: Fields }>) {
	return fetchRouting((url) => {
		const doc = docs[url];
		return doc === undefined ? answer(404, "", {}) : answer(200, doc.body, doc.headers ?? {});
	});
}
