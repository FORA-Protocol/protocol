// Loopback servers and fixed answers.

import { createServer, type IncomingMessage, type RequestListener, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import type { FetchInit } from "../../resolvers/fetch.ts";
import { ContentTypeJSON } from "../../src/wire.ts";

/** What the guarded fetch's address guard says when it refuses to dial 127.0.0.1. */
export const LOOPBACK_REFUSAL = "SSRF guard: refusing to dial 127.0.0.1";

/** A started loopback server. */
export interface Loopback {
	server: Server;
	/** `127.0.0.1:<port>`. */
	host: string;
	/** `http://<host>`. */
	url: string;
	/** Close every connection the server holds, and resolve once it has stopped listening. */
	stop: () => Promise<void>;
}

/** Start a real server on 127.0.0.1 at a free port. */
export async function listenLoopback(handler: RequestListener): Promise<Loopback> {
	const server = createServer(handler);
	await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
	const host = `127.0.0.1:${(server.address() as AddressInfo).port}`;
	return {
		server,
		host,
		url: `http://${host}`,
		stop: () => {
			server.closeAllConnections();
			return new Promise<void>((done) => server.close(() => done()));
		},
	};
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
