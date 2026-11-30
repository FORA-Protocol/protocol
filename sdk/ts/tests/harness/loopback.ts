// Real HTTP servers on a free 127.0.0.1 port, and fixed answers in process or on such a server.

import { createServer, type IncomingMessage, type RequestListener, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import type { FetchLike } from "../../resolvers/fetch.ts";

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
		res.writeHead(200, { "content-type": "application/json" });
		res.end("{}");
	});
}

/** Response header fields; a header given as an array goes out as one field line per value. */
export type Fields = Record<string, string | string[]>;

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

/** A fetch that answers every request with `status`, `body` and `headers`, and keeps the URL
 * of each request it answered in `seen`. An empty body is no body, as a 304 or a 3xx carries. */
export function fetchAnswering(
	status: number,
	body: string | Uint8Array<ArrayBuffer> = "",
	headers: Fields = {},
): { fetch: FetchLike; seen: string[] } {
	const seen: string[] = [];
	const lines = Object.entries(headers).flatMap(([name, value]) =>
		(Array.isArray(value) ? value : [value]).map((v): [string, string] => [name, v]),
	);
	const fetch: FetchLike = async (url) => {
		seen.push(url);
		return new Response(body.length === 0 ? null : body, { status, headers: lines });
	};
	return { fetch, seen };
}
