// Loopback servers and routed fetches. A test that runs a server of its own, and the peer's
// https server, start it on an ephemeral port with listen and stop it with close; a test that
// counts the connections a server accepts uses countConnections. The peer run's proxy listener
// (tests/harness/peernet-proxy.ts), the global setup of the peer run, imports this module, so it
// imports nothing from vitest.

import type { Server as HttpServer } from "node:http";
import type { Server as HttpsServer } from "node:https";
import type { Server } from "node:net";

import type { FetchInit } from "../../resolvers/fetch.ts";

/** The address a test's own server listens on unless it names another. */
export const LOOPBACK = "127.0.0.1";

/** Starts `server` on an ephemeral port of `host` and returns the http URL of its root,
 * which carries the bound host and port. A test's own server is reached at that URL; the
 * peer's https server reads only its port. */
export async function listen(server: Server, host = LOOPBACK): Promise<URL> {
	await new Promise<void>((resolve) => server.listen(0, host, resolve));
	const address = server.address();
	if (address === null || typeof address === "string") {
		throw new Error(`the server did not start listening on a TCP port of ${host}`);
	}
	return new URL(`http://${host}:${address.port}`);
}

/** Closes `server` and waits until it has closed. An http or https server first drops the
 * connections it still holds, so a client that keeps a socket open, idle in its pool or
 * stalled mid-answer, does not hold the close open until that client lets the socket go. */
export async function close(server: Server | HttpServer | HttpsServer): Promise<void> {
	if ("closeAllConnections" in server) server.closeAllConnections();
	await new Promise<void>((resolve) => server.close(() => resolve()));
}

/** Counts the TCP connections `server` accepts from now on, and returns what reads the
 * count. A dial refused before it connects adds none. */
export function countConnections(server: Server): () => number {
	let connections = 0;
	server.on("connection", () => {
		connections += 1;
	});
	return () => connections;
}

/** The relative Location of the hop at `path` in a redirect chain where /n redirects to
 * /(n-1), or undefined at /0, the end of the chain, and at any path that is not a number. */
export function countdownLocation(path: string): string | undefined {
	const n = Number.parseInt(path.slice(1), 10) || 0;
	return n > 0 ? `/${n - 1}` : undefined;
}

/** A started loopback server. */
export interface Loopback {
	server: HttpServer;
	/** `127.0.0.1:<port>`. */
	host: string;
	/** `http://<host>`. */
	url: string;
	/** Close every connection the server holds, and resolve once it has stopped listening. */
	stop: () => Promise<void>;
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
