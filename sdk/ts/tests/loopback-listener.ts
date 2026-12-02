// Starts and stops a listener the tests run themselves. Every test that runs a server of
// its own, and the peer's https server, start it on an ephemeral port with listen and stop
// it with close, or run against it inside withServer, which does both; a test that counts
// the connections a server accepts does it with countConnections. The peer run's proxy
// listener binds the fixed port its contract names, so it starts itself, and stops with
// close. A client test that dials a server on 127.0.0.1 over plaintext does it inside
// withLoopback. This module imports nothing from the SDK and nothing from vitest, so
// vitest's global setup (peernet-proxy.ts) loads it as well as the test files do.

import type { Server as HttpServer } from "node:http";
import type { Server as HttpsServer } from "node:https";
import type { Server } from "node:net";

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

/** Starts `server` on 127.0.0.1, runs `run` with the http URL of `path` on it (with an
 * empty `path`, the server's origin), and closes the server once `run` settles. */
export async function withServer<T>(server: Server, path: string, run: (url: string) => Promise<T>): Promise<T> {
	const url = `${(await listen(server)).origin}${path}`;
	try {
		return await run(url);
	} finally {
		await close(server);
	}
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

/** Runs `run` with SKIP_SSRF and ALLOW_INSECURE set, the two deployment flags that let a
 * client dial a loopback origin over plaintext, and restores both afterwards. */
export async function withLoopback<T>(run: () => Promise<T>): Promise<T> {
	const saved = [process.env.SKIP_SSRF, process.env.ALLOW_INSECURE];
	process.env.SKIP_SSRF = "true";
	process.env.ALLOW_INSECURE = "true";
	try {
		return await run();
	} finally {
		if (saved[0] === undefined) delete process.env.SKIP_SSRF;
		else process.env.SKIP_SSRF = saved[0];
		if (saved[1] === undefined) delete process.env.ALLOW_INSECURE;
		else process.env.ALLOW_INSECURE = saved[1];
	}
}
