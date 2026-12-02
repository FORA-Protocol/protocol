// Starts and stops a listener the tests run themselves. Every test that runs a server of
// its own, and the peer's https server, start it on an ephemeral port with listen or
// listenURL and stop it with close, or run against it inside withServer, which does both.
// The peer run's proxy listener binds the fixed port its contract names, so it starts
// itself, and stops with close. A client test that dials a server on 127.0.0.1 over
// plaintext does it inside withLoopback. This module imports nothing from the SDK and
// nothing from vitest, so vitest's global setup (peernet-proxy.ts) loads it as well as the
// test files do.

import type { Server } from "node:net";

/** The address a test's own server listens on unless it names another. */
export const LOOPBACK = "127.0.0.1";

/** Starts `server` on an ephemeral port of `host` and returns that port. */
export async function listen(server: Server, host = LOOPBACK): Promise<number> {
	await new Promise<void>((resolve) => server.listen(0, host, resolve));
	const address = server.address();
	if (address === null || typeof address === "string") {
		throw new Error(`the server did not start listening on a TCP port of ${host}`);
	}
	return address.port;
}

/** Starts `server` on an ephemeral port of 127.0.0.1 and returns the http URL of `path`. */
export async function listenURL(server: Server, path = "/"): Promise<string> {
	return `http://${LOOPBACK}:${await listen(server)}${path}`;
}

/** Starts `server` on 127.0.0.1, runs `run` with the http URL of `path` on it, and closes
 * the server once `run` settles. */
export async function withServer<T>(server: Server, path: string, run: (url: string) => Promise<T>): Promise<T> {
	const url = await listenURL(server, path);
	try {
		return await run(url);
	} finally {
		await close(server);
	}
}

/** Closes `server` and waits until it has closed. */
export async function close(server: Server): Promise<void> {
	await new Promise<void>((resolve) => server.close(() => resolve()));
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
