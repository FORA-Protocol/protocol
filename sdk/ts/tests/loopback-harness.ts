// How a suite reaches its in-process plaintext listener through the SDK's public seams.
//
// The SDK dials https only on every leg that reaches a host another party named, and its
// guarded transports refuse loopback, and no switch turns either check off. So a test of a
// resolver face addresses its peer with an https URL for a 127.0.0.1 origin and injects the
// face's `fetch` (httpsToLoopback in resolvers-harness.ts), which routes that URL to the
// origin's plaintext listener: the same option a deployment uses to reach a private peer.
// The host, and so every signature's @authority and @target-uri, is left as the SDK built
// it; only the dial is plaintext.
//
// createGuardedFetch() itself takes no transport, and the client's delivery fetch is
// reached through its own guarded dispatcher, so both are reached only from a peer test
// (tests/peernet.ts). A test supplies the client's contentDispatcher only to show that a
// supplied dispatcher is used as given, with an in-memory recorder (recording-dispatcher.ts).

import type { Server, Socket } from "node:net";

const HTTPS_LOOPBACK = /^https:\/\/127\.0\.0\.1:/;

/** The plaintext URL of an https URL for a 127.0.0.1 origin; any other URL unchanged. */
export function toPlaintextLoopback(url: string): string {
	return url.replace(HTTPS_LOOPBACK, "http://127.0.0.1:");
}

/** Start `server` on `host`, 127.0.0.1 unless given, and `port`, a free one unless given,
 * and return the port. A listen that fails rejects. */
export async function listenLoopback(server: Server, host = "127.0.0.1", port = 0): Promise<number> {
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(port, host, () => {
			server.off("error", reject);
			resolve();
		});
	});
	const address = server.address();
	if (address === null || typeof address === "string") throw new Error("no port");
	return address.port;
}

/** Record each connection `server` accepts, as the remote `address:port`, whether or not
 * a request or a TLS handshake follows: the observable that tells a refusal before the
 * dial from a dial that reached the server. Call it before the server listens. */
export function acceptedConnections(server: Server): string[] {
	const accepted: string[] = [];
	server.on("connection", (socket: Socket) => {
		accepted.push(`${socket.remoteAddress ?? "?"}:${socket.remotePort ?? "?"}`);
	});
	return accepted;
}

/** Close `server`, and resolve once it has stopped listening. */
export function closeLoopback(server: Server): Promise<void> {
	return new Promise<void>((resolve) => server.close(() => resolve()));
}

/** Start `server` on 127.0.0.1 and a free port, and return the https URL a suite names it
 * by (routed to the plaintext listener by httpsToLoopback in resolvers-harness.ts). */
export async function listenHttps(server: Server): Promise<string> {
	return `https://127.0.0.1:${await listenLoopback(server)}`;
}
