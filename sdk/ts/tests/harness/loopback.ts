// A real HTTP server on a free 127.0.0.1 port, and its stop.

import { createServer, type RequestListener, type Server } from "node:http";
import type { AddressInfo } from "node:net";

/** A started loopback server. */
export interface Loopback {
	server: Server;
	port: number;
	/** `http://127.0.0.1:<port>`. */
	url: string;
	/** Close every connection the server holds, and resolve once it has stopped listening. */
	stop: () => Promise<void>;
}

/** Start a real server on 127.0.0.1 at a free port. */
export async function listenLoopback(handler: RequestListener): Promise<Loopback> {
	const server = createServer(handler);
	await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
	const port = (server.address() as AddressInfo).port;
	return {
		server,
		port,
		url: `http://127.0.0.1:${port}`,
		stop: () => {
			server.closeAllConnections();
			return new Promise<void>((done) => server.close(() => done()));
		},
	};
}

/** Start a loopback server that answers every request with `status`, `headers` and `body`.
 * A header given as an array goes out as one field line per value. */
export function listenAnswering(
	status: number,
	body: string,
	headers: Record<string, string | string[]> = {},
): Promise<Loopback> {
	return listenLoopback((_req, res) => {
		for (const [name, value] of Object.entries(headers)) res.setHeader(name, value);
		res.writeHead(status);
		res.end(body);
	});
}
