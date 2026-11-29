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
