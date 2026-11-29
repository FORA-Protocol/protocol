// A real HTTP server on a free 127.0.0.1 port.

import { createServer, type RequestListener, type Server } from "node:http";
import type { AddressInfo } from "node:net";

/** Start a real server on 127.0.0.1 at a free port; resolves to it and its port. */
export async function listenLoopback(handler: RequestListener): Promise<[Server, number]> {
	const server = createServer(handler);
	await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
	return [server, (server.address() as AddressInfo).port];
}
