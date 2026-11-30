// The peer run's proxy listener: the global setup of `vitest run --mode peer`
// (vitest.config.ts), part of the peer harness (tests/peernet.ts).
//
// scripts/peer-suites.sh sets NODE_USE_ENV_PROXY=1 and the proxy variables on the peer
// test process, each naming the peer's own address at the port /peer-tls/proxy.json gives,
// and writes their names into that file. With them, Node routes the global fetch and
// undici's global dispatcher through that address; no leg the SDK builds dials that way,
// so this listener must accept no connection. It reads the address and the names from the
// mounted file (peer-material.ts), as the peer harness reads the leaf, and reads no
// environment. It runs once per run, in vitest's main process, because Node reads the
// variables once, when a process starts, and every test file's process reads the same
// ones. A leg that used the proxy also fails its own test, since the listener forwards
// nothing: its request never reaches the peer. The teardown fails the run and names the
// proxy as the reason.

import { createServer, type Socket } from "node:net";

import { guardedPeerAddress, leafName, proxyContract, tlsMaterial } from "./peer-material.ts";

/** Listens on the proxy address for the whole run; the returned teardown fails when any
 * connection arrived. */
export default async function setup(): Promise<() => Promise<void>> {
	const { port, variables } = proxyContract();
	const host = await guardedPeerAddress(leafName(tlsMaterial().cert));
	const accepted: string[] = [];
	const server = createServer((socket: Socket) => {
		accepted.push(`${socket.remoteAddress ?? "?"}:${socket.remotePort ?? "?"}`);
		socket.destroy();
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(port, host, resolve);
	});
	return async () => {
		await new Promise<void>((resolve) => server.close(() => resolve()));
		if (accepted.length > 0) {
			throw new Error(
				`${accepted.length} connections reached the proxy at ${host}:${port}, which ${variables.join(", ")} name ` +
					`(from ${accepted.join(", ")}): a leg the SDK builds took a proxy from the environment`,
			);
		}
	};
}
