// The peer run's proxy listener: the global setup of every vitest run
// (vitest.config.ts), part of the peer harness (tests/harness/peernet.ts).
//
// scripts/peer-suites.sh sets NODE_USE_ENV_PROXY=1 and the proxy variables on the peer
// test process, each naming the peer's own address at the port /peer-tls/proxy.json gives,
// and writes their names into that file. With them, Node routes the global fetch and
// undici's global dispatcher through that address; no leg the SDK builds dials that way,
// so this listener must accept no connection from a leg. It answers each connection with
// 502 and forwards nothing. It reads the address and the names from the mounted file
// (peer-material.ts), as the peer harness reads the leaf, and reads no environment. It
// runs once per run, in vitest's main process, because Node reads the variables once,
// when a process starts, and every test file's process reads the same ones. Before any
// test file runs, its canary sends one request through Node's global fetch, which the
// listener must count: that shows the variables and NODE_USE_ENV_PROXY=1 reached the run,
// on a Node that honours them, so a run without them fails here instead of passing every
// proxy check. A leg that used the proxy also fails its own test, since the listener
// forwards nothing: its request never reaches the peer. The teardown fails the run and
// names the proxy as the reason.

import { createServer, type Socket } from "node:net";
import { setTimeout as sleep } from "node:timers/promises";

import { close } from "./loopback.ts";
import { castHost, guardedPeerAddress, OUTSIDE, onPeerNetwork, proxyContract, tlsMaterial } from "./peer-material.ts";

/** Answers a proxy request with 502 and closes the connection, forwarding nothing. A proxy
 * that closed the connection without an answer would leave undici retrying the CONNECT, one
 * new connection after another, for the rest of the run. */
function refuse(socket: Socket): void {
	socket.on("error", () => undefined);
	socket.setTimeout(5_000, () => socket.destroy());
	socket.once("data", () => socket.end("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
}

/** Sends one request for `name` through Node's global fetch, which takes its proxy from the
 * environment under NODE_USE_ENV_PROXY=1, and fails unless `accepted` grows within a few
 * seconds. The listener forwards nothing, so the request itself fails; only the count
 * matters. A NO_PROXY that exempts the peer also fails it. */
async function canary(name: string, accepted: string[], proxy: string, variables: string[]): Promise<void> {
	const ended = await fetch(`https://${name}/`, { signal: AbortSignal.timeout(10_000) }).then(
		async (response) => {
			await response.body?.cancel();
			return `status ${response.status}`;
		},
		(err: unknown) => String(err),
	);
	for (const deadline = Date.now() + 5_000; accepted.length === 0 && Date.now() < deadline; ) {
		await sleep(10);
	}
	if (accepted.length === 0) {
		throw new Error(
			`Node's global fetch never connected to the proxy listener at ${proxy} (its request ended in ${ended}): ` +
				`the test process must have NODE_USE_ENV_PROXY=1 and ${variables.join(", ")} set to http://${proxy}, ` +
				`run on a Node that honours them, and no NO_PROXY that exempts ${name}; ${OUTSIDE}`,
		);
	}
}

/** Listens on the proxy address for the whole run, checked by the canary; the returned
 * teardown fails when any connection arrived after it. Off the peer network there is no
 * address to listen on, so it starts nothing: a test that asks for a peer fails there. */
export default async function setup(): Promise<() => Promise<void>> {
	if (!onPeerNetwork()) {
		return async () => undefined;
	}
	const { port, variables } = proxyContract();
	const name = castHost(tlsMaterial().cert, "peer");
	const host = await guardedPeerAddress(name);
	const accepted: string[] = [];
	const server = createServer((socket: Socket) => {
		accepted.push(`${socket.remoteAddress ?? "?"}:${socket.remotePort ?? "?"}`);
		refuse(socket);
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(port, host, resolve);
	});
	try {
		await canary(name, accepted, `${host}:${port}`, variables);
	} catch (err) {
		await close(server);
		throw err;
	}
	// The baseline: from here on, no connection may arrive.
	accepted.length = 0;
	return async () => {
		await close(server);
		if (accepted.length > 0) {
			throw new Error(
				`${accepted.length} connections reached the proxy at ${host}:${port}, which ${variables.join(", ")} name ` +
					`(from ${accepted.join(", ")}): a leg the SDK builds took a proxy from the environment`,
			);
		}
	};
}
