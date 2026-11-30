// The peer run's proxy listener: the global setup of `vitest run --mode peer`
// (vitest.config.ts), part of the peer harness (tests/peernet.ts).
//
// scripts/peer-suites.sh sets NODE_USE_ENV_PROXY=1 and the proxy variables on the peer
// test process, each naming PEER_PROXY, and names those variables in
// PEER_PROXY_VARIABLES. With them, Node routes the global fetch and
// undici's global dispatcher through that address; no leg the SDK builds dials that way,
// so this listener must accept no connection. It runs once per run, in vitest's main
// process, because Node reads the variables once, when a process starts, and every test
// file's process reads the same ones. A leg that used the proxy also fails its own test,
// since the listener forwards nothing: its request never reaches the peer. The teardown
// fails the run and names the proxy as the reason.

import { createServer, type Socket } from "node:net";

/** PEER_PROXY, the address the proxy variables name, or a failure that says how to run
 * the suite: each variable PEER_PROXY_VARIABLES names must hold it, since a test process
 * run without them would leave the listener unnamed. */
function proxyAddress(): { host: string; port: number } {
	const want = process.env.PEER_PROXY ?? "";
	const names = (process.env.PEER_PROXY_VARIABLES ?? "").split(/\s+/).filter((name) => name !== "");
	let unset = names.find((name) => process.env[name] !== want);
	if (names.length === 0) unset = "PEER_PROXY_VARIABLES";
	if (want === "") unset = "PEER_PROXY";
	if (unset !== undefined || process.env.NODE_USE_ENV_PROXY !== "1") {
		throw new Error(
			`want NODE_USE_ENV_PROXY=1, and PEER_PROXY in every variable PEER_PROXY_VARIABLES names ` +
				`(${unset ?? "NODE_USE_ENV_PROXY"} is not); run scripts/peer-suites.sh ts`,
		);
	}
	const url = new URL(want);
	if (url.protocol !== "http:" || url.port === "") {
		throw new Error(`PEER_PROXY is ${want}, want http://<address>:<port>`);
	}
	return { host: url.hostname, port: Number(url.port) };
}

/** Listens on the proxy address for the whole run; the returned teardown fails when any
 * connection arrived. */
export default async function setup(): Promise<() => Promise<void>> {
	const { host, port } = proxyAddress();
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
				`${accepted.length} connections reached the proxy at ${host}:${port}, which the environment names ` +
					`(from ${accepted.join(", ")}): a leg the SDK builds took a proxy from the environment`,
			);
		}
	};
}
