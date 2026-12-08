// The peer run's material and address, read the same way by the peer harness
// (tests/harness/peernet.ts) and the run's proxy listener (tests/harness/peernet-proxy.ts, vitest's global
// setup, where a test file's imports such as vitest's own cannot be loaded). Everything here
// comes from what scripts/peer-suites.sh mounts at /peer-tls, and the name the leaf gives;
// nothing is read from the environment.

import { X509Certificate } from "node:crypto";
import { lookup } from "node:dns/promises";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import network from "../../../parity/peer-network.json" with { type: "json" };
import { blockedAddress } from "../../resolvers/index.ts";

/** Where scripts/peer-suites.sh mounts the run's test CA and the peer's leaf. */
const TLS_DIR = "/peer-tls";

/** Ends every failure that means the test process is not where, or not how,
 * scripts/peer-suites.sh runs it. */
export const OUTSIDE = "a test that sends a request runs only on the peer network; run scripts/peer-suites.sh ts";

let material: { ca: string; cert: string; key: string } | undefined;

/** Whether this process runs on the peer network, where scripts/peer-suites.sh mounts the run's
 * material. Elsewhere a fixture that needs a peer fails with OUTSIDE. */
export function onPeerNetwork(): boolean {
	return existsSync(join(TLS_DIR, "proxy.json"));
}

/** The run's TLS material, or a failure that says how to get it: outside the peer network
 * there is none, and a peer test fails rather than skips. */
export function tlsMaterial(): { ca: string; cert: string; key: string } {
	try {
		// The run mounts the files once and never rewrites them, so a process reads them once.
		material ??= {
			ca: readFileSync(join(TLS_DIR, "ca.pem"), "utf8"),
			cert: readFileSync(join(TLS_DIR, "leaf.pem"), "utf8"),
			key: readFileSync(join(TLS_DIR, "leaf.key"), "utf8"),
		};
		return material;
	} catch (err) {
		throw new Error(`no peer TLS material at ${TLS_DIR} (${String(err)}): ${OUTSIDE}`);
	}
}

/** The domain every host of the cast sits under. */
export const CAST_DOMAIN: string = network.domain;

/** The fixture agent's host, keyid and requester id, as sdk/parity/peer-network.json names them. */
export const AGENT_IDENTITY: Readonly<{ host: string; keyid: string; requester_id: string }> = network.agent;

/** The short name of a host of the cast (ADR-005 section 5), one of `cast` in
 * sdk/parity/peer-network.json: a peer named `exchange` is served at `exchange.fora.test`. The
 * run's leaf must name it, and a name that is not in the list fails there. */
export type CastName = string;

const leafNamesOf = new Map<string, string[]>();

/** Every DNS name of the run's leaf. A leaf that also names an IP address is refused: a leg
 * that checked the certificate against the address it dialled instead of the name it was
 * given would then pass. */
export function leafNames(cert: string): string[] {
	const known = leafNamesOf.get(cert);
	if (known !== undefined) return known;
	const entries = (new X509Certificate(cert).subjectAltName ?? "").split(", ").filter((e) => e !== "");
	const names = entries.map((e) => e.match(/^DNS:(.+)$/)?.[1]);
	if (entries.length === 0 || names.some((n) => n === undefined)) {
		throw new Error(`${TLS_DIR}/leaf.pem names ${entries.join(", ") || "nothing"}, want DNS names only`);
	}
	leafNamesOf.set(cert, names as string[]);
	return names as string[];
}

/** The host name of the cast member `name`, which the run's leaf must name. */
export function castHost(cert: string, name: CastName): string {
	const host = `${name}.${CAST_DOMAIN}`;
	const names = leafNames(cert);
	if (!names.includes(host)) {
		throw new Error(`${TLS_DIR}/leaf.pem names ${names.join(", ")}, not ${host}: ${OUTSIDE}`);
	}
	return host;
}

/** The first refused address of each /16 already scanned, or undefined when none is. The scan
 * walks 65,536 addresses and a /16's answer does not change within a run. */
const refusedIn = new Map<string, string | undefined>();

/** The address of every host of `address`'s /16 the SDK's classifier refuses, the first one
 * only: a change of the blocked ranges that reaches any address the peer network can hand
 * out then fails every run, not only the run whose /24 it happens to cover. */
function refusedInBlock(address: string): string | undefined {
	const [a, b] = address.split(".");
	const block = `${a}.${b}`;
	if (!refusedIn.has(block)) refusedIn.set(block, scanBlock(block));
	return refusedIn.get(block);
}

function scanBlock(block: string): string | undefined {
	for (let third = 0; third < 256; third++) {
		for (let fourth = 0; fourth < 256; fourth++) {
			const candidate = `${block}.${third}.${fourth}`;
			if (blockedAddress(candidate)) return candidate;
		}
	}
	return undefined;
}

/** The one address `name` resolves to, checked through the SDK's own classifier with every
 * other address of its /16: a peer the guard would refuse cannot stand for one the SDK
 * reaches through its guarded path. */
export async function guardedPeerAddress(name: string): Promise<string> {
	const records = await lookup(name, { all: true }).catch((err: unknown) => {
		throw new Error(`${name} does not resolve (${String(err)}); ${OUTSIDE}`);
	});
	const only = records.length === 1 ? records[0] : undefined;
	if (only === undefined || only.family !== 4) {
		const found = records.map((r) => r.address).join(", ");
		throw new Error(`${name} resolves to [${found}], want the container's one IPv4 address`);
	}
	const refused = blockedAddress(only.address) ? only.address : refusedInBlock(only.address);
	if (refused !== undefined) {
		throw new Error(
			`${name} resolves to ${only.address}, and the SDK's SSRF guard blocks ${refused} (blockedAddress): ` +
				"the peer network must use public address space the guard passes; see STACK_BLOCK in scripts/peer-net.sh",
		);
	}
	return only.address;
}

/** /peer-tls/proxy.json, which scripts/peer-suites.sh writes: the port of the proxy address
 * on the container's own address, and the proxy variables it sets to that address on the
 * peer test process. */
export function proxyContract(): { port: number; variables: string[] } {
	let contract: { port?: unknown; variables?: unknown };
	try {
		contract = JSON.parse(readFileSync(join(TLS_DIR, "proxy.json"), "utf8"));
	} catch (err) {
		throw new Error(`no proxy contract at ${TLS_DIR}/proxy.json (${String(err)}): ${OUTSIDE}`);
	}
	const { port, variables } = contract;
	if (typeof port !== "number" || port <= 0 || !Array.isArray(variables) || variables.length === 0) {
		throw new Error(`${TLS_DIR}/proxy.json gives ${JSON.stringify(contract)}, want a port and the proxy variables`);
	}
	return { port, variables: variables.map(String) };
}

/** The names the run's hosts file maps to reserved addresses, for the guard's name-based
 * refusals: each name resolves to the address beside it, and no peer listens there. They are the
 * `reserved` list of sdk/parity/peer-network.json. */
export const RESERVED_NAMES = network.reserved.map(({ name, label, address }) => ({
	label,
	host: `${name}.${CAST_DOMAIN}`,
	address,
}));

/** The addresses `host` resolves to through the run's hosts file. */
export async function resolvesTo(host: string): Promise<string[]> {
	return (await lookup(host, { all: true })).map((r) => r.address);
}
