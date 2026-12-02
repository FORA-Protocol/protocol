// The real in-process origin the resolver suites read from: a node:http server on
// 127.0.0.1:0 serving the documents resolvers-harness.ts builds, with the key directory
// signed by the keys that module minted. It serves what resolvers-harness.ts builds;
// building the documents and serving them are separate jobs, so they are separate modules.
// A test that runs a server of its own starts it with listen and stops it with close.

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import {
	JWKS_PATH,
	MANIFEST_PATH,
	REVOCATION_PATH,
	signedDirectoryHeaders,
	WBA_DIR_PATH,
} from "./resolvers-harness.ts";

/** Start `server` on an ephemeral port of 127.0.0.1 and return the URL of `path` on it. */
export async function listen(server: Server, path = "/"): Promise<string> {
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const { port } = server.address() as AddressInfo;
	return `http://127.0.0.1:${port}${path}`;
}

/** Close `server` and wait until it has closed. */
export async function close(server: Server): Promise<void> {
	await new Promise<void>((resolve) => server.close(() => resolve()));
}

interface OriginState {
	wba?: string;
	wbaSignedBy?: readonly string[] | undefined;
	wbaStatus: number;
	wbaHits: number;
	rev?: string;
	jwks?: string;
	jwksStatus: number;
	jwksHits: number;
	manifest?: string;
	manifestStatus: number;
	manifestHits: number;
}

/** A real in-process origin serving the WBA directory, revocation snapshot,
 * JWKS key doc, and fora.json manifest. Each doc is independently settable so a
 * test can rotate keys, publish a new revocation snapshot, or force a 500. */
export interface Origin {
	url: string;
	host: string;
	/** Serve `body` as the key directory, signed by every listed registered key, or only
	 * by those whose `x` is in `signedBy`. */
	setWBA(body: string, signedBy?: readonly string[]): void;
	setWBAStatus(code: number): void;
	wbaHits(): number;
	setRevocation(body: string): void;
	setJwks(body: string): void;
	setJwksStatus(code: number): void;
	jwksHits(): number;
	setManifest(body: string): void;
	setManifestStatus(code: number): void;
	manifestHits(): number;
	/** How many TCP connections the origin has accepted. A refusal before the dial makes
	 * none, so this, not a request count, tells a refused fetch from one that reached the
	 * origin and then failed (on a TLS handshake, say). */
	connections(): number;
	revocationURL(): string;
	close(): Promise<void>;
}

function route(state: OriginState, path: string): { code: number; body: string } | undefined {
	if (path === WBA_DIR_PATH) {
		state.wbaHits += 1;
		if (state.wbaStatus !== 0) return { code: state.wbaStatus, body: "" };
		if (state.wba === undefined) return { code: 404, body: "" };
		return { code: 200, body: state.wba };
	}
	if (path === REVOCATION_PATH) {
		if (state.rev === undefined) return { code: 404, body: "" };
		return { code: 200, body: state.rev };
	}
	if (path === JWKS_PATH) {
		state.jwksHits += 1;
		if (state.jwksStatus !== 0) return { code: state.jwksStatus, body: "" };
		if (state.jwks === undefined) return { code: 404, body: "" };
		return { code: 200, body: state.jwks };
	}
	if (path === MANIFEST_PATH) {
		state.manifestHits += 1;
		if (state.manifestStatus !== 0) return { code: state.manifestStatus, body: "" };
		if (state.manifest === undefined) return { code: 404, body: "" };
		return { code: 200, body: state.manifest };
	}
	return undefined;
}

/** Start a real origin on 127.0.0.1:0. */
export async function startOrigin(): Promise<Origin> {
	const state: OriginState = {
		wbaStatus: 0,
		wbaHits: 0,
		jwksStatus: 0,
		jwksHits: 0,
		manifestStatus: 0,
		manifestHits: 0,
	};
	const server: Server = createServer((req, res) => {
		const path = (req.url ?? "").split("?")[0] ?? "";
		const hit = route(state, path);
		if (hit === undefined) {
			res.writeHead(404);
			res.end();
			return;
		}
		if (path !== WBA_DIR_PATH || hit.code !== 200) {
			res.writeHead(hit.code, { "content-type": "application/json" });
			res.end(hit.body);
			return;
		}
		void signedDirectoryHeaders(req.headers.host ?? "", hit.body, state.wbaSignedBy).then((headers) => {
			res.writeHead(200, headers);
			res.end(hit.body);
		});
	});
	let connections = 0;
	server.on("connection", () => {
		connections += 1;
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const addr = server.address() as AddressInfo;
	const host = `127.0.0.1:${addr.port}`;
	const url = `http://${host}`;
	return {
		url,
		host,
		setWBA: (b, signedBy) => {
			state.wba = b;
			state.wbaSignedBy = signedBy;
		},
		setWBAStatus: (c) => {
			state.wbaStatus = c;
		},
		wbaHits: () => state.wbaHits,
		setRevocation: (b) => {
			state.rev = b;
		},
		setJwks: (b) => {
			state.jwks = b;
		},
		setJwksStatus: (c) => {
			state.jwksStatus = c;
		},
		jwksHits: () => state.jwksHits,
		setManifest: (b) => {
			state.manifest = b;
		},
		setManifestStatus: (c) => {
			state.manifestStatus = c;
		},
		manifestHits: () => state.manifestHits,
		connections: () => connections,
		revocationURL: () => url + REVOCATION_PATH,
		close: () => new Promise<void>((resolve) => server.close(() => resolve())),
	};
}
