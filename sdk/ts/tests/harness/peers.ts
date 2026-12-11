// The peer (ADR-005 section 4): a live TLS server on the peer network at `<name>.fora.test`,
// that records every request and answers with an Answer. The SDK reaches it through its normal
// guarded path, with the run's test CA as its trust parameter; nothing here relaxes the guard.
// A peer closes when the test that started it ends (the `peer` and `peers` fixtures in
// harness/test.ts), and a test outside scripts/peer-suites.sh fails on its first peer with
// the command to run.

import { createServer, type Server as HttpServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createTlsServer, type Server } from "node:https";
import { connect, type Socket } from "node:net";

import { utf8Bytes } from "@fora-protocol/sdk-l1/base64url";
import {
	type RequestKeyResolver,
	type VerifyRequestHeaders,
	type VerifyVerdict,
	verifyRequestServer,
} from "../../core/verify-request.ts";
import { Answer } from "./answers.ts";
import { Gate } from "./gate.ts";
import { close, countConnections, LOOPBACK, listen } from "./loopback.ts";
import { type CastName, castHost, guardedPeerAddress, tlsMaterial } from "./peer-material.ts";
import { memoryReplayStore } from "./requests.ts";

/** One request a peer received. */
export class Request {
	/** The server-side verifier's result, set only after `peer.verifyWith`. */
	verdict: VerifyVerdict | undefined;

	constructor(
		readonly method: string,
		/** The path and query, as sent. */
		readonly target: string,
		/** The header fields as name and value pairs, names lowercased. */
		readonly headers: readonly (readonly [string, string])[],
		readonly body: Uint8Array<ArrayBuffer>,
		readonly url: string,
	) {}

	/** The path, without the query. */
	get path(): string {
		return this.target.split("?")[0] ?? "";
	}

	/** The query, without its `?`: empty when there is none. */
	get query(): string {
		const at = this.target.indexOf("?");
		return at < 0 ? "" : this.target.slice(at + 1);
	}

	/** The field `name` joined as the HTTP stack joins repeated lines, or undefined. */
	header(name: string): string | undefined {
		const values = this.headerAll(name);
		return values.length === 0 ? undefined : values.join(", ");
	}

	/** Every value of the field `name`, in order. */
	headerAll(name: string): string[] {
		const lower = name.toLowerCase();
		return this.headers.filter(([n]) => n === lower).map(([, v]) => v);
	}

	/** The header fields as a record keyed by lowercased name, a repeated name joined as the HTTP
	 * stack joins it. */
	fields(): Record<string, string> {
		const out: Record<string, string> = {};
		for (const [name, value] of this.headers) out[name] = out[name] === undefined ? value : `${out[name]}, ${value}`;
		return out;
	}

	/** The body as text. */
	text(): string {
		return new TextDecoder().decode(this.body);
	}

	/** The body decoded as JSON. */
	json(): Record<string, unknown> {
		return JSON.parse(this.text()) as Record<string, unknown>;
	}
}

/** A function that answers one request. */
export type Responder = (request: Request) => Answer | Promise<Answer>;

/** The wall clock in epoch seconds, a verifying peer's instant unless a test names its clock. */
const wallSeconds = (): number => Math.floor(Date.now() / 1000);

const NOT_FOUND = Answer.bytes("", 404);

function pairsOf(req: IncomingMessage): (readonly [string, string])[] {
	const out: (readonly [string, string])[] = [];
	for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
		out.push([(req.rawHeaders[i] ?? "").toLowerCase(), req.rawHeaders[i + 1] ?? ""]);
	}
	return out;
}

async function readBody(req: IncomingMessage): Promise<Uint8Array<ArrayBuffer>> {
	const chunks: Buffer[] = [];
	for await (const chunk of req) chunks.push(chunk as Buffer);
	return new Uint8Array(Buffer.concat(chunks));
}

/** Writes `answer` to `res`, the way its mode says. */
function send(answer: Answer, res: ServerResponse): void {
	if (answer.mode === "reset") {
		res.socket?.destroy();
		return;
	}
	res.writeHead(
		answer.status === 0 ? 200 : answer.status,
		answer.headers.map(([n, v]) => [n, v]),
	);
	if (answer.mode === "stall") {
		res.write(answer.body);
		return;
	}
	res.end(answer.body);
}

/** How a peer is served. */
export interface PeerOptions {
	/** Serve plain http instead of TLS, under the same name and address, recording the same
	 * way: for a test of what the SDK does with an http URL. */
	plaintext?: boolean;
}

/** A server bound on the peer network, before a Peer serves it: TLS unless it was bound in
 * plaintext. */
export interface Bound {
	name: string;
	trust: string;
	port: number;
	/** The address the name resolves to: where the server listens. */
	address: string;
	server: Server | HttpServer;
	connections: () => number;
	/** Whether the server speaks plain http. */
	plaintext: boolean;
}

/** Binds the cast member `name`: a TLS server on the address its name resolves to, or a plain
 * http one with `plaintext`. */
export async function bind(name: CastName, opts: PeerOptions = {}): Promise<Bound> {
	const tls = tlsMaterial();
	const host = castHost(tls.cert, name);
	const address = await guardedPeerAddress(host);
	const plaintext = opts.plaintext === true;
	const server = plaintext ? createServer() : createTlsServer({ cert: tls.cert, key: tls.key });
	const connections = countConnections(server);
	const bound = await listen(server, address);
	return { name: host, trust: tls.ca, port: Number(bound.port), address, server, connections, plaintext };
}

/** A live TLS peer on the peer network. */
export class Peer {
	private verifier: RequestKeyResolver | undefined;
	private readonly replayStore = memoryReplayStore();
	private verifierNow: () => number = wallSeconds;
	private fallback: Responder = () => NOT_FOUND;
	private readonly routes = new Map<string, Responder>();
	private readonly gates = new Map<string, Gate>();
	private readonly seen: Request[] = [];
	private handshakeCount = 0;
	private readonly closes = new Map<Socket, Promise<void>>();
	private readonly carried = new Map<Socket, string>();
	private readonly server: Server | HttpServer;
	private readonly plaintext: boolean;
	private readonly connectionCount: () => number;
	/** The host name, without a port: `<name>.fora.test`. */
	readonly name: string;
	/** The value the SDK's trust parameter takes: the run's test CA. */
	readonly trust: string;
	private readonly port: number;
	/** The address the peer listens on. */
	readonly address: string;

	constructor(bound: Bound) {
		this.name = bound.name;
		this.trust = bound.trust;
		this.port = bound.port;
		this.address = bound.address;
		this.server = bound.server;
		this.plaintext = bound.plaintext;
		this.connectionCount = bound.connections;
		// A plaintext peer completes no handshake; its sockets are tracked from the connection.
		this.server.on(this.plaintext ? "connection" : "secureConnection", (socket: Socket) => {
			if (!this.plaintext) this.handshakeCount += 1;
			// Captured when the socket connects, so one that closes before a test waits on it
			// has already settled its promise rather than being missed.
			this.closes.set(socket, new Promise<void>((done) => socket.once("close", () => done())));
		});
		this.server.on("request", (req: IncomingMessage, res: ServerResponse) => {
			void this.handle(req, res);
		});
	}

	/** Starts the peer `name` of the cast. */
	static async start(name: CastName, opts: PeerOptions = {}): Promise<Peer> {
		return new Peer(await bind(name, opts));
	}

	/** The port the peer listens on. */
	get portNumber(): number {
		return this.port;
	}

	/** `<name>:<port>`: the authority a bare-host face takes. */
	get host(): string {
		return `${this.name}:${this.port}`;
	}

	private get scheme(): string {
		return this.plaintext ? "http" : "https";
	}

	/** `https://<name>:<port>`, or `http://<name>:<port>` for a peer served in plaintext. */
	get url(): string {
		return `${this.scheme}://${this.host}`;
	}

	/** The URL of `path` on this peer. */
	urlFor(path: string): string {
		return `${this.url}${path}`;
	}

	/** Answers every path with `answer`, a fixed Answer or a function of the request. */
	answer(answer: Answer | Responder): this {
		this.fallback = typeof answer === "function" ? answer : () => answer;
		return this;
	}

	/** Answers `path` with `answer`; a path with no route falls back to `answer()`'s. */
	route(path: string, answer: Answer | Responder): this {
		this.routes.set(path, typeof answer === "function" ? answer : () => answer);
		return this;
	}

	/** Holds every request for `path` until the returned gate opens, then answers it as the
	 * path is answered at that moment. The peer's close opens it. */
	hold(path: string): Gate {
		const gate = new Gate();
		this.gates.set(path, gate);
		return gate;
	}

	/** Every request received, in order. */
	get requests(): readonly Request[] {
		return this.seen;
	}

	/** How many requests for `path` the peer received. */
	hits(path: string): number {
		return this.seen.filter((r) => r.path === path).length;
	}

	/** The single request received; fails on any other count. */
	only(): Request {
		const [first, ...rest] = this.seen;
		if (first === undefined || rest.length > 0) {
			throw new Error(`expected exactly one request, the peer saw ${this.seen.length}`);
		}
		return first;
	}

	/** How many TCP connections the peer accepted. */
	get connections(): number {
		return this.connectionCount();
	}

	/** How many TLS handshakes completed. */
	get handshakes(): number {
		return this.handshakeCount;
	}

	/** How many distinct sockets carried a request whose path starts with `prefix`. */
	carriedBy(prefix = "/"): number {
		return this.carrying(prefix).length;
	}

	/** Resolves once every socket that carried a request whose path starts with `prefix` has
	 * closed. A socket the client opened and never used carries no answer to strand, so it is
	 * not waited on. */
	async released(prefix = "/"): Promise<void> {
		await Promise.all(this.carrying(prefix).map((socket) => this.closes.get(socket)));
	}

	private carrying(prefix: string): Socket[] {
		return [...this.carried].filter(([, path]) => path.startsWith(prefix)).map(([socket]) => socket);
	}

	/** Verifies each request with the SDK's server-side verifier, keys from `resolver` and
	 * the instant, in epoch seconds, from `now` (the wall clock unless a test passes its
	 * `clock.unix`), and keeps the verdict on the Request before the answer function sees it. */
	verifyWith(resolver: RequestKeyResolver, now: () => number = wallSeconds): this {
		this.verifier = resolver;
		this.verifierNow = now;
		return this;
	}

	/** Stops the peer, dropping the connections it still holds. */
	async close(): Promise<void> {
		for (const gate of this.gates.values()) gate.open();
		await close(this.server);
	}

	private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
		const body = await readBody(req);
		const headers = pairsOf(req);
		const target = req.url ?? "/";
		if (!this.carried.has(req.socket)) this.carried.set(req.socket, target);
		const authority = req.headers.host ?? this.host;
		const request = new Request(req.method ?? "GET", target, headers, body, `${this.scheme}://${authority}${target}`);
		this.seen.push(request);
		try {
			await this.gates.get(request.path)?.pass();
			if (this.verifier !== undefined) request.verdict = await this.verdictOf(request, this.verifier, this.verifierNow);
			const responder = this.routes.get(request.path) ?? this.fallback;
			send(await responder(request), res);
		} catch (err) {
			res.writeHead(500);
			res.end(utf8Bytes(String(err)));
		}
	}

	private verdictOf(request: Request, resolve: RequestKeyResolver, now: () => number): Promise<VerifyVerdict> {
		return verifyRequestServer({
			method: request.method,
			url: request.url,
			body: request.body,
			headers: request.fields() as VerifyRequestHeaders,
			resolve,
			replayStore: this.replayStore,
			now,
		});
	}
}

/** A reserved address (loopback) that the guard refuses. It counts every connection it
 * sees; the `blocked` fixture fails its test at teardown if the count is not zero. */
export class Blocked {
	private constructor(
		readonly host: string,
		readonly url: string,
		private readonly server: ReturnType<typeof createServer>,
		private readonly connectionCount: () => number,
	) {}

	static async start(): Promise<Blocked> {
		const server = createServer((_req, res) => res.end());
		const connections = countConnections(server);
		const bound = await listen(server);
		return new Blocked(bound.host, bound.origin, server, connections);
	}

	/** How many connections the target accepted. */
	get connections(): number {
		return this.connectionCount();
	}

	/** Opens one TCP connection to the target, sends it a request and reads its answer to the end:
	 * what the guard stops. It is a raw socket, which takes no proxy from the run's environment, as a
	 * client of Node's own http module would. Only the harness's own test of this fixture calls it, as
	 * the positive control of the zero-connections check, because any other test that does fails at
	 * teardown. */
	async dial(): Promise<void> {
		const port = Number(new URL(this.url).port);
		await new Promise<void>((resolve, reject) => {
			const socket = connect({ host: LOOPBACK, port }, () => {
				socket.write(`GET / HTTP/1.1\r\nHost: ${this.host}\r\nConnection: close\r\n\r\n`);
			});
			socket.on("data", () => undefined);
			socket.once("end", resolve);
			socket.once("error", reject);
		});
	}

	async close(): Promise<void> {
		await close(this.server);
	}
}
