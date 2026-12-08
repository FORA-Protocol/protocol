// The SDK clients a test builds (ADR-005 `client` and `ownClient`): the SDK's own client for
// a peer, with the peer's trust and the agent's identity.

import { buildConnector, Agent as Dispatcher, request, fetch as undiciFetch } from "undici";
import {
	type AdminClient,
	type BrokerClient,
	type CatalogClient,
	type Client,
	type ClientOptions,
	createAdminClient,
	createBrokerClient,
	createCatalogClient,
	createClient,
	type ForaCallError,
	type UnarySend,
} from "../../client/index.ts";
import { answerHeaders } from "../../client/transport.ts";
import type { OutboundSend } from "../../core/signing-transport.ts";
import type { FetchLike } from "../../resolvers/fetch.ts";
import type { Agent } from "./agent.ts";
import { Answer } from "./answers.ts";
import { callError } from "./client.ts";
import { CAST_DOMAIN } from "./peer-material.ts";
import type { Peer } from "./peers.ts";

/** Which of the SDK's four client faces to build. */
export type Role = "agent" | "broker" | "admin" | "catalog";

/** Any SDK client option, an option set to undefined leaving that option out, and the face. */
export type ClientConfig = { [K in keyof ClientOptions]?: ClientOptions[K] | undefined } & {
	role?: Role;
	/** The base URL the client is built for, when it is not the peer's own. */
	base?: string;
};

/** The face `R` names. */
export interface Faces {
	agent: Client;
	broker: BrokerClient;
	admin: AdminClient;
	catalog: CatalogClient;
}

/** The `client` fixture: the client of `peer`, an agent's by default. */
export type NewClient = <R extends Role = "agent">(peer: Peer, config?: ClientConfig & { role?: R }) => Faces[R];

const FACES = {
	agent: createClient,
	broker: createBrokerClient,
	admin: createAdminClient,
	catalog: createCatalogClient,
} as const;

/** The options a client signs and identifies with: the agent's identity and the peer's trust. */
function baseOptions(agent: Agent, peer: Peer): ClientOptions {
	return {
		ca: peer.trust,
		requester: agent.requester,
		signer: agent.signer,
		signatureAgent: agent.directoryUrl,
		agentPublicKey: agent.keys.public,
	};
}

/** The SDK client for `peer`, signing as `agent`, with `config` over the defaults. */
export function buildClient<R extends Role = "agent">(
	agent: Agent,
	peer: Peer,
	config: ClientConfig & { role?: R } = {},
): Faces[R] {
	const { role = "agent", base = peer.url, ...given } = config;
	const options: Record<string, unknown> = { ...baseOptions(agent, peer) };
	for (const [name, value] of Object.entries(given)) {
		if (value === undefined) delete options[name];
		else options[name] = value;
	}
	return FACES[role](base, options as ClientOptions) as Faces[R];
}

/** The client a user supplies (ADR-005 rule 2): a send function over an undici dispatcher
 * that trusts the peer's CA, and the dispatcher, which the test closes. */
export interface OwnClient {
	send: UnarySend;
	/** The same dial as a WHATWG-fetch-shaped send, the seam of createSigningTransport. */
	outbound: OutboundSend<{ status: number }>;
	/** A fetch that dials the peer for any URL, whatever host the URL names, as a user's own
	 * client does that routes by its own rules; the TLS name checked is the peer's. It passes
	 * the request's init on as it is given, so a call with no init follows redirects. */
	fetch: FetchLike;
	dispatcher: Dispatcher;
}

/** An own client for `peer`, built the way a user builds one. */
export function ownClientFor(peer: Peer): OwnClient {
	const connector = buildConnector({ ca: peer.trust });
	const dispatcher = new Dispatcher({
		// A host of the cast is dialled as named, so the own client of one peer can read another;
		// any other host (a name a test vector gives, which no one serves) goes to this peer, under
		// its TLS name.
		connect: (options, callback) =>
			connector(
				options.hostname.endsWith(`.${CAST_DOMAIN}`)
					? options
					: {
							...options,
							hostname: peer.address,
							host: peer.address,
							port: String(peer.portNumber),
							servername: peer.name,
						},
				callback,
			),
	});
	const send: UnarySend = async (req) => {
		const response = await request(req.url, {
			method: "POST",
			headers: req.headers,
			body: req.body,
			signal: req.signal,
			dispatcher,
		});
		return {
			status: response.statusCode,
			body: await response.body.text(),
			headers: answerHeaders(response.headers),
		};
	};
	const outbound: OutboundSend<{ status: number }> = async (url, init) => {
		const response = await request(url, {
			method: (init.method ?? "GET") as "GET" | "POST",
			headers: init.headers ?? {},
			...(init.body !== undefined ? { body: init.body } : {}),
			dispatcher,
		});
		await response.body.dump();
		return { status: response.statusCode };
	};
	const fetch: FetchLike = (url, init) => undiciFetch(url, { ...init, dispatcher });
	return { send, outbound, fetch, dispatcher };
}

/** The fixtures a test builds a client for a peer from. */
export interface ClientFixtures {
	peer: Peer;
	client: NewClient;
}

/** The agent client of `peer`, after the peer is set to answer every call with `answer` as
 * JSON, with `status`. */
export function clientAnswering(
	{ peer, client }: ClientFixtures,
	answer: unknown,
	status = 200,
	config: ClientConfig = {},
) {
	peer.answer(Answer.json(answer, status));
	return client(peer, { ...config, role: "agent" });
}

/** The ForaCallError a discover of `peer` ends in when every call is answered with `answer`
 * as JSON, with `status`. */
export function discoverFails(
	fixtures: ClientFixtures,
	answer: unknown,
	status = 200,
	config: ClientConfig = {},
): Promise<ForaCallError> {
	return callError(clientAnswering(fixtures, answer, status, config).discover({ exchange: fixtures.peer.host }));
}
