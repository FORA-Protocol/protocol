// The fixture agent (ADR-005 `agent`): the identity every client test signs as.

import { WBA_DIRECTORY_PATH } from "../../resolvers/documents.ts";
import { Answer } from "./answers.ts";
import type { KeyPair } from "./keys.ts";
import { signedDirectoryHeaders, wbaFileJson, wbaJwk } from "./origin.ts";
import { AGENT_IDENTITY } from "./peer-material.ts";
import type { Peer } from "./peers.ts";
import { keyidResolver } from "./requests.ts";

/** The requester record the SDK stamps on a request the agent sends. */
export type Requester = { id: string; domain: string; type: "REQUESTER_TYPE_AGENT" };

/** The agent the tests sign as. */
export interface Agent {
	/** The agent's key: `keys("agent")`. */
	keys: KeyPair;
	/** The keyid the agent signs under: the key's RFC 7638 thumbprint, as a Web Bot Auth
	 * directory names it. */
	keyId: string;
	/** The origin the agent's signatures name as their key directory. */
	directoryUrl: string;
	/** The requester record the SDK sends. */
	requester: Requester;
	/** The `signer` option of a client or a signing transport. */
	signer: { privKey: CryptoKey; keyid: string };
	/** A `signer` whose custody declines every signature: the agent's keyid over its PUBLIC key,
	 * which WebCrypto refuses to sign with, so no signature or proof can be produced with it. */
	decliningSigner: { privKey: CryptoKey; keyid: string };
	/** The options a signing transport takes to sign as the agent. */
	signing: { privKey: CryptoKey; keyid: string; signatureAgent: string };
	/** Makes `peer` serve the agent's signed Web Bot Auth directory, and returns the origin
	 * that names it: a signature naming that origin resolves to the agent's key. */
	directoryOn(peer: Peer): string;
	/** Makes `peer` verify each request with the SDK's server-side verifier, resolving the
	 * agent's keyid to its key; the verdict is on each recorded request. The peer verifies at
	 * the instant `now` returns, in epoch seconds (a test's `clock.unix`; the wall clock when
	 * omitted). Returns the resolver, which records every keyid it was asked for. */
	verifiedOn(peer: Peer, now?: () => number): ReturnType<typeof keyidResolver>;
}

/** The host the agent's default directory origin names; no peer serves it. */
export const AGENT_HOST: string = AGENT_IDENTITY.host;

/** The origin the agent's signatures name as their key directory. */
export const AGENT_DIRECTORY = `https://${AGENT_HOST}`;

/** The keyid the agent signs under when a test does not sign under the key's thumbprint. */
export const AGENT_KEY_ID: string = AGENT_IDENTITY.keyid;

/** The requester record of the agent, which the SDK stamps on a request it sends. */
export const AGENT_REQUESTER: Requester = {
	id: AGENT_IDENTITY.requester_id,
	domain: AGENT_HOST,
	type: "REQUESTER_TYPE_AGENT",
};

/** A key's validity window, wide enough to contain every clock a test sets. */
const NOT_BEFORE = "2000-01-01T00:00:00Z";
const NOT_AFTER = "2099-01-01T00:00:00Z";

/** The agent signing with `keys`. */
export function agentOf(keys: KeyPair): Agent {
	const signer = keys.signer(keys.thumbprint);
	return {
		keys,
		keyId: keys.thumbprint,
		directoryUrl: AGENT_DIRECTORY,
		requester: { ...AGENT_REQUESTER },
		signer,
		decliningSigner: { privKey: keys.public, keyid: keys.thumbprint },
		verifiedOn(peer, now) {
			const resolver = keyidResolver({ [keys.thumbprint]: keys.pub });
			peer.verifyWith(resolver, now);
			return resolver;
		},
		signing: { ...signer, signatureAgent: AGENT_DIRECTORY },
		directoryOn(peer) {
			const x = String(keys.jwk.x);
			const body = wbaFileJson([wbaJwk(x, NOT_BEFORE, NOT_AFTER)]);
			peer.route(WBA_DIRECTORY_PATH, async (req) => {
				const headers = await signedDirectoryHeaders(req.header("host") ?? peer.host, body, [signer]);
				return Answer.bytes(body, 200, headers);
			});
			return peer.url;
		},
	};
}
