// The fixture agent's client: the one the suites build to sign as the agent and to fetch
// delivered content under its key. peernet.ts builds its peer client on it.

import { type Client, type ClientOptions, createClient } from "../client/index.ts";
import { agentKeys } from "./agent-keys.ts";

/** A client of the fixture agent for the Exchange at https://exchange.test, under a fresh
 * key pair, with `opts` on top; and the key pair, the one its proofs of possession are
 * minted under. */
export async function agentClient(opts: ClientOptions = {}): Promise<{ client: Client; keys: CryptoKeyPair }> {
	const keys = await agentKeys();
	const client = createClient("https://exchange.test", {
		signer: { privKey: keys.privateKey, keyid: "agent.v1" },
		signatureAgent: "https://agent.test",
		agentPublicKey: keys.publicKey,
		...opts,
	});
	return { client, keys };
}
