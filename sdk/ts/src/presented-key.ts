// The key a proof of possession presents, read in one place: the Hono binding takes the
// agent ID from it, and verifyAgentBinding checks the proof against it.

import { decodeBase64Url } from "./base64url.ts";
import { ED25519_PUBLIC_KEY_BYTES } from "./ed25519-key.ts";
import { RefusalError } from "./refusal.ts";
import { thumbprint } from "./thumbprint.ts";
import { AgentKeyHeader } from "./wire.ts";

/** What a request presents as its agent key: the key and the agent ID it identifies, its
 * thumbprint (undefined for a key of low order), or the refusal of a request that presents
 * none or one that is not a 32-byte Ed25519 key. */
export type PresentedKey =
	| { ok: true; key: Uint8Array<ArrayBuffer>; agentId: string | undefined }
	| { ok: false; reason: "missing_agent_key" | "bad_agent_key" };

/** The key the request's headers present, with the agent ID its thumbprint names. */
export async function readPresentedKey(headers: Headers): Promise<PresentedKey> {
	const raw = headers.get(AgentKeyHeader);
	if (!raw) return { ok: false, reason: "missing_agent_key" };
	const key = decodeBase64Url(raw);
	if (!key || key.length !== ED25519_PUBLIC_KEY_BYTES) return { ok: false, reason: "bad_agent_key" };
	try {
		return { ok: true, key, agentId: await thumbprint(key) };
	} catch (err) {
		// thumbprint refuses a key of low order, which identifies no agent.
		if (err instanceof RefusalError) return { ok: true, key, agentId: undefined };
		throw err;
	}
}
