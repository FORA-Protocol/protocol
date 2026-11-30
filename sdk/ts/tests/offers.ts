// Offers for the client suites: issued and signed by an Exchange under a fresh key, and
// verified the way a client verifies an offer before it buys it.

import { createVerifier, type VerifiedOffer } from "../core/verifier.ts";
import { signOffer } from "../src/offer-sign.ts";
import { signingKeys } from "./agent-keys.ts";

/** An offer `id` issued and signed by `exchange`, as served, and as a client verified it. */
export async function offerAt(
	id: string,
	exchange: string,
): Promise<{ offer: Record<string, unknown>; verified: VerifiedOffer }> {
	const kp = await signingKeys();
	const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey)) as Uint8Array<ArrayBuffer>;
	const unsigned: Record<string, unknown> = {
		offer_id: id,
		exchange,
		expires_at: "2099-01-01T00:00:00Z",
	};
	const signature = await signOffer(unsigned, kp.privateKey);
	const offer = { ...unsigned, signature, signature_algorithm: "EdDSA" };
	const sorted = await createVerifier("strict", {
		resolve: async () => publicKey,
		now: () => Date.parse("2024-01-01T00:00:00Z"),
	}).sort([offer]);
	const verified = sorted.verified[0];
	if (verified === undefined) throw new Error(`fixture offer did not verify: ${id}`);
	return { offer, verified };
}
