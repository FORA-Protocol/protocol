// A VerifiedOffer holds its own copy of the offer it was minted from, and only the core
// mints one (mirror of the Go oracle's sdk/go/connect/verified_offer_copy_test.go).
//
// Neither the offer the caller passed to sort or unsafe(), nor the offer `offer` hands
// out, can change it afterwards, nested fields included, and a change the caller makes
// while sort checks the offer does not reach what was verified. So execute sends the
// offer exactly as it was minted. A spread of a VerifiedOffer is refused, and a minted one
// cannot be changed in place.
import { describe, expect, it } from "vitest";
import { ForaCallError, type UnaryRequest } from "../client/index.ts";
import { createVerifier, type VerifiedOffer } from "../core/verifier.ts";
import type { RefusalError } from "../src/refusal.ts";
import { agentKeys, bodyOf, buyingClient, recordingSend, signedOffer, verifiedOffer } from "./wba-fixtures.ts";

describe("a verified offer", () => {
	const pricing = { model: "PRICING_MODEL_FLAT", rate: "0.05", currency: "USD" };
	type Offer = Record<string, unknown> & { pricing: { rate: string } };
	const mints: Record<
		string,
		(source: Offer, publicKey: Uint8Array<ArrayBuffer>) => Promise<VerifiedOffer | undefined>
	> = {
		"Verifier.sort strict": (source, publicKey) => verifiedOffer(publicKey, source),
		"Verifier.sort off": async (source) =>
			(await createVerifier("off", { resolve: async () => undefined, now: () => 0 }).sort([source])).verified[0],
		"RejectedOffer.unsafe": async (source) =>
			(
				await createVerifier("strict", { resolve: async () => undefined, now: () => 0 }).sort([source])
			).rejected[0]?.unsafe(),
		"Verifier.sort strict, changed during the check": async (source, publicKey) => {
			const changing = createVerifier("strict", {
				resolve: async () => {
					source.pricing.rate = "0.00";
					return publicKey;
				},
				now: () => Date.parse("2024-01-01T00:00:00Z"),
			});
			return (await changing.sort([source])).verified[0];
		},
	};
	for (const [name, mint] of Object.entries(mints)) {
		it(`sends the offer as it was minted, nested fields included: ${name}`, async () => {
			const signed = await signedOffer("exchange.test", { pricing: { ...pricing } });
			const source = signed.offer as Offer;
			const verified = await mint(source, signed.publicKey);
			if (verified === undefined) throw new Error("nothing was minted");

			source.offer_id = "changed-at-the-source";
			source.pricing.rate = "0.01";
			const read = verified.offer as Offer;
			read.offer_id = "changed-through-offer";
			read.pricing.rate = "0.02";
			expect(verified.offer).toMatchObject({ offer_id: "offer-1", pricing: { rate: "0.05" } });

			const { send, seen } = recordingSend({ ver: "1.0" });
			await buyingClient((await agentKeys()).privateKey, send).execute(verified);
			const items = bodyOf(seen[0] as UnaryRequest).items as Array<{ offer: Offer }>;
			expect(items[0]?.offer).toMatchObject({ offer_id: "offer-1", pricing: { rate: "0.05" } });
		});
	}

	it("refuses a copy of a VerifiedOffer, and a minted one cannot be changed in place", async () => {
		const { offer } = await signedOffer();
		const off = createVerifier("off", { resolve: async () => undefined, now: () => 0 });
		const minted = (await off.sort([offer])).verified[0] as VerifiedOffer;
		const spread: VerifiedOffer = { ...minted, offer: { ...offer, offer_id: "forged" } };
		expect(() => Object.defineProperty(minted, "offer", { value: { offer_id: "forged" } })).toThrow(TypeError);

		const { send, seen } = recordingSend({ ver: "1.0" });
		const err = await buyingClient((await agentKeys()).privateKey, send)
			.execute(spread)
			.catch((e: unknown) => e);
		expect(err).toBeInstanceOf(ForaCallError);
		expect(((err as ForaCallError).cause as RefusalError).reason).toBe("no_offer");
		expect(seen).toEqual([]);
	});
});
