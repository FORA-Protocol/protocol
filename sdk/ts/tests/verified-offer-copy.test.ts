// A VerifiedOffer holds its own copy of the offer it was minted from (mirror of the Go
// oracle's sdk/go/connect/verified_offer_copy_test.go).
//
// Neither the offer the caller passed to sort or unsafe(), nor the offer `offer` hands
// out, can change it afterwards, nested fields included, and a change the caller makes
// while sort checks the offer does not reach what was verified. So execute sends the
// offer exactly as it was minted. A minted one cannot be changed in place. execute refuses
// as no_offer, sending nothing, a copy of a VerifiedOffer (a spread, a structured clone, or
// a clone that keeps its prototype) and an object given its prototype.
import { describe } from "vitest";
import type { VerifiedOffer } from "../core/verifier.ts";
import { RefusalError } from "../src/refusal.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { callError, signedOffer, strictVerifier, surfacedBy, unverifiedOffer } from "./harness/client.ts";
import { expect, test } from "./harness/test.ts";

type Offer = Record<string, unknown> & { pricing: { rate: string } };
const pricing = { model: "PRICING_MODEL_FLAT", rate: "0.05", currency: "USD" };

const mints: Record<string, (source: Offer, publicKey: Uint8Array<ArrayBuffer>) => Promise<VerifiedOffer | undefined>> =
	{
		"Verifier.sort strict": (source, publicKey) => surfacedBy(strictVerifier(publicKey), source),
		"Verifier.sort off": (source) => unverifiedOffer(source),
		"RejectedOffer.unsafe": async (source) => (await strictVerifier(undefined).sort([source])).rejected[0]?.unsafe(),
		"Verifier.sort strict, changed during the check": (source, publicKey) =>
			surfacedBy(
				strictVerifier(async () => {
					source.pricing.rate = "0.00";
					return publicKey;
				}),
				source,
			),
	};

describe("a verified offer", () => {
	for (const [name, mint] of Object.entries(mints)) {
		test(`sends the offer as it was minted, nested fields included: ${name}`, async ({ peer, client }) => {
			const signed = await signedOffer("offer-1", undefined, { pricing: { ...pricing } });
			const source = signed.offer as Offer;
			const verified = await mint(source, signed.publicKey);
			if (verified === undefined) throw new Error("nothing was minted");

			source.offer_id = "changed-at-the-source";
			source.pricing.rate = "0.01";
			const read = verified.offer as Offer;
			read.offer_id = "changed-through-offer";
			read.pricing.rate = "0.02";
			expect(verified.offer).toMatchObject({ offer_id: "offer-1", pricing: { rate: "0.05" } });

			peer.answer(Answer.json({ ver: ProtocolVersion }));
			await client(peer).execute(verified);
			const items = peer.only().json().items as Array<{ offer: Offer }>;
			expect(items[0]?.offer).toMatchObject({ offer_id: "offer-1", pricing: { rate: "0.05" } });
		});
	}

	test("cannot be changed in place", async () => {
		const minted = await unverifiedOffer((await signedOffer()).offer);
		expect(() => Object.defineProperty(minted, "offer", { value: { offer_id: "forged" } })).toThrow(TypeError);
	});
});

// What execute is handed in place of a VerifiedOffer the core minted.
const notMinted: Record<string, (minted: VerifiedOffer, offer: Record<string, unknown>) => VerifiedOffer> = {
	"a spread": (minted, offer) => ({ ...minted, offer: { ...offer, offer_id: "forged" } }),
	"a structured clone": (minted) => structuredClone(minted),
	"a clone that keeps the prototype": (minted) => Object.assign(Object.create(Object.getPrototypeOf(minted)), minted),
	"an object given the prototype": (minted, offer) =>
		Object.setPrototypeOf({ offer: { ...offer, offer_id: "forged" } }, Object.getPrototypeOf(minted)),
};

describe("an item that is not a VerifiedOffer the core minted", () => {
	for (const [name, make] of Object.entries(notMinted)) {
		test(`is refused as no_offer, with nothing sent: ${name}`, async ({ peer, client }) => {
			const { offer } = await signedOffer();
			peer.answer(Answer.json({ ver: ProtocolVersion }));

			const err = await callError(client(peer).execute(make(await unverifiedOffer(offer), offer)));

			expect(err.kind).toBe("malformed");
			expect(err.cause).toBeInstanceOf(RefusalError);
			expect((err.cause as RefusalError).reason).toBe("no_offer");
			expect(peer.requests).toEqual([]);
		});
	}
});
