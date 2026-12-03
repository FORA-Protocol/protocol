// A VerifiedOffer holds its own copy of the offer it was minted from (mirror of the Go
// oracle's sdk/go/connect/verified_offer_copy_test.go).
//
// Neither the offer the caller passed to sort or unsafe(), nor the offer `offer` hands
// out, can change it afterwards, nested fields included, and a change the caller makes
// while sort checks the offer does not reach what was verified. So execute sends the
// offer exactly as it was minted. A minted one cannot be changed in place. execute refuses
// as no_offer, sending nothing, an item that is a copy of a VerifiedOffer (a spread, a
// clone that keeps its prototype, or an object given its prototype) or not an object.
import { describe, expect, it } from "vitest";
import type { UnaryRequest } from "../client/index.ts";
import type { VerifiedOffer } from "../core/verifier.ts";
import { RefusalError } from "../src/refusal.ts";
import { ProtocolVersion } from "../src/wire.ts";
import {
	bodyOf,
	callError,
	signedOffer,
	signingClient,
	strictVerifier,
	surfacedBy,
	unverifiedOffer,
} from "./harness/client.ts";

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
		it(`sends the offer as it was minted, nested fields included: ${name}`, async () => {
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

			const { client, seen } = await signingClient({ ver: ProtocolVersion });
			await client.execute(verified);
			expect(seen).toHaveLength(1);
			const items = bodyOf(seen[0] as UnaryRequest).items as Array<{ offer: Offer }>;
			expect(items[0]?.offer).toMatchObject({ offer_id: "offer-1", pricing: { rate: "0.05" } });
		});
	}

	it("cannot be changed in place", async () => {
		const minted = await unverifiedOffer((await signedOffer()).offer);
		expect(() => Object.defineProperty(minted, "offer", { value: { offer_id: "forged" } })).toThrow(TypeError);
	});
});

// What execute is handed in place of a VerifiedOffer the core minted.
const notMinted: Record<string, (minted: VerifiedOffer, offer: Record<string, unknown>) => VerifiedOffer> = {
	"a spread": (minted, offer) => ({ ...minted, offer: { ...offer, offer_id: "forged" } }),
	"a clone that keeps the prototype": (minted) => Object.assign(Object.create(Object.getPrototypeOf(minted)), minted),
	"an object given the prototype": (minted, offer) =>
		Object.setPrototypeOf({ offer: { ...offer, offer_id: "forged" } }, Object.getPrototypeOf(minted)),
	"a value that is not an object": () => undefined as never,
};

describe("an item that is not a VerifiedOffer the core minted", () => {
	for (const [name, make] of Object.entries(notMinted)) {
		it(`is refused as no_offer, with nothing sent: ${name}`, async () => {
			const { offer } = await signedOffer();
			const { client, seen } = await signingClient({ ver: ProtocolVersion });

			const err = await callError(client.execute(make(await unverifiedOffer(offer), offer)));

			expect(err.kind).toBe("malformed");
			expect(err.cause).toBeInstanceOf(RefusalError);
			expect((err.cause as RefusalError).reason).toBe("no_offer");
			expect(seen).toEqual([]);
		});
	}
});
