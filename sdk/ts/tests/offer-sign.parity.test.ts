// sdk/ts offer SIGN byte-parity against the Go oracle.
//
// Under the 3-SDKs=3-SDKs decision a TS Exchange must SIGN offers, not only
// verify them. This suite pins the not-yet-existing TS offer-sign face
// byte-identical to the Go oracle (helpers.SignOffer): re-signing the vector's
// `offer_json` (with signature/signature_algorithm cleared) under the exchange
// signer seed MUST reproduce the exact hex signature ALREADY embedded in
// offer_json.signature, over the exact JCS canonical bytes.
//
// Canonical form = JCS(protojson(offer with sig+alg cleared)) — snake_case,
// omit-unpopulated — the SAME primitive the verify face reuses
// (core/verifier.ts canonicalOfferPayload). Ed25519 is deterministic (RFC 8032),
// so the TS signature MUST equal the Go one byte-for-byte, not merely verify.
//
// The offer-sign half is UNAFFECTED by the signed-URL opaque-bytes decision:
// JCS over proto-JSON is already deterministic and cross-language byte-agreed.
//
// RED now for TWO expected reasons, both intended:
//   1. sdk/ts/src/offer-sign.ts (the SIGN face) does not exist yet — import fails.
//   2. The offer-verify vectors do not yet carry `exchange_seed_hex` (the Go
//      emitter extension is a later step), so a TS re-sign cannot reproduce the
//      hex signature.
import { describe } from "vitest";
import offerVerifyVectors from "../../go/helpers/testdata/offer-verify-vectors.json";
// Reused, NOT reinvented: the verify-side canonical builder is the byte source of
// truth (disease-scan ALLOWLIST #2). The sign face must produce the same bytes.
import { canonicalOfferPayload } from "../core/verifier.ts";
// RED: sdk/ts/src/offer-sign.ts (the offer SIGN face) does not exist yet.
import { signOffer } from "../src/offer-sign.ts";
import { ACCEPTED, rowRefusal } from "./harness/corpus.ts";
import { bytesToHex } from "./harness/keys.ts";
import { expect, test } from "./harness/test.ts";
import { viewAs } from "./harness/view.ts";

type OfferVerifyVector = {
	name: string;
	exchange: string;
	exchange_pub_b64url: string;
	offer_json: Record<string, unknown>; // full signed proto-JSON (carries signature)
	now_unix: number;
	outcome: string;
	// --- SIGN-parity addition (emitted by the extended Go emitter) ---
	exchange_seed_hex: string; // the exchange offer-signing seed (fixedSeed 0x66)
};

describe("sdk/ts offer sign is byte-identical to the Go oracle", () => {
	// The committed vectors do not yet carry `exchange_seed_hex` (the Go-emitter extension
	// is a later step), so the inferred JSON type does not structurally overlap
	// OfferVerifyVector — which is exactly the TDD-red condition this suite pins.
	const doc = viewAs<{
		canonicalization: string;
		vectors: OfferVerifyVector[];
	}>(offerVerifyVectors);

	test("vector matrix is JCS-canonicalized and non-empty", () => {
		expect(doc.canonicalization).toBe("jcs");
		expect(doc.vectors.length).toBeGreaterThan(0);
	});

	// Only the genuinely-signed vectors (outcome accepted) have a reproducible
	// signature; the tamper_negative vector's signature is deliberately broken and
	// is exercised as the negative case below.
	for (const v of doc.vectors.filter((x) => x.outcome === ACCEPTED)) {
		const embeddedSig = v.offer_json.signature as string;

		test(`${v.name}: TS offer signature is byte-identical to the embedded Go signature`, async ({ keys }) => {
			const priv = (await keys.fromSeed(v.exchange_seed_hex)).private;
			const sigHex = await signOffer(v.offer_json, priv);
			expect(sigHex).toBe(embeddedSig);
		});

		test(`${v.name}: TS signs over the SAME canonical JCS bytes the verify face reads`, async ({ keys }) => {
			// The sign face must sign exactly canonicalOfferPayload(offer) — no
			// re-derived canonicalization. Signing those bytes directly must reproduce
			// the embedded signature.
			const payload = canonicalOfferPayload(v.offer_json);
			const raw = await (await keys.fromSeed(v.exchange_seed_hex)).sign(payload);
			expect(bytesToHex(raw)).toBe(embeddedSig);
		});

		test(`${v.name}: signing under a wrong seed does NOT reproduce the signature`, async ({ keys }) => {
			const wrong = (await keys.fromSeed(`${"00".repeat(31)}01`)).private;
			const sigHex = await signOffer(v.offer_json, wrong);
			expect(sigHex).not.toBe(embeddedSig);
		});
	}

	// An offer states its price once, in Offer.pricing; the sign face refuses an offer
	// whose term carries pricing, as Go helpers.SignOffer does (ErrOfferTermPriced), and
	// every verifier rejects one.
	const pricedTerm = doc.vectors.filter((x) =>
		(Array.isArray(x.offer_json.terms) ? x.offer_json.terms : []).some(
			(t) => typeof t === "object" && t !== null && "pricing" in t,
		),
	);

	test("the matrix carries a priced-term vector", () => {
		expect(pricedTerm.length).toBeGreaterThan(0);
	});

	for (const v of pricedTerm) {
		test(`${v.name}: TS refuses to sign an offer whose term carries pricing`, async ({ keys }) => {
			const priv = (await keys.fromSeed(v.exchange_seed_hex)).private;
			const refusal = expect(signOffer(v.offer_json, priv)).rejects;
			await refusal.toThrow(/Offer\.pricing/);
			await refusal.toBeRefused(rowRefusal(v.outcome));
		});
	}
});
