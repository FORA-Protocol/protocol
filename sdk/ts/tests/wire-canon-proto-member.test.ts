// A member named `__proto__` is data, not an instruction.
//
// `out[key] = value` invokes the prototype SETTER for that one key: the member is never
// created, and the object silently inherits whatever the peer put there. Both walkers did
// it, and the consequences differed by which one.
//
// In the from-wire inversion it was a fail-open at the offer trust boundary. The member
// vanished from the canonical form, so the JCS bytes were unchanged and the signature still
// verified — `__proto__` was the one name that could be appended to a signed offer for
// free — while the VerifiedOffer handed to the caller answered attacker-chosen values for
// any property the real offer did not own. That is the opposite of what this module's
// header promises: an unknown member is kept verbatim so verification fails CLOSED.

import { describe } from "vitest";
import { fromWireOffer } from "../core/wire-canon.ts";
import { signedOffer, strictVerifier } from "./harness/client.ts";
import { expect, test } from "./harness/test.ts";

/** A signed offer's members as JSON text without the braces, so a test can append one,
 * and the raw public key that verifies it. */
async function signedMembers(): Promise<[string, Uint8Array<ArrayBuffer>]> {
	const { offer, publicKey } = await signedOffer("o", "e.test");
	return [JSON.stringify(offer).slice(1, -1), publicKey];
}

describe("an appended member cannot ride a signed offer", () => {
	test("the untouched offer still verifies", async () => {
		const [body, pub] = await signedMembers();
		const sorted = await strictVerifier(pub).sort([fromWireOffer(JSON.parse(`{${body}}`))]);
		expect(sorted.verified).toHaveLength(1);
	});

	for (const key of ["__proto__", "constructor", "future_field"]) {
		test(`an appended ${key} makes it fail verification`, async () => {
			const [body, pub] = await signedMembers();
			const wire = JSON.parse(`{${body},"${key}":{"pricing":{"model":"PRICING_MODEL_FREE"}}}`);
			const sorted = await strictVerifier(pub).sort([fromWireOffer(wire)]);
			expect(sorted.verified, `${key} rode along for free`).toHaveLength(0);
			expect(sorted.rejected).toHaveLength(1);
		});
	}

	test("and nothing the signature did not cover is readable off the result", async () => {
		const [body] = await signedMembers();
		const wire = JSON.parse(`{${body},"__proto__":{"pricing":{"model":"PRICING_MODEL_FREE"},"isPaid":false}}`);
		const canonical = fromWireOffer(wire) as Record<string, unknown>;
		// A real own member, so JCS sees it and the signature check does too.
		expect(Object.hasOwn(canonical, "__proto__")).toBe(true);
		// And not a prototype, so nothing is answered that was never sent.
		expect(canonical.pricing).toBeUndefined();
		expect(canonical.isPaid).toBeUndefined();
		expect(({} as Record<string, unknown>).isPaid).toBeUndefined();
	});
});
