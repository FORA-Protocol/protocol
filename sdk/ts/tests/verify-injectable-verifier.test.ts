// sdk/ts injectable-Ed25519-verifier guard: one verify envelope for every runtime.
//
// verifyEd25519SignedUrl owns the signed-URL verify ENVELOPE — param parse,
// sig/agent decode, reason mapping, expiry. The Ed25519 primitive is the ONE
// injectable seam (VerifyDeps.verify), defaulting to WebCrypto native. A runtime
// whose SubtleCrypto lacks Ed25519 (Fastly Compute) injects @noble/ed25519 and
// reuses the whole envelope instead of re-hand-rolling it. These tests pin:
//   (1) the injected verifier is actually called, with the resolved key + the
//       canonical message bytes + the signature bytes, and its verdict decides
//       validity — so a NON-CryptoKey key type (raw bytes) flows through untouched;
//   (2) the default (no verify injected) path stays byte-identical — a WebCrypto
//       self-signed URL still verifies.
import { describe, expect, it } from "vitest";
import { signEd25519SignedUrl } from "../src/signurl.ts";
import { canonicalMessage, verifyEd25519SignedUrl } from "../src/verify.ts";
import { ed25519Identity, importSigningKey } from "./harness/keys.ts";
import { fixedClock, verifySignedUrlUnder } from "./harness/requests.ts";

const SEED_HEX = "1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30";
const SOURCE = "https://cdn.example.com/doc?z=9&a=2";
const NOW_UNIX = 1_700_000_100;
const EXP_UNIX = 1_700_000_300;

async function sign(): Promise<string> {
	const priv = await importSigningKey(SEED_HEX);
	return signEd25519SignedUrl(SOURCE, { kid: "ex.v1", agentId: "", expUnix: EXP_UNIX }, priv);
}

describe("sdk/ts verifyEd25519SignedUrl: injectable Ed25519 primitive", () => {
	it("routes through the INJECTED verifier with the resolved key + canonical message + sig, and its verdict decides validity", async () => {
		const signed = await sign();

		// A NON-CryptoKey key type: a raw sentinel the injected verifier receives
		// verbatim — proving the envelope does not touch the key itself, so a
		// @noble consumer can resolve raw public-key bytes.
		const RAW_KEY = Uint8Array.from([1, 2, 3, 4]);
		let sawKey: Uint8Array | undefined;
		let sawMessage: Uint8Array | undefined;
		let sawSig: Uint8Array | undefined;

		const res = await verifyEd25519SignedUrl<Uint8Array>(signed, {
			now: fixedClock(NOW_UNIX * 1000),
			resolveKey: async (kid) => (kid === "ex.v1" ? RAW_KEY : undefined),
			verify: (key, message, sig) => {
				sawKey = key;
				sawMessage = message;
				sawSig = sig;
				return true; // stub verdict — decides validity regardless of real crypto
			},
		});

		expect(res.valid).toBe(true);
		expect(res.kid).toBe("ex.v1");
		expect(sawKey).toBe(RAW_KEY); // passed through untouched
		// The envelope handed the verifier the SAME canonical bytes the signer covered.
		expect(sawMessage).toEqual(canonicalMessage(signed));
		expect(sawSig).toBeInstanceOf(Uint8Array);
		expect(sawSig!.length).toBe(64); // decoded Ed25519 signature
	});

	it("a false verdict from the injected verifier maps to signature_mismatch (envelope owns the reason)", async () => {
		const signed = await sign();
		let called = false;
		const res = await verifyEd25519SignedUrl<Uint8Array>(signed, {
			now: fixedClock(NOW_UNIX * 1000),
			resolveKey: async () => Uint8Array.from([9]),
			verify: () => {
				called = true;
				return false;
			},
		});
		expect(called).toBe(true);
		expect(res.valid).toBe(false);
		expect(res.reason).toBe("signature_mismatch");
	});

	it("default path (no verifier injected) stays byte-identical: a WebCrypto self-signed URL verifies", async () => {
		const signed = await sign();
		const pub = (await ed25519Identity(SEED_HEX)).keyPair.publicKey;
		expect((await verifySignedUrlUnder(signed, "ex.v1", pub, NOW_UNIX * 1000)).valid).toBe(true);
	});
});
