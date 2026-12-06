// sdk/ts outbound RFC 9421 request-SIGN byte-parity against the shared Go oracle, under
// the Web Bot Auth profile.
//
// Byte contract (Go oracle = sdk/go/helpers/sign.go::SignRequest / AppendSignature +
// sigbase.go::buildSignatureBase):
//   - covered set is @method @target-uri content-digest authorization and the
//     signature's own member "signature-agent";key="sig1", whose base line carries the
//     member's serialized value `"<origin>"`;
//   - parameters are created, expires, keyid, alg, nonce (when set), tag="web-bot-auth";
//   - Content-Digest = `sha-256=:<STANDARD-base64(SHA-256(body))>:`;
//   - authorization is ALWAYS bound — an empty string still renders as
//     `"authorization": ` with the trailing space (a `.trim()` would corrupt it);
//   - Signature-Agent is emitted as the one-member dictionary sig1="<origin>";
//   - created/expires are INJECTED (no wall clock).
//
// A vector's `signature_agent` is the ORIGIN the signer is given; the header it emits is
// in emitted_headers["signature-agent"]. An `append_only` vector is signed through
// appendSignature on an unsigned request, which must equal signRequest.

import { utf8Bytes } from "@fora-protocol/sdk-l1/base64url";
import { describe } from "vitest";
import signRequestVectors from "../../go/helpers/testdata/sign-request-vectors.json";
import { appendSignature, type SignedRequest, signRequest } from "../core/sign-request.ts";
import { ed25519Verify } from "../core/verify-request.ts";
import { b64urlToBytes, hexToBytes } from "./harness/keys.ts";
import { headersFor } from "./harness/requests.ts";
import { ACCEPTED } from "./harness/corpus.ts";
import { expect, type Keys, test } from "./harness/test.ts";
import { signOutcome, wba01It, wba01Owns } from "./harness/wba01-pending.ts";

type SignRequestVector = {
	outcome: string;
	name: string;
	method: string;
	url: string;
	body_hex: string;
	authorization: string;
	signature_agent: string;
	append_only?: boolean;
	keyid: string;
	created: number;
	expires: number;
	nonce?: string;
	signer_seed_hex: string;
	pubkey_b64url: string;
	content_digest: string;
	signature_base: string;
	signature_input: string;
	signature: string;
	emitted_headers: Record<string, string[]>;
};

async function sign(keys: Keys, v: SignRequestVector): Promise<SignedRequest> {
	const priv = (await keys.fromSeed(v.signer_seed_hex)).private;
	const opts = {
		method: v.method,
		url: v.url,
		body: hexToBytes(v.body_hex),
		authorization: v.authorization,
		signatureAgent: v.signature_agent,
		keyid: v.keyid,
		created: v.created,
		expires: v.expires,
		nonce: v.nonce ?? "",
	};
	return v.append_only === true
		? appendSignature(priv, { signatureInput: "", signature: "" }, opts)
		: signRequest(priv, opts);
}

describe("sdk/ts request signer matches the shared Go oracle (byte-identical)", () => {
	const doc = signRequestVectors as { vectors: SignRequestVector[] };

	test("vector matrix carries the empty-authorization, append and documented cases", () => {
		const names = new Set(doc.vectors.map((v) => v.name));
		expect(doc.vectors.some((v) => v.authorization === "")).toBe(true);
		expect(doc.vectors.some((v) => v.append_only === true)).toBe(true);
		expect(names.has("doc_single_hop_example")).toBe(true);
		expect(names.has("doc_broker_example")).toBe(true);
	});

	for (const v of doc.vectors) {
		wba01It(
			"sign-request-vectors",
			v.name,
			"sign",
		)(
			`${v.name}: signature base, Signature-Input and Signature are byte-identical to the Go oracle`,
			async (observe, { keys }) => {
				const result = await sign(keys, v);
				expect(v.outcome).toBe(ACCEPTED);
				observe(signOutcome(result.signatureAgent));
				expect(result.signatureBase).toBe(v.signature_base);
				expect(result.contentDigest).toBe(v.content_digest);
				expect(result.signatureInput).toBe(v.signature_input);
				expect(result.signature).toBe(v.signature);
			},
		);

		wba01It(
			"sign-request-vectors",
			v.name,
			"sign",
		)(`${v.name}: the emitted header set is the oracle's`, async (observe, { keys }) => {
			const result = await sign(keys, v);
			observe(signOutcome(result.signatureAgent));
			const emitted = Object.fromEntries(Object.entries(headersFor(result)).map(([name, value]) => [name, [value]]));
			expect(emitted).toEqual(v.emitted_headers);
		});

		test(`${v.name}: round-trips — the signature verifies over the base under the vector's key`, async ({ keys }) => {
			const result = await sign(keys, v);
			const raw = result.signature.replace(/^sig1=:/, "").replace(/:$/, "");
			const sig = b64urlToBytes(raw);
			expect(await ed25519Verify(b64urlToBytes(v.pubkey_b64url), sig, utf8Bytes(result.signatureBase))).toBe(true);
		});
	}
	wba01Owns("sign-request-vectors", "sign");
});
