// The Web Bot Auth draft's own test vectors (draft-ietf-webbotauth-httpsig-protocol-01
// Appendix E, and the JSON file its Appendix F.3 points to) against the shared Go
// oracle, sdk/go/helpers/testdata/wba-appendix-e-vectors.json.
//
// For every request vector the TS face must rebuild expected_base byte for byte, through
// the same parser and base builder its verifiers use. An Ed25519 vector's signature must
// verify over that base under the injected key; an RSASSA-PSS vector's alg must be
// refused, since the SDK verifies Ed25519 only. verifyRequestServer, the FORA request
// verifier the symbol map pairs with Go helpers.VerifyRequest, must refuse every request
// vector with the typed refusal the corpus pins: "unsupported_alg", or
// "missing_component" naming @method, because the vectors cover @authority and at most
// Signature-Agent. The signed directory response (E.2.3) is a vector of
// directory-response-vectors.json, replayed with its base by
// directory-response.parity.test.ts.

import { describe } from "vitest";
import directoryVectors from "../../go/helpers/testdata/directory-response-vectors.json";
import appendixE from "../../go/helpers/testdata/wba-appendix-e-vectors.json";
import { algAccepted, type ParsedSignature, parseSignatureHeaders } from "../core/multisig-parse.ts";
import { buildSignatureBase, requestComponentValue } from "../core/sign-request.ts";
import { verifiableRequest, verifyRequestServer } from "../core/verify-request.ts";
import { utf8Bytes } from "../src/base64url.ts";
import { outcomeOf } from "./harness/corpus.ts";
import { b64urlToBytes, ed25519Verifies } from "./harness/keys.ts";
import { headersFor, memoryReplayStore } from "./harness/requests.ts";
import { expect, test } from "./harness/test.ts";

type RequestVector = {
	name: string;
	section: string;
	method: string;
	url: string;
	signature_agent?: string;
	signature_input: string;
	signature: string;
	pubkey_b64url?: string;
	now: number;
	expected_base: string;
	/** ed25519 verifies over expected_base; rsa-pss-sha512 is refused by its alg. */
	alg: "ed25519" | "rsa-pss-sha512";
	/** refused:unsupported_alg or refused:missing_component, the verifier's typed refusal. */
	outcome: string;
	expected_missing_component?: string;
};

const corpus = appendixE as { request_vectors: RequestVector[] };
const directories = (directoryVectors as { vectors: { section?: string }[] }).vectors;

const EMPTY = new Uint8Array(0) as Uint8Array<ArrayBuffer>;

function firstSignature(v: RequestVector): ParsedSignature {
	const parsed = parseSignatureHeaders(v.signature_input, v.signature);
	if (!parsed.ok) throw new Error(`parse refused: ${parsed.refusal.kind}`);
	return parsed.value[0] as ParsedSignature;
}

describe("the Appendix E and directory-response corpora", () => {
	test("carry every Appendix E vector and the F.3 file", () => {
		const sections = new Set([...corpus.request_vectors, ...directories].map((v) => v.section));
		for (const want of ["E.1.1", "E.1.2", "E.2.1", "E.2.2", "E.2.3", "F.3"]) {
			expect(sections.has(want), want).toBe(true);
		}
	});
});

describe("request vectors replay against the Go oracle", () => {
	for (const v of corpus.request_vectors) {
		const title = `${v.name} (${v.section}): base, ${v.alg}, ${v.outcome}`;
		test(title, async ({ clock }) => {
			const req = verifiableRequest(v.method, v.url, EMPTY, headersFor(v));
			const sig = firstSignature(v);
			const base = buildSignatureBase(sig.covered, requestComponentValue(req), sig.rawInner);
			expect(base).toBe(v.expected_base);

			// An RSA vector carries no key: the verifier holds an all-zero Ed25519 key and
			// refuses the alg before it uses any key.
			const pub = v.pubkey_b64url !== undefined ? b64urlToBytes(v.pubkey_b64url) : new Uint8Array(32);
			if (v.alg === "ed25519") {
				expect(algAccepted(sig)).toBe(true);
				expect(await ed25519Verifies(pub, sig.signature, utf8Bytes(base))).toBe(true);
			} else {
				expect(algAccepted(sig)).toBe(false);
			}

			const verdict = await verifyRequestServer({
				method: v.method,
				url: v.url,
				body: EMPTY,
				headers: headersFor(v),
				resolve: { resolve: () => pub },
				replayStore: memoryReplayStore(),
				now: clock(v.now * 1000).unix,
			});
			expect(verdict.valid).toBe(false);
			expect(verdict).toBeRefused("signature");
			expect(outcomeOf(false, verdict.refusal)).toBe(v.outcome);
			expect(verdict.missingComponent).toBe(v.expected_missing_component);
			// A missing component is answered with Accept-Signature; an unsupported alg is not.
			expect(verdict.acceptSignature !== undefined).toBe(verdict.refusal === "missing_component");
		});
	}
});
