// Signed-URL + Web Bot Auth delivery-proof byte-parity (TypeScript side).
//
// The Core Invariant for these two helpers is byte-identical output to the
// sdk/go oracle.
//
// This test asserts sdk/ts verify reaches the recorded outcome for each vector:
// "accepted", or "refused:" and the token its verdict reports. The pop vectors'
// outcomes and Accept-Signature values come from the Go verifier
// (helpers.VerifyAgentBinding), and both are replayed.
//
// LOAD-BEARING (why signed vectors come from the Go signer, never hand-authored):
// SignURLEd25519 emits the URL with a SORTED query (url.Values.Encode()); the
// TS verifier does NOT re-sort — it only strips `sig` and verifies "GET\n<url>".
// They agree ONLY when the verifier is fed the Go signer's canonically-sorted
// output. Hand-authored vectors would silently defeat that guard.
//
// PoP portability: pop.ts must expose the Ed25519 verify primitive as an
// INJECTABLE dependency (Fastly Compute lacks Ed25519 in SubtleCrypto). We drive
// BOTH a default-WebCrypto-primitive case (byte-identical output observed on the
// default path, not merely asserted in prose) AND an injected-primitive case.
import { describe } from "vitest";
import popVectors from "../../go/helpers/testdata/pop-vectors.json";
import signedUrlVectors from "../../go/helpers/testdata/signedurl-vectors.json";
import { signInbound } from "../core/sign.ts";
import { ed25519Verify } from "../core/verify-request.ts";
import { AGENT_KEY_HEADER, POP_ACCEPT_SIGNATURE, verifyAgentBinding } from "../src/pop.ts";
import { cases, expectedOutcome, namedCases, outcomeOf, ownResultApplies, rows } from "./harness/corpus.ts";
import { importVerifyKey } from "./harness/keys.ts";
import { keyDirectoryOf, verifySignedUrlRow } from "./harness/requests.ts";
import { expect, type Keys, test } from "./harness/test.ts";
import { signOutcome, verifyOutcome, wba01It, wba01Owns } from "./harness/wba01-pending.ts";

// ---- signed-URL vectors ----------------------------------------------------
// The TS verify (fed the injected resolveKey that returns the vector's public key) must
// reach the recorded outcome.
type SignedUrlVector = (typeof signedUrlVectors)[number];

// ---- PoP vectors -----------------------------------------------------------
// Each vector carries the full delivery-proof material the Go signer emitted: the
// presented raw public key, the request line, the Signature-Agent / Signature-Input /
// Signature headers, the URL-bound agent_id (== thumbprint of presented key), and the
// clock. TS verifyAgentBinding must reach the recorded outcome.
type PopVector = (typeof popVectors)[number];

// The signing key pair of a pop vector: its seed, and its presented public key.
async function vectorKeyPair(keys: Keys, v: PopVector): Promise<CryptoKeyPair> {
	return {
		privateKey: (await keys.fromSeed(v.signer_seed_hex)).private,
		publicKey: await importVerifyKey(v.presented_key_b64url, true),
	};
}

// The pop rows Go produced through SignAgentBinding unaltered, which signInbound reproduces.
const RESIGNED = ["valid", "valid_no_nonce", "expired"];

describe("sdk/ts signed-URL verify matches the Go signer vectors", () => {
	const vectors: readonly SignedUrlVector[] = signedUrlVectors;

	test("vector file is non-empty", () => {
		expect(vectors.length).toBeGreaterThan(0);
	});

	const expected = rows<SignedUrlVector>("signedurl").map((c) => ({
		...c,
		expected: expectedOutcome(c.pointer, c.row.outcome),
	}));
	test.for(expected)("$pointer -> $expected", async ({ row: v, expected }) => {
		const res = await verifySignedUrlRow(v, v.now_unix * 1000);
		expect(outcomeOf(res.valid, res.reason)).toBe(expected);
	});
});

// headersFor writes a vector's request headers: the presented key and, when the
// vector carries them, the three signature headers ("" means absent).
function headersFor(v: PopVector): Headers {
	const h = new Headers();
	h.set(AGENT_KEY_HEADER, v.presented_key_b64url);
	if (v.signature_input !== "") h.set("signature-input", v.signature_input);
	if (v.signature !== "") h.set("signature", v.signature);
	if (v.signature_agent !== "") h.set("signature-agent", v.signature_agent);
	return h;
}

// The vector's whole verdict: the outcome and the Accept-Signature, and the key
// directory an accepted proof names. The verdict's outcome is reported to the pending
// list first. A row this port lists as an expected failure records only its outcome, so
// its other columns are not compared.
function expectVerdict(
	pointer: string,
	v: PopVector,
	res: Awaited<ReturnType<typeof verifyAgentBinding>>,
	observe: (outcome: string) => void,
): void {
	observe(verifyOutcome(res.ok, res.reason, res.acceptSignature));
	expect(outcomeOf(res.ok, res.reason)).toBe(expectedOutcome(pointer, v.outcome));
	if (!ownResultApplies(pointer)) return;
	expect(res.acceptSignature).toBe(v.expected_accept_signature);
	if (v.expected_accept_signature !== undefined) expect(res.acceptSignature).toBe(POP_ACCEPT_SIGNATURE);
	if (res.ok) expect(keyDirectoryOf(res)).toBe(v.expected_key_directory);
}

// The pending-list registrations for the two faces of pop-vectors.json.
const verifyRow = (row: string) => wba01It("pop-vectors", row, "verify");
const signRow = (row: string) => wba01It("pop-vectors", row, "sign");

describe("sdk/ts Web Bot Auth delivery-proof verify matches the Go signer vectors", () => {
	const vectors: readonly PopVector[] = popVectors;

	test("vector file is non-empty", () => {
		expect(vectors.length).toBeGreaterThan(0);
	});

	test("some refusals carry an Accept-Signature", () => {
		expect(vectors.filter((v) => v.expected_accept_signature !== undefined).length).toBeGreaterThan(0);
	});

	// The DEFAULT primitive is verifyAgentBinding's built-in WebCrypto Ed25519 verify; the
	// INJECTED one is a caller-supplied primitive (the Fastly-style non-WebCrypto path). The
	// verdict MUST be the same on both: the byte contract is the signature base, not the
	// primitive.
	const primitives = [
		["default primitive", {}],
		["injected primitive", { verifyEd25519: ed25519Verify }],
	] as const;
	for (const [primitive, verify] of primitives) {
		for (const { pointer, row: v } of cases("pop", vectors)) {
			verifyRow(v.name)(
				`[${primitive}] ${pointer} -> ${expectedOutcome(pointer, v.outcome)}`,
				async (observe, { clock }) => {
					const res = await verifyAgentBinding({
						method: v.method,
						url: v.url,
						headers: headersFor(v),
						agentId: v.agent_id,
						now: clock(v.now_unix * 1000).now,
						...verify,
					});
					expectVerdict(pointer, v, res, observe);
					if (res.ok) expect(res.signatureAgent).toBe(v.agent_directory);
				},
			);
		}
	}

	// RE-SIGN: signInbound, given the vector's seed, directory, nonce and window,
	// reproduces the Go signer's Signature-Agent, Signature-Input and Signature byte for
	// byte, for the RESIGNED rows.
	for (const { pointer, row: v } of namedCases("pop", vectors, RESIGNED)) {
		signRow(v.name)(`[re-sign] ${pointer}: signInbound reproduces the Go proof`, async (observe, { keys }) => {
			const created = Number(/;created=(\d+)/.exec(v.signature_input)?.[1]);
			const expires = Number(/;expires=(\d+)/.exec(v.signature_input)?.[1]);
			const keyPair = await vectorKeyPair(keys, v);
			const req = await signInbound(keyPair, v.url, {
				signatureAgent: v.agent_directory,
				...(v.nonce !== undefined ? { nonce: v.nonce } : {}),
				window: () => [created, expires],
			});
			observe(signOutcome(req.headers.get("signature-agent")));
			expect(req.headers.get("signature-agent")).toBe(v.signature_agent);
			expect(req.headers.get("signature-input")).toBe(v.signature_input);
			expect(req.headers.get("signature")).toBe(v.signature);
			expect(req.headers.get(AGENT_KEY_HEADER)).toBe(v.presented_key_b64url);
		});
	}

	for (const { pointer, row: v } of namedCases("pop", vectors, ["member_not_https_origin"])) {
		test(`[re-sign] ${pointer}: signInbound refuses a directory that is not an https origin`, async ({ keys }) => {
			const keyPair = await vectorKeyPair(keys, v);
			await expect(signInbound(keyPair, v.url, { signatureAgent: v.agent_directory })).rejects.toBeRefused(
				"signature_agent_not_origin",
			);
		});
	}
});

wba01Owns("pop-vectors", "verify");
wba01Owns("pop-vectors", "sign");
