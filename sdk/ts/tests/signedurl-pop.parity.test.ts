// Signed-URL + Web Bot Auth delivery-proof byte-parity (TypeScript side).
//
// The Core Invariant for these two helpers is byte-identical output to the
// sdk/go oracle. Per the user-decided parity contract ("Go golden-emitter ->
// shared testdata"), the implement step adds a Go golden
// emitter under sdk/go/helpers that signs with the REAL Go signer and writes:
//
//   sdk/go/helpers/testdata/signedurl-vectors.json
//   sdk/go/helpers/testdata/pop-vectors.json        (Web Bot Auth delivery-proof output)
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
import { describe, expect, it } from "vitest";
import popVectors from "../../go/helpers/testdata/pop-vectors.json";
// The vector files are produced by the Go golden emitter (helpers/gen_vectors_test.go).
import signedUrlVectors from "../../go/helpers/testdata/signedurl-vectors.json";
import { signInbound } from "../core/sign.ts";
import { POP_ACCEPT_SIGNATURE, verifyAgentBinding } from "../src/pop.ts";
import { verifyEd25519SignedUrl } from "../src/verify.ts";
import { cases, expectedOutcome, namedCases, outcomeOf, ownResultApplies } from "./corpus-harness.ts";
import { importSigningKey, importVerifyKey, importVerifyKeyBytes, keyDirectoryOf } from "./wba-fixtures.ts";
import { signOutcome, verifyOutcome, wba01It, wba01Owns } from "./wba01-pending.ts";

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
async function vectorKeyPair(v: PopVector): Promise<CryptoKeyPair> {
	return {
		privateKey: await importSigningKey(v.signer_seed_hex),
		publicKey: await importVerifyKey(v.presented_key_b64url, true),
	};
}

// The pop rows Go produced through SignAgentBinding unaltered, which signInbound reproduces.
const RESIGNED = ["valid", "valid_no_nonce", "expired"];

describe("sdk/ts signed-URL verify matches the Go signer vectors", () => {
	const vectors: readonly SignedUrlVector[] = signedUrlVectors;

	it("vector file is non-empty", () => {
		expect(vectors.length).toBeGreaterThan(0);
	});

	for (const { pointer, row: v } of cases("signedurl", vectors)) {
		it(`${pointer} -> ${expectedOutcome(pointer, v.outcome)}`, async () => {
			const pub = await importVerifyKey(v.pub_b64url);
			const res = await verifyEd25519SignedUrl(v.signed_url, {
				now: () => v.now_unix * 1000,
				resolveKey: async (kid: string | undefined) => (kid === v.kid ? pub : undefined),
			});
			expect(outcomeOf(res.valid, res.reason)).toBe(expectedOutcome(pointer, v.outcome));
		});
	}
});

// headersFor writes a vector's request headers: the presented key and, when the
// vector carries them, the three signature headers ("" means absent).
function headersFor(v: PopVector): Headers {
	const h = new Headers();
	h.set("x-fora-agent-key", v.presented_key_b64url);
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

	it("vector file is non-empty", () => {
		expect(vectors.length).toBeGreaterThan(0);
	});

	it("some refusals carry an Accept-Signature", () => {
		expect(vectors.filter((v) => v.expected_accept_signature !== undefined).length).toBeGreaterThan(0);
	});

	// DEFAULT-primitive path: verifyAgentBinding uses its built-in WebCrypto
	// Ed25519 verify. This observes byte-identical output on the default path.
	for (const { pointer, row: v } of cases("pop", vectors)) {
		verifyRow(v.name)(`[default primitive] ${pointer} -> ${expectedOutcome(pointer, v.outcome)}`, async (observe) => {
			const res = await verifyAgentBinding({
				method: v.method,
				url: v.url,
				headers: headersFor(v),
				agentId: v.agent_id,
				now: () => v.now_unix * 1000,
			});
			expectVerdict(pointer, v, res, observe);
			if (res.ok) expect(res.signatureAgent).toBe(v.agent_directory);
		});
	}

	// RE-SIGN: signInbound, given the vector's seed, directory, nonce and window,
	// reproduces the Go signer's Signature-Agent, Signature-Input and Signature byte for
	// byte, for the RESIGNED rows.
	for (const { pointer, row: v } of namedCases("pop", vectors, RESIGNED)) {
		signRow(v.name)(`[re-sign] ${pointer}: signInbound reproduces the Go proof`, async (observe) => {
			const created = Number(/;created=(\d+)/.exec(v.signature_input)?.[1]);
			const expires = Number(/;expires=(\d+)/.exec(v.signature_input)?.[1]);
			const keyPair = await vectorKeyPair(v);
			const req = await signInbound(keyPair, v.url, {
				signatureAgent: v.agent_directory,
				...(v.nonce !== undefined ? { nonce: v.nonce } : {}),
				window: () => [created, expires],
			});
			observe(signOutcome(req.headers.get("signature-agent")));
			expect(req.headers.get("signature-agent")).toBe(v.signature_agent);
			expect(req.headers.get("signature-input")).toBe(v.signature_input);
			expect(req.headers.get("signature")).toBe(v.signature);
			expect(req.headers.get("x-fora-agent-key")).toBe(v.presented_key_b64url);
		});
	}

	for (const { pointer, row: v } of namedCases("pop", vectors, ["member_not_https_origin"])) {
		it(`[re-sign] ${pointer}: signInbound refuses a directory that is not an https origin`, async () => {
			const keyPair = await vectorKeyPair(v);
			await expect(signInbound(keyPair, v.url, { signatureAgent: v.agent_directory })).rejects.toMatchObject({
				reason: "signature_agent_not_origin",
			});
		});
	}

	// INJECTED-primitive path: the same vectors verified through a caller-supplied
	// Ed25519 verify primitive (the Fastly-style non-WebCrypto path). The verdict
	// MUST match the default path — the byte contract is the signature base, not
	// the primitive.
	for (const { pointer, row: v } of cases("pop", vectors)) {
		verifyRow(v.name)(`[injected primitive] ${pointer} -> ${expectedOutcome(pointer, v.outcome)}`, async (observe) => {
			const injectedVerify = async (
				pub: Uint8Array<ArrayBuffer>,
				sig: Uint8Array<ArrayBuffer>,
				msg: Uint8Array<ArrayBuffer>,
			): Promise<boolean> => {
				const key = await importVerifyKeyBytes(pub);
				return crypto.subtle.verify("Ed25519", key, sig, msg);
			};
			const res = await verifyAgentBinding({
				method: v.method,
				url: v.url,
				headers: headersFor(v),
				agentId: v.agent_id,
				now: () => v.now_unix * 1000,
				verifyEd25519: injectedVerify,
			});
			expectVerdict(pointer, v, res, observe);
		});
	}
});

wba01Owns("pop-vectors", "verify");
wba01Owns("pop-vectors", "sign");
