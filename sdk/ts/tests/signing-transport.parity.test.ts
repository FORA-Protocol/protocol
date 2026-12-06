// sdk/ts SigningTransport / signOutbound outbound auto-sign parity + behavior.
//
// The TS sibling of Go core.NewSigningTransport + SigningOption and Python
// SigningTransport / SignedOutbound:
//   - signOutbound({ privKey, keyid, method, url, body, authorization,
//     signatureAgent, window, appendOnly, coverPrevious, prior? }) -> { headers, body }
//     (transport-neutral header core, Python SignedOutbound sibling);
//   - createSigningTransport(send, opts) -> a WHATWG-fetch-shaped send that buffers
//     the body, stamps the RFC 9421 headers via signOutbound, and forwards the SAME
//     body bytes to the wrapped send.
//
// Core invariant: the transport is a pure ORCHESTRATION of
// the already-parity-locked signRequest / appendSignature + clockWindow
// primitives — it stamps RFC 9421 headers byte-identical to the
// shared Go/Python oracle, forwards the request body UNMODIFIED, and adds NO new
// crypto and NO new signature-base rendering.
//
// Proof strategy (corpus-first, no new emitter): replay the SAME shared Go vectors
// the primitive suites already verify against
// (sdk/go/helpers/testdata/sign-request-vectors.json for the fresh-sig and
// append paths, multisig-chain-vectors.json for a second signer) THROUGH the
// transport via a capturing fake send. Each vector injects a FIXED window
// ()=>[v.created, v.expires] — the DEFAULT clockWindow(now) drifts created/expires
// and the base would not reproduce; the windowless sign-request.parity.test.ts
// harness is adapted, NOT copied verbatim.
//
// The transport mints its own nonce for every signature and takes none from a caller, so
// its bytes cannot be pinned to a vector's. What is pinned is that the transport is the L1
// signer's orchestration: the stamped Signature-Input is the vector's but for the nonce,
// and the stamped Signature is what the L1 signer (signRequest, appendSignature), whose
// bytes the sign-request and multisig corpora pin, signs for the nonce the transport
// minted. The option-behavior legs, which pin the transport's plumbing rather than
// byte-parity, are in signing-transport.options.test.ts.

import { stdBase64 } from "@fora-protocol/sdk-l1/base64url";
import { describe } from "vitest";
import multisigVectors from "../../go/helpers/testdata/multisig-chain-vectors.json";
import signRequestVectors from "../../go/helpers/testdata/sign-request-vectors.json";
// The append path reuses the already-landed primitives to arrange the upstream sig1
// state the second signer's transport appends to.
import { appendSignature, type SignedRequest, type SignRequestOptions, signRequest } from "../core/sign-request.ts";
import { createSigningTransport, signOutbound } from "../core/signing-transport.ts";
// Use the EXPORTED header constant (do NOT string-literal "signature-agent").
import { SignatureAgentHeader } from "../src/wire.ts";
import { namedCases } from "./harness/corpus.ts";
import { bytesEqual, hexToBytes, sha256Bytes } from "./harness/keys.ts";
import {
	type Captured,
	capturingSend,
	type MultisigChainVector,
	type MultisigHop,
	SIGNATURE_AGENT_EMITTED,
	type SignRequestVector,
	signVector,
} from "./harness/requests.ts";
import { expect, test } from "./harness/test.ts";
import { type Observe, signOutcome, wba01It } from "./harness/wba01-pending.ts";

// ---------------------------------------------------------------------------
// Vector shapes (shared Go emitter output — the sole oracle).
// ---------------------------------------------------------------------------

/** This face returns one value per name and cannot hold a duplicate, so each wraps to a
 * one-element list. The keys are compared VERBATIM: normalizing the casing here is what
 * previously hid a signed key spelled differently from the one a caller supplies, which
 * puts two field lines on the wire and breaks the rebuilt base. */
function asEmitted(h: Record<string, string>): Record<string, string[]> {
	return Object.fromEntries(Object.entries(h).map(([k, v]) => [k, [v]]));
}

const NONCE = /;nonce="([^"]*)"/;

/** The nonce a Signature-Input carries; the test fails when it carries none. */
function nonceOf(signatureInput: string): string {
	const nonce = NONCE.exec(signatureInput)?.[1];
	if (nonce === undefined) throw new Error(`no nonce in ${signatureInput}`);
	return nonce;
}

// Asserts what the transport forwarded for one sign-request vector: (a) the stamped
// RFC 9421 artifacts are the oracle's (the Signature-Input but for its fresh nonce, and
// the L1 signer's Signature for that nonce), (c) one field line per covered name, and
// (b) the body forwarded unmodified.
async function expectForwardedAsVector(
	fwd: Captured,
	v: SignRequestVector,
	body: Uint8Array,
	priv: CryptoKey,
): Promise<void> {
	const h = fwd.init.headers ?? {};

	// (a) PARITY: the stamped RFC 9421 artifacts are the Go oracle's, nonce apart.
	const nonce = nonceOf(h["signature-input"] ?? "");
	expect(nonce, "the transport reused the vector's nonce").not.toBe(v.nonce);
	const l1 = await signVector(priv, v, nonce);
	expect(h["content-digest"]).toBe(v.content_digest);
	expect(h["signature-input"]?.replace(NONCE, "")).toBe(v.signature_input.replace(NONCE, ""));
	expect(h["signature-input"]).toBe(l1.signatureInput);
	expect(h.signature).toBe(l1.signature);

	// (c) ONE FIELD LINE PER COVERED NAME. Header names are case-insensitive on the
	// wire and JS object keys are not, so a caller's spelling surviving beside the
	// signed one puts the name on the wire twice; the verifier joins repeated values
	// with ", " before rebuilding the base, and a correct signature is then refused.
	// Asserted over the WHOLE forwarded map — the emitted set is what the corpus
	// records, and the caller's differently-cased key must be gone from it.
	const names = Object.keys(h).map((k) => k.toLowerCase());
	expect(new Set(names).size, `duplicated header names: ${names}`).toBe(names.length);
	expect(asEmitted(h)).toEqual({
		...v.emitted_headers,
		"signature-input": [l1.signatureInput],
		signature: [l1.signature],
	});

	// (b) BODY-INTEGRITY (the key regression guard): the FORWARDED body bytes
	// must equal the input body. A wrapper that buffers-for-digest but forwards
	// a consumed/empty body would still stamp a correct header and ship green —
	// so assert the body itself, not only the header.
	expect(bytesEqual(fwd.init.body, body)).toBe(true);
	// Recompute the digest over the FORWARDED body to double-lock (b): a body
	// swap that preserved length would still be caught here.
	const fwdDigest = await sha256Bytes((fwd.init.body ?? new Uint8Array()) as Uint8Array<ArrayBuffer>);
	expect(h["content-digest"]).toBe(`sha-256=:${stdBase64(fwdDigest)}:`);
}

// The pending-list registrations for the sign face of the two corpora replayed here.
const signRequestRow = (row: string) => wba01It("sign-request-vectors", row, "sign");
const multisigRow = (row: string) => wba01It("multisig-chain-vectors", row, "sign");

// forwardedOnce returns the one request the transport forwarded and its headers, and
// reports the Signature-Agent it carries to the pending list.
function forwardedOnce(calls: Captured[], observe: Observe): { fwd: Captured; h: Record<string, string> } {
	expect(calls.length).toBe(1);
	const fwd = calls[0] as Captured;
	const h = fwd.init.headers ?? {};
	observe(signOutcome(h[SIGNATURE_AGENT_EMITTED]));
	return { fwd, h };
}

// ---------------------------------------------------------------------------
// (a)+(b) PARITY + BODY-INTEGRITY through the transport.
// ---------------------------------------------------------------------------

describe("createSigningTransport replays the shared Go sign-request vectors byte-identically", () => {
	const doc = signRequestVectors as { vectors: SignRequestVector[] };

	test("vector matrix is non-empty and every vector names a directory origin", () => {
		expect(doc.vectors.length).toBeGreaterThan(0);
		for (const v of doc.vectors) expect(v.signature_agent).toMatch(/^https:\/\//);
	});

	// The transport always signs with a nonce, so it replays only the vectors signed with
	// one; the signRequest parity tests replay every vector.
	for (const v of doc.vectors.filter((x) => x.nonce !== undefined)) {
		signRequestRow(v.name)(
			`${v.name}: transport stamps the Go oracle's Content-Digest/Signature-Input/Signature (nonce apart) AND forwards the body unmodified`,
			async (observe, { keys }) => {
				const { send, calls } = capturingSend();
				const priv = (await keys.fromSeed(v.signer_seed_hex)).private;

				// FIXED window per vector: reproduce the vector's created/expires;
				// the default clockWindow(now) would drift the base.
				const signing = createSigningTransport(send, {
					privKey: priv,
					keyid: v.keyid,
					window: () => [v.created, v.expires] as [number, number],
					signatureAgent: v.signature_agent,
					appendOnly: v.append_only ?? false,
				});

				const body = hexToBytes(v.body_hex);
				await signing(v.url, {
					method: v.method,
					// Spelled the CONVENTIONAL HTTP way, deliberately differing in case from the
					// lowercase key the signer emits. Every test here used to pass the one spelling
					// that cannot collide, which is why a signed key landing BESIDE a caller's rather
					// than replacing it went unseen through a whole green suite.
					headers: { Authorization: v.authorization },
					body,
				});

				const { fwd } = forwardedOnce(calls, observe);
				await expectForwardedAsVector(fwd, v, body, priv);
			},
		);
	}
});

// ---------------------------------------------------------------------------
// signOutbound — the transport-neutral header core (Python SignedOutbound
// sibling). Same vectors, asserted directly on the returned {headers, body}.
// ---------------------------------------------------------------------------

describe("signOutbound returns the RFC 9421 header set byte-identical to the Go oracle", () => {
	const doc = signRequestVectors as { vectors: SignRequestVector[] };

	// The header core always signs with a nonce, so it replays only the vectors signed with
	// one; the signRequest parity tests replay every vector.
	for (const v of doc.vectors.filter((x) => x.nonce !== undefined)) {
		signRequestRow(v.name)(
			`${v.name}: header core matches the oracle (nonce apart), body returned unchanged`,
			async (observe, { keys }) => {
				const priv = (await keys.fromSeed(v.signer_seed_hex)).private;
				const body = hexToBytes(v.body_hex);
				const out = await signOutbound({
					privKey: priv,
					keyid: v.keyid,
					method: v.method,
					url: v.url,
					body,
					authorization: v.authorization,
					signatureAgent: v.signature_agent,
					window: () => [v.created, v.expires] as [number, number],
					appendOnly: v.append_only ?? false,
				});
				observe(signOutcome(out.headers[SIGNATURE_AGENT_EMITTED]));

				const l1 = await signVector(priv, v, nonceOf(out.headers["signature-input"] ?? ""));
				expect(out.headers["content-digest"]).toBe(v.content_digest);
				expect(out.headers["signature-input"]?.replace(NONCE, "")).toBe(v.signature_input.replace(NONCE, ""));
				expect(out.headers["signature-input"]).toBe(l1.signatureInput);
				expect(out.headers.signature).toBe(l1.signature);

				// The WHOLE emitted set, compared as a map rather than key by key.
				//
				// Every assertion above says what was SIGNED; emitted_headers says what is
				// SENT, and the two are different claims. A verifier rebuilds the base from
				// the request it received, so a covered value bound but never sent is not
				// bound: it reads the covered names off signature-input, finds nothing under
				// one of them, and refuses. A port that bound authorization and signature-agent
				// and attached neither matched the oracle byte-for-byte on all three fields above
				// and could not complete a single signed call.
				//
				// Membership assertions are what let that ship. A map comparison is what
				// notices the next header to go missing.
				expect(asEmitted(out.headers)).toEqual({
					...v.emitted_headers,
					"signature-input": [l1.signatureInput],
					signature: [l1.signature],
				});

				// Transport-neutral core forwards the body untouched.
				expect(bytesEqual(out.body, body)).toBe(true);
			},
		);
	}
});

// ---------------------------------------------------------------------------
// (c) APPEND path — a second signer adds its own member beside the agent's, which
// stays byte-for-byte untouched, and reproduces the Go two-signature vectors.
// ---------------------------------------------------------------------------

/** What the L1 signer is asked for hop `hop` of `v`, under `nonce`. */
function hopOptions(v: MultisigChainVector, hop: MultisigHop, nonce: string): SignRequestOptions {
	return {
		method: v.method,
		url: v.url,
		body: hexToBytes(v.body_hex),
		authorization: v.authorization,
		signatureAgent: hop.directory,
		keyid: hop.keyid,
		created: v.created,
		expires: v.expires,
		nonce,
		coverPrevious: hop.cover_previous ?? false,
	};
}

/** What the L1 appender signs for the second hop of `v`, over the first hop's `prior` signature, under `nonce`. */
function l1Appended(
	v: MultisigChainVector,
	hop: MultisigHop,
	priv: CryptoKey,
	prior: SignedRequest,
	nonce: string,
): Promise<SignedRequest> {
	const { signatureInput, signature, signatureAgent, contentDigest } = prior;
	return appendSignature(priv, { signatureInput, signature, signatureAgent, contentDigest }, hopOptions(v, hop, nonce));
}

/** The first hop's signature of `v`: the incoming request state the second signer's transport appends to. */
function firstHop(v: MultisigChainVector, priv: CryptoKey): Promise<SignedRequest> {
	const hop = v.hops[0] as MultisigHop;
	return signRequest(priv, hopOptions(v, hop, hop.nonce ?? ""));
}

describe("createSigningTransport append path mirrors the Go multi-signature vectors", () => {
	const doc = multisigVectors as { vectors: MultisigChainVector[] };

	// The transport always signs with a nonce, so only the vector whose hops were signed with
	// one is replayed through it.
	for (const { pointer, row: v } of namedCases("multisig-chain", doc.vectors, ["positive_covering_two_nonce"])) {
		multisigRow(v.name)(
			`${pointer}: the second signer's appendOnly transport matches the Go headers`,
			async (observe, { keys }) => {
				const h1 = v.hops[0] as MultisigHop;
				const h2 = v.hops[1] as MultisigHop;
				const body = hexToBytes(v.body_hex);
				const second = (await keys.fromSeed(h2.seed_hex)).private;
				const sig1 = await firstHop(v, (await keys.fromSeed(h1.seed_hex)).private);

				const { send, calls } = capturingSend();
				const signing = createSigningTransport(send, {
					privKey: second,
					keyid: h2.keyid,
					window: () => [v.created, v.expires] as [number, number],
					appendOnly: true,
					coverPrevious: h2.cover_previous ?? false,
					signatureAgent: h2.directory,
				});
				await signing(v.url, {
					method: v.method,
					headers: {
						authorization: v.authorization,
						[SignatureAgentHeader]: sig1.signatureAgent,
						"content-digest": sig1.contentDigest,
						"signature-input": sig1.signatureInput,
						signature: sig1.signature,
					},
					body,
				});

				const { fwd, h } = forwardedOnce(calls, observe);
				// The agent's member is untouched and the second signer's is appended beside it.
				expect(h[SIGNATURE_AGENT_EMITTED]).toBe(v.signature_agent);
				// The second signature is the L1 appender's, for the nonce the transport minted; the
				// agent's own signature is carried unchanged.
				const nonce = nonceOf((h["signature-input"] ?? "").split(", sig2=")[1] ?? "");
				expect(nonce, "the transport reused the vector's nonce").not.toBe(h2.nonce);
				const appended = await l1Appended(v, h2, second, sig1, nonce);
				expect(h["signature-input"]?.replace(NONCE, "")).toBe(v.signature_input.replace(NONCE, ""));
				expect(h["signature-input"]).toBe(appended.signatureInput);
				expect(h.signature).toBe(appended.signature);
				expect(bytesEqual(fwd.init.body, body)).toBe(true);
			},
		);
	}
});
