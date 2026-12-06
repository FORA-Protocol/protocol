// sdk/ts multi-signature append+verify parity against the shared Go oracle, under the
// Web Bot Auth profile.
//
// Every signature on a request is verified on its own, against the key its keyid names
// in the directory its OWN covered Signature-Agent member names. A signature need not
// cover another (WG-00 §5.2.2: a forwarder MAY); one that does must cover the earlier
// signature's Signature member, its Signature-Input member and every component it
// lists, and may only cover a signature that appears before it. The hop budget counts
// every signature. Labels carry no meaning.
//
// Faces under test:
//   - core/sign-append.ts::appendSignature — adds a signature with its own label and
//     Signature-Agent member WITHOUT disturbing existing ones, covering the last earlier
//     signature only under coverPrevious;
//   - core/verify-multisig-request.ts::verifyMultisigRequestServer — the hop budget
//     FIRST (hop_budget), the completeness of any earlier coverage next (broken_chain),
//     then each signature (signature); returns the verified keyids and directories in
//     header order, never throws.
//
// The test resolver is keyed by (directory, keyid), the directory being the one the
// verifier resolved for that signature, so a port that resolves through the wrong member
// fails wrong_directory_member.

import { describe } from "vitest";
import multisigVectors from "../../go/helpers/testdata/multisig-chain-vectors.json";
import { appendSignature, type SignedRequest, signRequest } from "../core/sign-request.ts";
import {
	type MultisigRejectReason,
	type MultisigVerifyHeaders,
	type MultisigVerifyVerdict,
	verifyMultisigRequestServer,
} from "../core/verify-multisig-request.ts";
import { readHeader } from "../core/verify-request.ts";
import { WebBotAuthError } from "../core/wba.ts";
import { rejection } from "./harness/client.ts";
import type { NewClock } from "./harness/clocks.ts";
import {
	outcomeOf as corpusOutcome,
	expectedOutcome,
	namedCases,
	ownResultApplies,
	rowRefusal,
} from "./harness/corpus.ts";
import { b64urlToBytes, hexToBytes } from "./harness/keys.ts";
import { directoryResolver, headersFor, type MultisigChainVector, type MultisigHop } from "./harness/requests.ts";
import { expect, type Keys, test } from "./harness/test.ts";
import { type Observe, signOutcome, verifyOutcome, wba01It, wba01Owns } from "./harness/wba01-pending.ts";

const hopResolver = (hops: MultisigHop[]) =>
	directoryResolver(hops.map((h) => ({ directory: h.directory, keyid: h.keyid, pub: b64urlToBytes(h.pubkey_b64url) })));

function verify(v: MultisigChainVector, clock: NewClock, headers: MultisigVerifyHeaders = headersFor(v)) {
	return verifyMultisigRequestServer({
		method: v.method,
		url: v.url,
		body: hexToBytes(v.body_hex),
		headers,
		resolve: hopResolver(v.hops),
		now: clock(Math.floor((v.created + v.expires) / 2) * 1000).unix,
		maxSignatures: v.max_signatures,
	});
}

// PER_SIGNATURE_CHAINS are the chains the per-signature checks (entitlement coverage,
// the MaxSignatureAge clamp) run over: the WG-01 set, pending until the reader moves,
// and the covering pair in the bare-origin form, which the reader verifies today.
const PER_SIGNATURE_CHAINS = ["positive_independent_two", "positive_covering_two_origin_form"];

// outcomeOf is the verify face's outcome, as the pending list records it.
function outcomeOf(verdict: { valid: boolean; reason?: string; acceptSignature?: string }): string {
	return verifyOutcome(verdict.valid, verdict.reason, verdict.acceptSignature);
}

// reportVerdict reports the verdict to the pending list, then holds it to the row's
// outcome when the row states one: the rows added for WG-01 do, and the list's older
// rows move to that column with the whole list.
function reportVerdict(v: MultisigChainVector, verdict: MultisigVerifyVerdict, observe: Observe): void {
	observe(outcomeOf(verdict));
	if (v.outcome !== undefined) expect(rowRefusal(v.outcome)).toBe(verdict.valid ? "" : verdict.reason);
}

/** The verdict of `v` when this port meets the row. A row its expected-failure entry lists is
 * checked against the outcome the entry records, and no verdict is returned. */
async function ownVerdict(
	v: MultisigChainVector,
	clock: Parameters<typeof verify>[1],
	observe: Observe,
): Promise<MultisigVerifyVerdict | undefined> {
	const verdict = await verify(v, clock);
	const pointer = `multisig-chain#${v.name}`;
	if (!ownResultApplies(pointer)) {
		expect(corpusOutcome(verdict.valid, verdict.reason)).toBe(expectedOutcome(pointer, v.outcome ?? ""));
		return undefined;
	}
	reportVerdict(v, verdict, observe);
	return verdict;
}

/** The sign options of one hop of `v`: the vector's request, signed as the hop. */
function hopOptions(v: MultisigChainVector, h: MultisigHop) {
	return {
		method: v.method,
		url: v.url,
		body: hexToBytes(v.body_hex),
		authorization: v.authorization,
		signatureAgent: h.directory,
		keyid: h.keyid,
		created: v.created,
		expires: v.expires,
	};
}

// signHops replays a vector's hops in order: the first through signRequest, every later
// one through appendSignature with the hop's coverPrevious, each with its own directory.
async function signHops(keys: Keys, v: MultisigChainVector, authorization: string): Promise<SignedRequest> {
	let signed: SignedRequest | undefined;
	for (const hop of v.hops) {
		const opts = {
			...hopOptions(v, hop),
			authorization,
			nonce: hop.nonce ?? "",
			coverPrevious: hop.cover_previous ?? false,
		};
		const priv = (await keys.fromSeed(hop.seed_hex)).private;
		signed =
			signed === undefined
				? await signRequest(priv, opts)
				: await appendSignature(
						priv,
						{
							signatureInput: signed.signatureInput,
							signature: signed.signature,
							signatureAgent: signed.signatureAgent,
						},
						opts,
					);
	}
	if (signed === undefined) throw new Error(`${v.name} has no hops`);
	return signed;
}

const doc = multisigVectors as { vectors: MultisigChainVector[] };

const byName = (n: string): MultisigChainVector => namedCases("multisig-chain", doc.vectors, [n])[0].row;

// The pending-list registrations for the two faces of this corpus.
const verifyRow = (row: string) => wba01It("multisig-chain-vectors", row, "verify");
const signRow = (row: string) => wba01It("multisig-chain-vectors", row, "sign");

function coverageAndVerdicts(): void {
	test("vector set covers the independent, covering, budget, coverage and directory cases", () => {
		const names = new Set(doc.vectors.map((v) => v.name));
		for (const want of [
			"positive_independent_two",
			"positive_covering_two",
			"positive_covering_three",
			"positive_covering_two_nonce",
			"hop_budget_three_independent_over_two",
			"hop_budget_three_covering_over_two",
			"broken_coverage_reordered",
			"broken_coverage_stripped",
			"broken_coverage_without_signature_input",
			"broken_coverage_missing_component",
			"wrong_directory_member",
			"legacy_form_on_two_signatures",
			"tampered_first_covered",
			"repointed_second_member",
			"absent_authorization_over_budget",
			"absent_signature_agent_reordered",
			"duplicate_bound_two",
			"canonical_case_two",
		]) {
			expect(names.has(want), want).toBe(true);
		}
	});

	// The reject and accept cases, DERIVED from the corpus rather than hand-listed, so
	// every row the emitter adds is driven the day it is committed.
	for (const v of doc.vectors.filter((x) => x.expected_verified)) {
		verifyRow(v.name)(
			`${v.name} verifies and returns the Go-emitted keyids and directories`,
			async (observe, { clock }) => {
				const verdict = await ownVerdict(v, clock, observe);
				if (verdict === undefined) return;
				expect(verdict.valid, `${v.name}: ${verdict.reason}`).toBe(true);
				expect(verdict.keyids).toEqual(v.expected_keyids);
				expect(verdict.signatureAgents).toEqual(v.expected_directories);
			},
		);
	}

	for (const v of doc.vectors.filter((x) => !x.expected_verified)) {
		verifyRow(v.name)(
			`${v.name} rejects with the Go-emitted reason and Accept-Signature`,
			async (observe, { clock }) => {
				const verdict = await ownVerdict(v, clock, observe);
				if (verdict === undefined) return;
				expect(verdict.valid).toBe(false);
				expect(verdict).toBeRefused(v.expected_reason as MultisigRejectReason);
				// A refusal of a Signature-Agent form carries Accept-Signature, a tampered or
				// misdirected signature does not, so a tamper row cannot pass on a form refusal.
				expect(verdict.acceptSignature).toBe(v.expected_accept_signature);
			},
		);
	}
}

function byteIdentity(): void {
	// BYTE-IDENTITY: the vectors built only by sign and append, re-signed live under the
	// Go hop seeds, reproduce Signature-Input, Signature and Signature-Agent byte for
	// byte. A positive vector's authorization is the value the verifier reads (the join
	// of its field lines); a negative one was signed before its header was altered. A
	// reordered vector had its members swapped after signing, so it is not replayed.
	const RESIGNED = /^(positive_|hop_budget_|absent_|duplicate_|canonical_)/;
	for (const v of doc.vectors.filter((x) => RESIGNED.test(x.name) && !x.name.endsWith("_reordered"))) {
		signRow(v.name)(`${v.name}: signRequest + appendSignature reproduce the Go headers`, async (observe, { keys }) => {
			const authorization = v.expected_verified ? (readHeader(headersFor(v), "authorization") ?? "") : v.authorization;
			const signed = await signHops(keys, v, authorization);
			observe(signOutcome(signed.signatureAgent));
			expect(signed.signatureInput).toBe(v.signature_input);
			expect(signed.signature).toBe(v.signature);
			expect(signed.signatureAgent).toBe(v.signature_agent);
			expect(signed.contentDigest).toBe(v.content_digest);
		});
	}

	test("appendSignature to an unsigned request equals signRequest (N=1)", async ({ keys }) => {
		const v = byName("positive_independent_two");
		const h = v.hops[0] as MultisigHop;
		const opts = hopOptions(v, h);
		const priv = (await keys.fromSeed(h.seed_hex)).private;
		const signed = await signRequest(priv, opts);
		const appended = await appendSignature(
			priv,
			{ signatureInput: "", signature: "" },
			{ ...opts, coverPrevious: true },
		);
		expect(appended).toEqual(signed);
	});

	test("an append without coverPrevious covers no earlier signature", async ({ keys }) => {
		const signed = await signHops(keys, byName("positive_independent_two"), "Bearer chain-token");
		expect(signed.signatureInput).not.toContain('"signature";key=');
		expect(signed.signatureAgent).toBe('sig1="https://agent.example", sig2="https://broker.example"');
	});
}

function appendRefusals(): void {
	verifyRow("positive_covering_three")(
		"tampering with the first signature breaks it and every signature covering it",
		async (observe, { clock }) => {
			const v = byName("positive_covering_three");
			observe(outcomeOf(await verify(v, clock)));
			const signature = v.signature.replace(/^sig1=:./, (m) =>
				m.endsWith("A") ? `${m.slice(0, -1)}B` : `${m.slice(0, -1)}A`,
			);
			const verdict = await verify(v, clock, { ...headersFor(v), signature });
			expect(verdict).toEqual({ valid: false, reason: "signature" });
		},
	);

	describe("appendSignature refuses a label or a Signature-Agent it cannot extend", () => {
		const v = byName("positive_independent_two");
		const h = v.hops[1] as MultisigHop;
		const opts = hopOptions(v, h);

		test("takes the first sigN no signature and no Signature-Agent member uses", async ({ keys }) => {
			const prior = {
				signatureInput: v.signature_input.split(", sig2=")[0] as string,
				signature: v.signature.split(", sig2=")[0] as string,
				signatureAgent: 'sig1="https://agent.example", sig2="https://other.example"',
			};
			const appended = await appendSignature((await keys.fromSeed(h.seed_hex)).private, prior, opts);
			expect(appended.signatureInput).toContain(", sig3=(");
			expect(appended.signatureAgent).toBe(`${prior.signatureAgent}, sig3="https://broker.example"`);
			await expect(
				appendSignature((await keys.fromSeed(h.seed_hex)).private, prior, { ...opts, label: "sig1" }),
			).rejects.toBeRefused("signature_label");
		});

		test("refuses to append to the legacy String form, which cannot take a second member", async ({ keys }) => {
			const prior = {
				signatureInput: v.signature_input.split(", sig2=")[0] as string,
				signature: v.signature.split(", sig2=")[0] as string,
				signatureAgent: '"https://agent.example"',
			};
			const err = await rejection(
				appendSignature((await keys.fromSeed(h.seed_hex)).private, prior, opts),
				WebBotAuthError,
			);
			expect(err).toBeRefused("signature_agent_form");
		});
	});
}

function entitlementCoverage(): void {
	// Entitlement coverage is enforced on EVERY signature: a chain whose covered sets
	// never commit to x-entitlement-token, carrying that header, is refused and answered
	// with the Accept-Signature that asks for it. It runs over the WG-01 chain, pending
	// until the reader moves, and over the same shape in the bare-origin form, which the
	// reader verifies today.
	for (const name of PER_SIGNATURE_CHAINS) {
		verifyRow(name)(
			`${name}: a chain carrying an uncovered X-Entitlement-Token header is rejected (signature)`,
			async (observe, { clock }) => {
				const v = byName(name);
				const control = await verify(v, clock);
				observe(outcomeOf(control));
				expect(control.valid).toBe(true);
				const verdict = await verify(v, clock, {
					...headersFor(v),
					"x-entitlement-token": "jwt:demo-unsigned-entitlement-token",
				});
				expect(verdict.valid).toBe(false);
				expect(verdict).toBeRefused("signature");
				expect(verdict.acceptSignature).toContain('"x-entitlement-token")');
			},
		);
	}

	test("a request carrying no signature is answered with Accept-Signature", async ({ clock }) => {
		const v = byName("positive_independent_two");
		const headers = headersFor(v);
		delete (headers as Record<string, string | undefined>)["signature-input"];
		const verdict = await verify(v, clock, headers);
		expect(verdict).toBeRefused("signature");
		expect(verdict.acceptSignature).toMatch(/^sig1=\(/);
	});
}

describe("sdk/ts multi-signature append+verify mirrors the Go oracle", () => {
	coverageAndVerdicts();
	byteIdentity();
	appendRefusals();
	entitlementCoverage();
});

// The MaxSignatureAge clamp, enforced on EVERY signature exactly like the single-sig
// path. The bound is inclusive; 0/undefined is unbounded.
for (const name of PER_SIGNATURE_CHAINS) {
	describe(`${name}: per-signature MaxSignatureAge clamp on the multisig path`, () => {
		const v = byName(name);
		const window = v.expires - v.created;

		function verifyWithMaxAge(clock: NewClock, maxSignatureAge: number | undefined) {
			return verifyMultisigRequestServer({
				method: v.method,
				url: v.url,
				body: hexToBytes(v.body_hex),
				headers: headersFor(v),
				resolve: hopResolver(v.hops),
				now: clock(Math.floor((v.created + v.expires) / 2) * 1000).unix,
				...(maxSignatureAge !== undefined ? { maxSignatureAge } : {}),
			});
		}

		verifyRow(name)("unbounded (undefined) accepts the chain's declared window", async (observe, { clock }) => {
			const verdict = await verifyWithMaxAge(clock, undefined);
			observe(outcomeOf(verdict));
			expect(verdict.valid).toBe(true);
		});
		// The chain first verifies at a maxAge equal to its window (the bound is
		// inclusive), so the refusal one second below can only come from the clamp: a
		// reader that refused the chain for any other reason fails the control.
		verifyRow(name)(
			"maxAge equal to the window is accepted, one second below is refused (signature)",
			async (observe, { clock }) => {
				const atBound = await verifyWithMaxAge(clock, window);
				observe(outcomeOf(atBound));
				expect(atBound.valid).toBe(true);
				const verdict = await verifyWithMaxAge(clock, window - 1);
				expect(verdict.valid).toBe(false);
				expect(verdict).toBeRefused("signature");
			},
		);
	});
}

wba01Owns("multisig-chain-vectors", "verify");
wba01Owns("multisig-chain-vectors", "sign");
