// sdk/ts Web Bot Auth -01 Signature-Agent parity against the shared Go oracle.
//
// The Go SDK reads and sends draft-ietf-webbotauth-httpsig-protocol-01 (WG-01)
// Signature-Agent values; wba-signature-agent-vectors.json records, for each wire value,
// the key directory URL and identity the Go verifier reads from it or the typed refusal it
// answers with, and what a signer configured with a value sends. This suite replays every
// row through the public TypeScript faces: verifyRequestServer for the verdict, its reason,
// the typed refusal token and Accept-Signature, and createSigningTransport for the signer
// rows, whose sent request is verified again. The signer rows also go through the client's
// signed call and its delivery fetch, as Go replays them through its client's signed faces:
// a value the signer refuses is a malformed call that carries the row's token, and nothing
// reaches the peer.

import { describe } from "vitest";
import corpus from "../../go/helpers/testdata/wba-signature-agent-vectors.json";
import type { Client } from "../client/index.ts";
import { createSigningTransport } from "../core/signing-transport.ts";
import { verifyRequestServer } from "../core/verify-request.ts";
import { WebBotAuthError } from "../core/wba.ts";
import { utf8Bytes } from "../src/base64url.ts";
import { hostOf } from "../src/hosts.ts";
import { refusalReason } from "../src/refusal.ts";
import type { Agent } from "./harness/agent.ts";
import { Answer } from "./harness/answers.ts";
import { refusedBeforeSending, settle } from "./harness/client.ts";
import type { NewClock } from "./harness/clocks.ts";
import { cases, rowRefusal } from "./harness/corpus.ts";
import { b64urlToBytes, hexToBytes } from "./harness/keys.ts";
import type { Peer } from "./harness/peers.ts";
import {
	capturingSend,
	directoryResolver,
	headersFor,
	memoryReplayStore,
	type VerifyRequestRow,
} from "./harness/requests.ts";
import { expect, test } from "./harness/test.ts";

type VerifierRow = VerifyRequestRow & {
	expected_accept_signature?: string;
	expected_signature_agent?: string;
	expected_key_directory?: string;
	expected_identity?: string;
	outcome: string;
};

type SignerRow = {
	name: string;
	configured: string;
	signature_agent?: string;
	expected_key_directory?: string;
	outcome: string;
};

const doc = corpus as { draft: string; vectors: VerifierRow[]; signer: SignerRow[] };

async function replayVerifier(v: VerifierRow, clock: NewClock): Promise<void> {
	const keyid = v.resolver_keyid || v.keyid;
	const pub = b64urlToBytes(v.resolver_pubkey_b64url);
	const origin = v.expected_signature_agent ?? "";
	const resolver = directoryResolver([{ directory: origin, keyid, pub }]);
	const verdict = await verifyRequestServer({
		method: v.method,
		url: v.url,
		body: hexToBytes(v.body_hex),
		headers: headersFor(v),
		resolve: resolver,
		replayStore: memoryReplayStore(),
		now: clock(v.now * 1000).unix,
	});
	const refusal = rowRefusal(v.outcome);
	if (refusal === "") {
		expect(verdict.valid, verdict.reason).toBe(true);
		expect(verdict.signatureAgent).toBe(origin);
		expect(resolver.calls).toEqual([[origin, keyid]]);
		expect(verdict.keyDirectory).toBe(v.expected_key_directory);
		expect(hostOf(verdict.keyDirectory ?? "")).toBe(v.expected_identity);
		return;
	}
	expect(verdict.valid).toBe(false);
	// Every refusal in this corpus is a single-signature one, which the server face
	// reports under the reason "signature"; the typed token comes from the directory rule.
	expect(verdict).toBeRefused("signature");
	expect(verdict.acceptSignature).toBe(v.expected_accept_signature);
	expect(resolver.calls).toEqual([]);
	// The typed refusal: the verdict's finer refusal is the row's token, which the corpus
	// records in the names the SDKs report, so no table maps them.
	expect(verdict.refusal).toBe(refusal);
}

const SIGNER_URL = "https://broker.example/fora.v1.BrokerService/Fetch";
const SIGNER_WINDOW: [number, number] = [1_700_000_000, 1_700_000_060];

async function replaySigner(v: SignerRow, agent: Agent, clock: NewClock): Promise<void> {
	const { privKey, keyid } = agent.signer;
	const pub = agent.keys.pub;
	const { send, calls } = capturingSend();
	const transport = createSigningTransport(send, {
		privKey,
		keyid,
		signatureAgent: v.configured,
		window: () => SIGNER_WINDOW,
	});
	const body = utf8Bytes("{}");
	const refusal = rowRefusal(v.outcome);
	let thrown: unknown;
	try {
		await transport(SIGNER_URL, { method: "POST", headers: {}, body });
	} catch (err) {
		thrown = err;
	}
	const headers = calls[0]?.init.headers ?? {};
	if (refusal !== "") {
		expect(thrown).toBeInstanceOf(WebBotAuthError);
		expect(thrown).toBeRefused(refusal);
		expect(calls).toHaveLength(0);
		return;
	}
	expect(thrown).toBeUndefined();
	expect(calls).toHaveLength(1);
	expect(headers["signature-agent"]).toBe(v.signature_agent);
	// The request the transport sent verifies under the signer's key, in the directory
	// its member names: a signer that wrote the right header over another base fails here.
	const verdict = await verifyRequestServer({
		method: "POST",
		url: SIGNER_URL,
		body,
		headers: {
			"content-digest": headers["content-digest"] ?? "",
			"signature-input": headers["signature-input"] ?? "",
			signature: headers.signature ?? "",
			authorization: headers.authorization ?? "",
			"signature-agent": headers["signature-agent"] ?? "",
		},
		resolve: { resolve: (k) => (k === keyid ? pub : undefined) },
		replayStore: memoryReplayStore(),
		now: clock((SIGNER_WINDOW[0] + 10) * 1000).unix,
	});
	expect(verdict.valid, verdict.reason).toBe(true);
	expect(verdict.keyDirectory).toBe(v.expected_key_directory);
}

/** A call the client signs, made to `peer`. */
type SignedFace = (c: Client, peer: Peer) => Promise<unknown>;

/** The client's signed faces, each driven with every signer row, as Go's signedFaces. */
const SIGNED_FACES: Readonly<Record<string, SignedFace>> = {
	"signed call": (c, peer) => c.discover({ exchange: peer.host }),
	"delivery fetch": (c, peer) => c.fetch(peer.urlFor("/x")),
};

// replaySignedFace drives one face of a client configured with the row's value. A value the
// signer refuses is a malformed call that carries the row's token, and nothing reaches the
// peer. A value it accepts reaches the same peer, with the member the row records: the
// positive control of that absence.
async function replaySignedFace(v: SignerRow, face: SignedFace, c: Client, peer: Peer): Promise<void> {
	peer.answer(Answer.bytes(new Uint8Array(0), 500));
	const refusal = rowRefusal(v.outcome);
	if (refusal !== "") {
		const err = await refusedBeforeSending(face(c, peer), peer, "malformed");
		expect(refusalReason(err)).toBe(refusal);
		return;
	}
	await settle(() => face(c, peer));
	expect(peer.only().header("signature-agent")).toBe(v.signature_agent);
}

describe("sdk/ts Signature-Agent reader and signer against the WG-01 Go oracle", () => {
	test("the corpus pins draft -01", () => {
		expect(doc.draft).toBe("draft-ietf-webbotauth-httpsig-protocol-01");
	});

	for (const { pointer, row: v } of cases("wba-signature-agent.vectors", doc.vectors)) {
		test(pointer, ({ clock }) => replayVerifier(v, clock));
	}
	for (const { pointer, row: s } of cases("wba-signature-agent.signer", doc.signer)) {
		test(pointer, ({ agent, clock }) => replaySigner(s, agent, clock));
	}
	for (const [name, face] of Object.entries(SIGNED_FACES)) {
		describe(`the client's ${name}`, () => {
			for (const { pointer, row: s } of cases("wba-signature-agent.signer", doc.signer)) {
				test(pointer, ({ peer, client }) =>
					replaySignedFace(s, face, client(peer, { signatureAgent: s.configured }), peer),
				);
			}
		});
	}
});
