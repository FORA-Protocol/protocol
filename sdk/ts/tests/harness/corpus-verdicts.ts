// The verdict of the SDK's public verifiers on the rows of the Ed25519 corpora, as plain strings.
//
// One module, bundled for a runtime whose crypto.subtle has no Ed25519 and run on the host with
// WebCrypto, so the same rows meet the same code in both and the verdicts can be compared byte for
// byte (tests/edge-fastly-ed25519.test.ts). It imports no test framework: it runs inside a
// sandbox that has only a runtime's globals. Each verdict names what the SDK reported, never what
// the corpus expects, so a corpus row that moves does not move this module.

import directoryVectors from "../../../go/helpers/testdata/directory-response-vectors.json";
import offerVectors from "../../../go/helpers/testdata/offer-verify-vectors.json";
import popVectors from "../../../go/helpers/testdata/pop-vectors.json";
import signedUrlVectors from "../../../go/helpers/testdata/signedurl-vectors.json";
import acceptVectors from "../../../go/helpers/testdata/verify-request-accept-vectors.json";
import negVectors from "../../../go/helpers/testdata/verify-request-neg-vectors.json";
import { DirectoryResponseError, verifyDirectoryResponse } from "../../core/directory-response.ts";
import { createVerifier } from "../../core/verifier.ts";
import { verifyRequestServer } from "../../core/verify-request.ts";
import { utf8Bytes } from "../../src/base64url.ts";
import { AGENT_KEY_HEADER, verifyAgentBinding } from "../../src/pop.ts";
import { b64urlToBytes } from "./keys.ts";
import { headersFor, memoryReplayStore, requestOfRow, verifySignedUrlRow } from "./requests.ts";

/** Every row's verdict, keyed by the row's pointer, <corpus>#<row>. */
export type Verdicts = Record<string, string>;

async function offers(out: Verdicts): Promise<void> {
	for (const v of offerVectors.vectors) {
		const key = b64urlToBytes(v.exchange_pub_b64url);
		const verifier = createVerifier({
			resolve: async (exchange) => (exchange === v.exchange ? key : undefined),
			now: () => v.now_unix * 1000,
		});
		const sorted = await verifier.sort([v.offer_json]);
		out[`offer-verify#${v.name}`] = `${sorted.verified.length} verified, ${sorted.rejected.length} rejected`;
	}
}

async function signedUrls(out: Verdicts): Promise<void> {
	for (const v of signedUrlVectors) {
		const r = await verifySignedUrlRow(v, v.now_unix * 1000);
		out[`signedurl#${v.name}`] = `valid=${r.valid} expired=${r.expired} reason=${r.reason ?? ""}`;
	}
}

async function proofs(out: Verdicts): Promise<void> {
	for (const v of popVectors) {
		const headers = new Headers();
		headers.set(AGENT_KEY_HEADER, v.presented_key_b64url);
		if (v.signature_input !== "") headers.set("signature-input", v.signature_input);
		if (v.signature !== "") headers.set("signature", v.signature);
		if (v.signature_agent !== "") headers.set("signature-agent", v.signature_agent);
		const r = await verifyAgentBinding({
			method: v.method,
			url: v.url,
			headers,
			agentId: v.agent_id,
			now: () => v.now_unix * 1000,
		});
		out[`pop#${v.name}`] =
			`ok=${r.ok} reason=${r.reason ?? ""} accept=${r.acceptSignature ?? ""} agent=${r.signatureAgent ?? ""}`;
	}
}

async function directories(out: Verdicts): Promise<void> {
	for (const v of directoryVectors.vectors) {
		try {
			const verified = await verifyDirectoryResponse(
				{ authority: v.authority, headers: headersFor(v), body: utf8Bytes(v.body) },
				v.keys.map(b64urlToBytes),
				v.now,
			);
			out[`directory-response#${v.name}`] = `verified ${[...verified].sort().join(",")}`;
		} catch (err) {
			out[`directory-response#${v.name}`] = `error ${err instanceof DirectoryResponseError ? err.reason : String(err)}`;
		}
	}
}

async function requests(out: Verdicts): Promise<void> {
	for (const [corpus, rows] of [
		["verify-request-accept", acceptVectors.vectors],
		["verify-request-neg", negVectors.vectors],
	] as const) {
		for (const v of rows) {
			const request = requestOfRow(v, memoryReplayStore(), () => v.now);
			const first = await verifyRequestServer(request);
			// A row marked as a replay is presented twice; its verdict is the second one.
			const verdict = "replay" in v && v.replay === true ? await verifyRequestServer(request) : first;
			out[`${corpus}#${v.name}`] =
				`valid=${verdict.valid} reason=${verdict.reason ?? ""} refusal=${verdict.refusal ?? ""} accept=${verdict.acceptSignature ?? ""}`;
		}
	}
}

/** The verdict of every verifier on every row of the Ed25519 corpora. */
export async function allVerdicts(): Promise<Verdicts> {
	const out: Verdicts = {};
	await offers(out);
	await signedUrls(out);
	await proofs(out);
	await directories(out);
	await requests(out);
	return out;
}
