// The proof of possession a delivery fetch presents, and the redaction of the signed URL it must not leak.

import { signInbound } from "../core/sign.ts";
import { newNonce } from "../core/signing-transport.ts";
import { AGENT_KEY_HEADER } from "../src/pop.ts";
import { RequestIDHeader, SignatureAgentHeader } from "../src/wire.ts";
import type { ContentFetchOptions } from "./content.ts";
import { ForaCallError } from "./errors.ts";
import { IDENTITY_ENCODING } from "./transport.ts";

/** The headers one delivery GET carries: the proof, the identity coding, and the
 * correlation id when the client mints one. */
export function proofHeaders(proof: Proof, requestId: (() => string) | undefined): Record<string, string> {
	const headers: Record<string, string> = {
		[AGENT_KEY_HEADER]: proof.agentKey,
		[SignatureAgentHeader.toLowerCase()]: proof.signatureAgent,
		"signature-input": proof.signatureInput,
		signature: proof.signature,
		...IDENTITY_ENCODING,
	};
	// Stamped BESIDE the proof rather than covered by it: the correlation id identifies the
	// request in two sets of logs, it authorises nothing. It matters on THIS leg in
	// particular — the RPC legs correlate through the transport, which a plain GET never
	// traverses, so without it the delivery fetch is the one leg carrying no id and an edge
	// that mints its own logs a refusal under a value nothing else knows.
	if (requestId !== undefined) headers[RequestIDHeader] = requestId();
	return headers;
}

/** The four proof header values one bound fetch presents. */
interface Proof {
	agentKey: string;
	signatureAgent: string;
	signatureInput: string;
	signature: string;
}

// mintProof signs a GET of the target through the shipped Web Bot Auth
// proof-of-possession signer, with a fresh 64-byte nonce. It reuses core/sign.ts rather
// than restating the covered-component set, so the bytes stay identical to what the
// edge's verifier reconstructs.
//
// The proof is minted AFTER the URL has been accepted as dialable and BEFORE anything is
// sent, so a URL that cannot be used never costs a signing operation.
export async function mintProof(op: string, signedURL: string, opts: ContentFetchOptions): Promise<Proof> {
	let request: Request;
	try {
		request = await signInbound(opts.keyPair, signedURL, {
			signatureAgent: opts.signatureAgent,
			nonce: newNonce(),
			...(opts.window !== undefined ? { window: opts.window } : {}),
		});
	} catch (cause) {
		// The given URL is deliberately NOT echoed: this error reaches a log, and a
		// delivery URL carries a live credential in its query.
		throw new ForaCallError({ kind: "not_signable", op, cause: redact(cause) });
	}
	// The proof covers @target-uri as the VERBATIM string, while the request line carries
	// whatever the URL re-serializes to. The signed-URL contract treats scheme/host/path
	// as opaque bytes, so an Exchange can legitimately mint a URL those two disagree on —
	// a raw space in the path is the reachable case. The signature then cannot verify and
	// the edge reports only an undifferentiated 403, so refusing here names the cause.
	if (request.url !== signedURL) {
		throw new ForaCallError({
			kind: "malformed",
			op,
			cause: new Error(
				"url is not round-trip stable: it re-serializes to a different value (value withheld: it carries a live credential)",
			),
		});
	}
	return {
		agentKey: request.headers.get(AGENT_KEY_HEADER) ?? "",
		signatureAgent: request.headers.get(SignatureAgentHeader) ?? "",
		signatureInput: request.headers.get("signature-input") ?? "",
		signature: request.headers.get("signature") ?? "",
	};
}

// redact strips a credential out of a failure that names the URL it was dialing. For a
// delivery fetch that query IS the credential, and on a refused redirect it is the
// credential of a URL the FIRST HOP chose, so a message carrying it leaks even when this
// module's own wording is already redacted.
//
// It returns a fresh Error rather than wrapping, which is the point: attaching the original
// as a `cause` would put the URL straight back into anything that walks the chain. So the
// CLASS has to be read off the original before it is discarded — see dialFailure.
export function redact(cause: unknown): Error {
	const message = cause instanceof Error ? cause.message : String(cause);
	return new Error(message.replace(/\bhttps?:\/\/\S+/gi, "<url redacted>"));
}
