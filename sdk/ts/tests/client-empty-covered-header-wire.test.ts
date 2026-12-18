// An empty covered header has to reach the WIRE, not just the header map.
//
// The whole point of binding `authorization` unconditionally, even empty, is that a
// verifier rebuilds the signature base from the request it RECEIVED. A value
// bound but never transmitted is not bound at all — the verifier reads the covered
// names off Signature-Input, finds nothing on the wire under one of them, and refuses.
//
// Every other assertion about the emitted set reads a captured object literal from an
// injected send, which proves what the SDK BUILT and says nothing about what left the
// socket. An empty header value is exactly the kind of thing a runtime may decide to
// drop, and if it does, every signed call becomes a rejection while the suite stays
// green. So this one goes through the real dialing seam into a real server and reads
// `req.rawHeaders` — the unparsed name/value pairs as received.
//
// Node only. The edge runtimes named in the docs (Workers, Fastly) host the signed-URL
// edge function, a different surface from the signing client, and cannot be exercised
// from here.
import { describe } from "vitest";
import { ProtocolVersion, SignatureAgentHeader } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { callError } from "./harness/client.ts";
import { expect, test } from "./harness/test.ts";

const SIGNATURE_AGENT_LOWER = SignatureAgentHeader.toLowerCase();

describe("an empty covered header survives the transport", () => {
	test("the empty authorization arrives present-and-empty, and every covered name exactly once", async ({
		peer,
		agent,
		client,
	}) => {
		peer.answer(Answer.json({ ver: ProtocolVersion, exchange: peer.host }));

		// No bearer token, so the covered authorization value is empty: the shape that
		// never left the socket before.
		await client(peer).discover({ exchange: peer.host });

		const received = peer.only();
		// PRESENT, and empty — not absent. An adapter that drops an empty value would
		// leave zero lines here and every signed call would be refused downstream.
		expect(received.headerAll("authorization")).toEqual([""]);
		expect(received.headerAll(SIGNATURE_AGENT_LOWER)).toEqual([
			`sig1="${agent.directoryUrl}/.well-known/http-message-signatures-directory"`,
		]);
		// And exactly ONE line per covered name: two lines under one name join with
		// ", " before the base is rebuilt, which breaks an otherwise valid signature.
		for (const name of ["authorization", SIGNATURE_AGENT_LOWER, "content-digest", "signature-input", "signature"]) {
			expect(received.headerAll(name), `field lines for ${name}`).toHaveLength(1);
		}
	});

	test("a signer with no key directory is refused as malformed and nothing leaves the socket", async ({
		peer,
		client,
	}) => {
		const err = await callError(client(peer, { signatureAgent: undefined }).discover({ exchange: peer.host }));
		expect(err.kind).toBe("malformed");
		expect(peer.requests).toEqual([]);
	});
});
