// The FORA client's verbs (TypeScript side) — mirror of the sdk/go connect suite.
//
// Driven against a peer on the peer network: what is under test is the protocol behaviour —
// the URL, the envelope, the routing, the verification and the failure taxonomy. The default
// dialing seam is exercised where its own obligations live (redirects refused, the body
// bound), which is a different file's job.

import { describe } from "vitest";
import { MAX_SIGNATURE_LIFETIME } from "../core/wba.ts";
import { verifyOfferAcceptance, verifyRequestAcceptance } from "../src/acceptance.ts";
import { AGENT_KEY_HEADER, verifyAgentBinding } from "../src/pop.ts";
import { refusalReason } from "../src/refusal.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { refusedBeforeSending } from "./harness/client.ts";
import { clientAnswering } from "./harness/clients.ts";
import { verbMembers } from "./harness/exchange.ts";
import { nonceOf } from "./harness/requests.ts";
import { expect, test } from "./harness/test.ts";

describe("execute", () => {
	test("sends the reflected offer and an acceptance that verifies", async ({ exchange, agent, client }) => {
		const { offer, verified: accepted } = await exchange.offer();
		const c = clientAnswering({ peer: exchange, client }, { ver: ProtocolVersion });

		await c.execute(accepted, { idempotencyKey: "idem-1" });

		const seen = exchange.only();
		const body = seen.json();
		expect(seen.path).toBe("/fora.v1.ExchangeService/ExecuteTransaction");
		expect(body.idempotency_key).toBe("idem-1");
		const items = body.items as Array<Record<string, unknown>>;
		expect(items[0]?.offer).toEqual(offer);
		const acceptance = items[0]?.agent_acceptance as Record<string, string>;
		// An Exchange checks this, so a request without a verifying one can only ever be
		// refused — asserting it here is what makes the verb useful rather than merely sent.
		await expect(
			verifyOfferAcceptance(
				{
					offerSig: offer.signature as string,
					requesterId: agent.requester.id,
					requesterDomain: agent.requester.domain,
					idempotencyKey: "idem-1",
				},
				acceptance.signature as string,
				agent.keys.public,
			),
		).resolves.toBe(true);
		// The request-level acceptance travels beside the per-item one. The wire
		// payload must spell exactly what was signed, and the signature must
		// verify the way a receiving Exchange would check it.
		const requestAcceptance = body.agent_request_acceptance as Record<string, unknown>;
		expect(requestAcceptance.payload).toEqual({
			items: [{ offer_sig: offer.signature, exchange: exchange.host }],
			requester_id: agent.requester.id,
			requester_domain: agent.requester.domain,
			idempotency_key: "idem-1",
		});
		expect(requestAcceptance.signature_algorithm).toBe("EdDSA");
		await expect(
			verifyRequestAcceptance(
				{
					items: [{ offerSig: offer.signature as string, exchange: exchange.host }],
					requesterId: agent.requester.id,
					requesterDomain: agent.requester.domain,
					idempotencyKey: "idem-1",
				},
				requestAcceptance.signature as string,
				agent.keys.public,
			),
		).resolves.toBe(true);
	});
});

describe("execute: acceptances and keys", () => {
	test("mints a fresh idempotency key when none is pinned", async ({ exchange, client }) => {
		const { verified: accepted } = await exchange.offer();
		const c = clientAnswering({ peer: exchange, client }, { ver: ProtocolVersion });

		await c.execute(accepted);
		await c.execute(accepted);

		const first = exchange.requests[0]?.json().idempotency_key;
		const second = exchange.requests[1]?.json().idempotency_key;
		expect(first).toBeTypeOf("string");
		// A fresh key per call: reusing one would read to the server as a replay of the
		// same purchase, which is a decision only the caller may make.
		expect(first).not.toBe(second);
	});
});

describe("the broker face", () => {
	test("refuses locally when no requester is configured", async ({ peers, client }) => {
		const broker = client(await peers("broker"), { role: "broker", requester: undefined });
		await expect(broker.resolve({})).rejects.toMatchObject({ kind: "malformed" });
	});

	test("carries the whole-call absence reason as an answer, not a failure", async ({ peers, client }) => {
		const broker = await peers("broker");
		broker.answer(Answer.json({ ver: ProtocolVersion, absence_reason: "OFFER_ABSENCE_REASON_NOT_IN_CATALOG" }));

		const result = await client(broker, { role: "broker" }).resolve({ uris: ["https://site.test/a"] });

		expect(broker.only().path).toBe("/fora.v1.BrokerService/Resolve");
		expect(result.absenceReason).toBe("OFFER_ABSENCE_REASON_NOT_IN_CATALOG");
		expect(result.groups).toEqual([]);
		// A DiscoveryResponse names no single Exchange; each offer carries its own.
		expect(result.exchange).toBe("");
	});
});

describe("outbound validation", () => {
	test("refuses a request the server could only reject, before signing or sending it", async ({ peer, client }) => {
		const c = clientAnswering({ peer, client }, verbMembers(peer.host));

		// ResourceQuery.exchange is required: the contract makes every addressed request
		// name its recipient, so a query without one has exactly one possible answer.
		await expect(c.discover({})).rejects.toMatchObject({ kind: "malformed" });
		expect(peer.requests).toHaveLength(0);
	});
});

describe("fetch", () => {
	test("refuses without the signer the delivery URL is bound to", async ({ peer, client }) => {
		const c = client(peer, { signer: undefined });
		await expect(c.fetch(peer.urlFor("/x"))).rejects.toMatchObject({
			kind: "not_signable",
		});
	});

	test("refuses a bound fetch without the public half it has to present", async ({ peer, client }) => {
		const c = client(peer, { agentPublicKey: undefined });
		await expect(c.fetch(peer.urlFor("/x"))).rejects.toMatchObject({
			kind: "not_signable",
		});
	});

	// The proof names the agent's key directory as its Signature-Agent member, so a client with
	// none is misconfigured: a malformed call, as every signed call is, with the signer's token.
	test("refuses a bound fetch without the agent's key directory", async ({ peer, client }) => {
		const c = client(peer, { signatureAgent: undefined });
		const err = await refusedBeforeSending(c.fetch(peer.urlFor("/x")), peer, "malformed");
		expect(refusalReason(err)).toBe("signature_agent_required");
	});

	// The protocol carries ONE agent identity: agent_identity_hash is the thumbprint of
	// the request-signing key and the delivery URL is bound to it, so a proof minted under
	// any other key presents an identity the URL was not issued to and the edge refuses
	// it. This drives a real fetch and reads the key the client actually presented.
	test("proves possession of the SIGNER's key, not a second one", async ({ peer, agent, client }) => {
		peer.answer(Answer.bytes("body", 200, { "content-type": "text/plain" }));

		await client(peer).fetch(peer.urlFor("/x"));

		const req = peer.only();
		const presented = req.header(AGENT_KEY_HEADER);
		const proof = new Headers(req.headers.map(([name, value]): [string, string] => [name, value]));
		expect(presented, "no proof header reached the edge").toBeDefined();
		expect(presented).toBe(Buffer.from(agent.keys.pub).toString("base64url"));

		// The proof is a Web Bot Auth signature: it names the agent's key directory URL,
		// carries a 64-byte nonce, and verifies for the agent the URL is bound to.
		expect(proof.get("signature-agent")).toBe(
			`sig1="${agent.directoryUrl}/.well-known/http-message-signatures-directory"`,
		);
		expect(nonceOf(proof.get("signature-input") ?? "")).toHaveLength(86);
		const verdict = await verifyAgentBinding({
			url: req.url,
			method: "GET",
			headers: proof,
			agentId: agent.keys.thumbprint,
		});
		expect(verdict).toMatchObject({
			ok: true,
			signatureAgent: agent.directoryUrl,
			keyDirectory: `${agent.directoryUrl}/.well-known/http-message-signatures-directory`,
		});
	});
});

describe("fetch refused before anything is sent", () => {
	// The missing key directory is the refusal, not the plaintext URL the same call names.
	test("refuses a missing key directory before it reads the URL", async ({ peer, client }) => {
		const c = client(peer, { signatureAgent: undefined });
		const err = await refusedBeforeSending(c.fetch(`http://${peer.host}/x`), peer, "malformed");
		expect(refusalReason(err)).toBe("signature_agent_required");
	});

	// A key its custody cannot sign with is no fault of the client's Signature-Agent: the proof
	// could not be produced, as Go answers it.
	test("a proof the custody cannot sign stays not_signable", async ({ peer, agent, client }) => {
		const c = client(peer, { signer: agent.decliningSigner });
		const err = await refusedBeforeSending(c.fetch(peer.urlFor("/x")), peer, "not_signable");
		expect(refusalReason(err)).toBe("");
	});

	// Not signable, with the token signature_lifetime, and nothing reaches the peer.
	test("a proof window over the limit stays not_signable", async ({ peer, client }) => {
		const created = 1_700_000_000;
		const c = client(peer, { proofWindow: () => [created, created + MAX_SIGNATURE_LIFETIME + 1] });
		const err = await refusedBeforeSending(c.fetch(peer.urlFor("/x")), peer, "not_signable");
		expect(refusalReason(err)).toBe("signature_lifetime");
	});
});
