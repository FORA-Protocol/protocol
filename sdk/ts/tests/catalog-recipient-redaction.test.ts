// A recipient the wire will not carry is refused locally, without echoing a credential.
//
// isBareDomain answers false for a value carrying userinfo — a verdict, not a parse
// error — so the value reaches the message and would be echoed whole unless the refusal
// redacts it. The routing check next door already redacts; this pins the catalog leg to
// the same rule, in the language the Go oracle is mirrored into.
//
// The other cases are the ones the ROUTING predicate would have waved through. Each is a
// usable host and none is a value `exchange` may hold, so vetting with the wider rule
// signed and sent a request the recipient could only refuse.
//
// Mirrors sdk/python/tests/test_catalog_recipient_redaction.py.
import { describe } from "vitest";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { callError, EXCHANGE_HOST, EXCHANGE_URL, EXCHANGE_WITH_PATH } from "./harness/client.ts";
import type { NewClient } from "./harness/clients.ts";
import type { Peer } from "./harness/peers.ts";
import { expect, test } from "./harness/test.ts";

const CREDENTIAL = "s3cr3t";
const WITH_USERINFO = `publisher:${CREDENTIAL}@${EXCHANGE_HOST}`;

function push(client: NewClient, peer: Peer, exchange: string): Promise<unknown> {
	return client(peer, { role: "catalog" }).pushResources({
		exchange,
		tenant_id: "t",
		entries: [{ domain: "publisher.test", path: "/x" }],
	});
}

describe("the catalog client's recipient check", () => {
	test("refuses a recipient carrying userinfo without repeating it", async ({ peer, client }) => {
		const err = await callError(push(client, peer, WITH_USERINFO));

		expect(err.kind).toBe("not_sent");
		// The whole rendered failure, not just its cause: a credential leaked into any
		// part of what a caller sees is the leak this test exists to catch.
		const text = `${String(err)} ${String(err.cause ?? "")}`;
		expect(text).not.toContain(CREDENTIAL);
		expect(text).toContain("[redacted]");
		expect(peer.requests).toEqual([]);
	});

	test.for([
		`_x.${EXCHANGE_HOST}`,
		`${EXCHANGE_HOST}.`,
		"[::1]:443",
		EXCHANGE_URL,
		EXCHANGE_WITH_PATH,
	])("refuses %s before signing", async (exchange, { peer, client }) => {
		const err = await callError(push(client, peer, exchange));
		expect(err.kind).toBe("not_sent");
		expect(String(err.cause)).toContain("is not a bare domain");
		expect(peer.requests).toEqual([]);
	});

	// The other half, or the check above would pass on a predicate that refuses all. A
	// port is part of a bare domain and a single-label host is one. Reaching the peer is
	// the assertion.
	test.for([EXCHANGE_HOST, `${EXCHANGE_HOST}:8443`, "edge"])("does not refuse %s", async (exchange, {
		peer,
		client,
	}) => {
		peer.answer(Answer.json({ ver: ProtocolVersion }));
		await push(client, peer, exchange);
		expect(peer.only().json().exchange).toBe(exchange);
	});
});
