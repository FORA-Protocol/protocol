// Client-request parity (TypeScript side) — replay of the shared Go-oracle corpus.
//
// Mirrors the sdk/python sibling test_client_request_parity.py and the Go leg
// sdk/go/connect/client_request_corpus_test.go.
//
// "The same verbs, with the same names" is the whole claim the three clients make to each
// other, and neither half of it is visible from the exported surface the parity map
// compares. A client can export `reportUsage` and address the wrong RPC — a Connect unary
// path is `/<fully-qualified service>/<method>`, so a different method name reaches a
// different endpoint, or none. And it can overwrite an idempotency key the caller
// supplied, which turns each of their retries into a second report; the key identifies
// the ACTION, not the attempt.
//
// The body's BYTES are deliberately not pinned. Go serializes through protojson and this
// client builds the object directly, so the same message legitimately renders
// differently. What the corpus records is the envelope PROJECTION, which is the part that
// is a decision rather than an encoding.
import { describe } from "vitest";
import vectorsFile from "../../go/connect/testdata/client-request-vectors.json";
import type { BrokerClient, CatalogClient, Client } from "../client/index.ts";
import { validateIdempotencyKey } from "../src/idempotency.ts";
import { Answer } from "./harness/answers.ts";
import { EXCHANGE_HOST, samplePush, VERB_ANSWER } from "./harness/client.ts";
import type { Exchange } from "./harness/exchange.ts";
import type { Request } from "./harness/peers.ts";
import { ACCEPTED } from "./harness/corpus.ts";
import { expect, type Fixtures, test } from "./harness/test.ts";

type ClientRequestVector = {
	outcome: string;
	name: string;
	verb: string;
	path: string;
	ver: string;
	idempotency_key: string;
	key_minted: boolean;
	requester_id: string;
};
const vectors = (vectorsFile as { vectors: ClientRequestVector[] }).vectors;

/** The one key the corpus records verbatim; a minted key is fresh per call. */
const PINNED = "idem-pinned-1";

/** The agent verbs: true when `name` is one of them and it ran. */
async function callAgent(exchange: Exchange, client: Client, name: string): Promise<boolean> {
	const ISSUER = exchange.host;
	if (name.startsWith("discover")) {
		const query: Record<string, unknown> = { exchange: EXCHANGE_HOST };
		if (name === "discover_caller_ver_wins") query.ver = "9.9";
		await client.discover(query);
	} else if (name.startsWith("report_usage")) {
		const report: Record<string, unknown> = { exchange: ISSUER, transaction_id: "t-1" };
		if (name === "report_usage_caller_key_wins") report.idempotency_key = PINNED;
		await client.reportUsage(report);
	} else if (name.startsWith("dispute")) {
		const dispute = { exchange: ISSUER, transaction_id: "t-1", report_id: "r-1" };
		await client.dispute({ ...dispute, reason: "DISPUTE_REASON_DELIVERY_FAILED" }, { idempotencyKey: PINNED });
	} else if (name.startsWith("execute")) {
		await client.execute((await exchange.offer("offer-good")).verified, { idempotencyKey: PINNED });
	} else if (name.startsWith("register")) {
		const req: Record<string, unknown> = { exchange: ISSUER };
		if (name === "register_caller_ver_wins") req.ver = "9.9";
		await client.register(req);
	} else if (name === "get_account_status") {
		await client.getAccountStatus({ exchange: ISSUER });
	} else {
		return false;
	}
	return true;
}

/** The Broker verbs: true when `name` is one of them and it ran. */
async function callBroker(exchange: Exchange, broker: BrokerClient, name: string): Promise<boolean> {
	if (name === "resolve") {
		await broker.resolve({});
	} else if (name.startsWith("broker_execute")) {
		await broker.execute([(await exchange.offer("offer-good")).verified], { idempotencyKey: PINNED });
	} else {
		return false;
	}
	return true;
}

/** The catalog verbs: true when `name` is one of them and it ran. */
async function callCatalog(catalog: CatalogClient, name: string): Promise<boolean> {
	if (name.startsWith("push_resources")) {
		const push = samplePush();
		if (name === "push_resources_caller_ver_wins") push.ver = "9.9";
		await catalog.pushResources(push);
	} else if (name === "remove_resources") {
		await catalog.removeResources({ exchange: EXCHANGE_HOST, tenant_id: "tenant-1", paths: ["/x"] });
	} else if (name === "refresh_catalog") {
		await catalog.refreshCatalog({ exchange: EXCHANGE_HOST, tenant_id: "tenant-1" });
	} else {
		return false;
	}
	return true;
}

/** Run the verb a vector names against `exchange` and return what went on the wire. */
async function call(exchange: Exchange, build: Fixtures["client"], name: string): Promise<Request> {
	exchange.answer(Answer.json({ ...VERB_ANSWER, exchange: exchange.host }));
	const options = {
		// Register reads an Exchange's published requirements before it signs. What
		// this corpus records is the path and the envelope, so the read is stubbed to
		// an Exchange that publishes neither a digest nor a schema — the ordinary
		// pass-through case. Inert for every other verb.
		registrationRequirements: {
			resolveRegistrationRequirements: async () => ({
				termsDigest: undefined,
				schema: null,
				verdict: "not_published" as const,
			}),
		},
		endpointResolver: { resolveEndpoint: async () => exchange.url },
	};
	const ran =
		(await callAgent(exchange, build(exchange, options), name)) ||
		(await callBroker(exchange, build(exchange, { ...options, role: "broker" }), name)) ||
		(await callCatalog(build(exchange, { ...options, role: "catalog" }), name));
	if (!ran) throw new Error(`no TypeScript driver for vector ${name}`);
	const first = exchange.requests[0];
	if (first === undefined) throw new Error(`${name} sent nothing`);
	return first;
}

describe("sdk/ts addresses the same RPCs and stamps the same envelope as the oracle", () => {
	test("client-request vector set is non-empty", () => {
		expect(vectors.length).toBeGreaterThan(0);
	});

	for (const v of vectors) {
		test(`${v.verb}: ${v.name}`, async ({ exchange, client }) => {
			const request = await call(exchange, client, v.name);
			const body = request.json();
			expect(v.outcome).toBe(ACCEPTED);

			// A different method name reaches a different RPC, or none.
			expect(request.path).toBe(v.path);
			expect(body.ver).toBe(v.ver);
			expect((body.requester as { id?: string })?.id ?? "").toBe(v.requester_id);

			const key = (body.idempotency_key as string) ?? "";
			if (v.key_minted) {
				// A minted key's VALUE is fresh per call and so is not recorded; what the
				// corpus pins is that one was minted, and it must be a key the protocol
				// accepts.
				expect(key).not.toBe("");
				expect(() => validateIdempotencyKey(key)).not.toThrow();
				return;
			}
			expect(key).toBe(v.idempotency_key);
		});
	}
});
