import { describe } from "vitest";
import { ForaCallError } from "../client/index.ts";
import {
	ExchangeNotPermitted,
	ManifestNotExchange,
	ManifestUnusable,
	type RegistrationRequirements,
} from "../resolvers/index.ts";
import { retrievalAuthFailureDetail } from "../src/errordetail.ts";
import { invalidHost } from "../src/host-ref.ts";
import { compileRegistrationSchema } from "../src/regschema.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { callError, EXCHANGE_URL, EXCHANGE_WITH_PATH, TERMS_DIGEST } from "./harness/client.ts";
import { expect, type Fixtures, test } from "./harness/test.ts";

/** The fixtures a client test builds its account client from. */
type Ctx = Pick<Fixtures, "peer" | "client">;

const SCHEMA = '{"type":"object","required":["legal_entity"],"properties":{"legal_entity":{"type":"string"}}}';

/** Fails two ways at once: a required member is absent, which is a whole-object
 * violation the wire reports with an EMPTY path, and a member that IS present breaks
 * its pattern, which is reported against its own pointer. One refusal carrying both is
 * what a consumer has to render, and the empty path is the half easiest to render
 * wrong. */
const BOTH_SHAPES_SCHEMA =
	'{"type":"object","required":["legal_entity"],' +
	'"properties":{"vat_id":{"type":"string","pattern":"^[A-Z]{2}[0-9]+$"}}}';

/** Drive a pre-check refusal against `schema`, so the tests below share one
 * arrangement and differ only in what they read off the failure. */
async function refusedByTheSchema(
	ctx: Ctx,
	schemaSource: string,
	payload: Record<string, unknown>,
): Promise<ForaCallError> {
	const { schema, verdict } = compileRegistrationSchema(schemaSource);
	expect(verdict).toBe("accepted");
	const { client, routed } = accountClient(ctx, REGISTERED, { termsDigest: undefined, schema, verdict });

	const err = await callError(
		client.register({
			exchange: ctx.peer.host,
			registration_data: payload,
		}),
	);

	expect(err.kind).toBe("malformed");
	expect(routed).toHaveLength(0);
	return err;
}

/** An Exchange's answer to a registration it accepted. */
const REGISTERED = { ver: ProtocolVersion, billing_ref: "acct-1" };

const publishesNothing: RegistrationRequirements = {
	termsDigest: undefined,
	schema: null,
	verdict: "not_published",
};

/** The client of the peer, answering `answer` with `status`, whose requirements read answers
 * `reqs`, or runs it when it is a function; and what the peer received. */
function accountClient(
	{ peer, client }: Ctx,
	answer: unknown,
	reqs: RegistrationRequirements | (() => Promise<never>) = publishesNothing,
	status = 200,
) {
	peer.answer(Answer.json(answer, status));
	const account = client(peer, {
		endpointResolver: { resolveEndpoint: async () => peer.url },
		registrationRequirements: {
			resolveRegistrationRequirements: async () => {
				if (typeof reqs === "function") return reqs();
				return reqs;
			},
		},
	});
	return { client: account, routed: peer.requests };
}

function registerWire() {
	test("addresses the RPC, stamps ver and keeps the caller's recipient", async ({ peer, client: build }) => {
		const { client, routed } = accountClient(
			{ peer, client: build },
			{ ver: ProtocolVersion, billing_ref: "acct-1", active: true },
		);
		const resp = await client.register({
			exchange: peer.host,
			registration_data: { legal_entity: "Thistlecomb" },
		});
		expect(resp.billing_ref).toBe("acct-1");
		const req = routed[0];
		expect(req?.path).toBe("/fora.v1.ExchangeService/Register");
		const body = req?.json() ?? {};
		expect(body.ver).toBe("1.0");
		expect(body.exchange).toBe(peer.host);
		// No idempotency key is minted: the message carries none.
		expect(body.idempotency_key).toBeUndefined();
	});

	test("echoes the freshly fetched terms digest", async ({ peer, client: build }) => {
		const { client, routed } = accountClient({ peer, client: build }, REGISTERED, {
			...publishesNothing,
			termsDigest: TERMS_DIGEST,
		});
		await client.register({
			exchange: peer.host,
		});
		expect(routed[0]?.json().terms_digest).toBe(TERMS_DIGEST);
	});

	test("leaves a caller-supplied digest alone", async ({ peer, client: build }) => {
		const mine = `sha256:${"cd".repeat(32)}`;
		// The reader would throw if it were consulted, which is how this asserts that a
		// caller managing its own requirements suppresses the read.
		const { client, routed } = accountClient({ peer, client: build }, REGISTERED, async () => {
			throw new Error("the requirements read must not happen");
		});
		await client.register({ exchange: peer.host, terms_digest: mine });
		expect(routed[0]?.json().terms_digest).toBe(mine);
	});

	test("refuses an out-of-bounds payload before signing", async ({ peer, client: build }) => {
		const tooMany: Record<string, unknown> = {};
		for (let i = 0; i <= 64; i++) tooMany[`m${i}`] = "v";
		const { client, routed } = accountClient({ peer, client: build }, {});
		await callError(client.register({ exchange: peer.host, registration_data: tooMany }));
		expect(routed).toHaveLength(0);
	});
}

function registerBounds() {
	// The member bound is defined over an OBJECT, and Object.keys on a string answers
	// its character indices. Reached through a cast, a 65-character string was refused
	// as having too many members — a bound it never reached and a count it does not
	// have — which sends whoever reads that verdict looking for members to remove. It
	// is still refused, by the schema check that owns the question of what shape the
	// field may hold.
	test("does not count a string payload's characters as members", async ({ peer, client: build }) => {
		const { client, routed } = accountClient({ peer, client: build }, {});
		const err = await callError(client.register({ exchange: peer.host, registration_data: "x".repeat(65) }));
		expect(err.message).not.toContain("too_many_members");
		expect(routed).toHaveLength(0);
	});

	test("refuses an unaddressed request before signing", async ({ peer, client: build }) => {
		const { client, routed } = accountClient({ peer, client: build }, {});
		for (const exchange of ["", EXCHANGE_URL, EXCHANGE_WITH_PATH]) {
			await callError(client.register({ exchange }));
		}
		expect(routed).toHaveLength(0);
	});

	// The pre-check working: a schema the SDK can use, and a payload that fails it.
	// Refused locally, before anything is signed, with the offending member named — the
	// point of reading the schema at all is that the caller learns this without a round
	// trip.
	test("pre-checks the published schema", async ({ peer, client: build }) => {
		const { schema, verdict } = compileRegistrationSchema(SCHEMA);
		expect(verdict).toBe("accepted");
		const withSchema: RegistrationRequirements = {
			termsDigest: undefined,
			schema,
			verdict,
		};
		const { client, routed } = accountClient({ peer, client: build }, REGISTERED, withSchema);

		const err = await callError(
			client.register({ exchange: peer.host, registration_data: { trading_name: "Thistlecomb" } }),
		);
		expect(err.kind).toBe("malformed");
		expect(err.message).toContain("legal_entity");
		expect(routed).toHaveLength(0);

		// The conforming payload goes through against the same schema.
		await client.register({
			exchange: peer.host,
			registration_data: { legal_entity: "Thistlecomb" },
		});
		expect(routed).toHaveLength(1);
	});
}

function registerSchema() {
	// What the pre-check computed is what the caller gets. An Exchange attaches this same
	// list, from this same validator, when it refuses the same payload — so a consumer that
	// renders one refusal renders both, and nothing has to parse the members back out of a
	// sentence.
	test("carries the field errors the pre-check found", async ({ peer, client }) => {
		const err = await refusedByTheSchema({ peer, client }, BOTH_SHAPES_SCHEMA, { vat_id: "de1" });

		expect(err.detail?.registration_failure?.reason).toBe("REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA");
		// The PATHS are what this asserts, never the constraint prose beside them: that text
		// comes from each language's validator library, and the contract calls it
		// non-authoritative for exactly that reason.
		const paths = (err.detail?.registration_failure?.field_errors ?? []).map((f) => f.path ?? "");
		expect(paths).toEqual(["", "/vat_id"]);
	});

	// An empty path addresses the whole object, which is how a missing required member is
	// reported. Rendering a bare ": ..." there would read as a member with no name.
	test("renders a whole-object violation with no member name", async ({ peer, client }) => {
		const err = await refusedByTheSchema({ peer, client }, BOTH_SHAPES_SCHEMA, { vat_id: "de1" });

		expect(err.message).not.toContain("publishes: : ");
		// The member that HAS a name still carries it, so the fix did not drop the separator
		// everywhere.
		expect(err.message).toContain("/vat_id: ");
	});

	// A schema the SDK REFUSES is skipped, never a veto. The contract is explicit that
	// refusing locally and declining to send would turn a rule about reading a third
	// party's document into a denial of service against the caller's own user, so the
	// Exchange's own enforcement stays the deciding check.
	test("does not let an unusable schema block the send", async ({ peer, client: build }) => {
		const { schema, verdict } = compileRegistrationSchema(
			'{"$schema":"https://json-schema.org/draft/2019-09/schema","type":"object"}',
		);
		expect(schema).toBeNull();
		expect(verdict).toBe("wrong_dialect");
		const { client, routed } = accountClient({ peer, client: build }, REGISTERED, {
			termsDigest: undefined,
			schema,
			verdict,
		});

		await client.register({
			exchange: peer.host,
			registration_data: { anything: "goes" },
		});
		expect(routed).toHaveLength(1);
	});
}

function registerRead() {
	// A failed READ is classified the way the routing tier classifies its own: a value
	// this deployment or the Exchange refused is FINAL, anything else is a transport
	// failure worth retrying. Without the split a caller retries a refusal forever.
	test("classifies a refused requirements read as final and a transport failure as retryable", async ({
		peer,
		client: build,
	}) => {
		for (const [thrown, kind] of [
			[new ExchangeNotPermitted("blocked"), "not_sent"],
			[new ManifestNotExchange(`host=${peer.host}`), "not_sent"],
			// The SDK's own reader never throws this one: it reads an off-spec member as
			// absent and treats an undecodable document as a transport failure. A stricter
			// INJECTED reader throws it, and the document arrives unusable again next time.
			[new ManifestUnusable('ver "2.0" has major 2, accept major 1'), "not_sent"],
			// Reachable only through an INJECTED reader with its own host rule — the verb's
			// own recipient check runs this one first. Retryable would be wrong: a value that
			// is not a host will not become one on a later attempt.
			[invalidHost(EXCHANGE_WITH_PATH, "not a bare domain"), "not_sent"],
			[new Error("connection reset"), "unreachable"],
		] as const) {
			const { client, routed } = accountClient({ peer, client: build }, {}, () => Promise.reject(thrown));
			const err = await callError(client.register({ exchange: peer.host }));
			expect(err.kind).toBe(kind);
			expect(routed).toHaveLength(0);
		}
	});
}

describe("register", () => {
	registerWire();
	registerBounds();
	registerSchema();
	registerRead();
});

describe("getAccountStatus", () => {
	test("addresses the RPC and reads an accountless answer as a normal one", async ({ peer, client: build }) => {
		const { client, routed } = accountClient(
			{ peer, client: build },
			{ ver: ProtocolVersion, billing_ref: "", active: false },
		);
		const resp = await client.getAccountStatus({ exchange: peer.host });
		expect(resp.billing_ref).toBe("");
		expect(resp.active).toBe(false);
		expect(routed[0]?.path).toBe("/fora.v1.ExchangeService/GetAccountStatus");
		expect(routed[0]?.json().ver).toBe("1.0");
	});

	test("refuses an unaddressed request before signing", async ({ peer, client: build }) => {
		const { client, routed } = accountClient({ peer, client: build }, {});
		await callError(client.getAccountStatus({ exchange: "" }));
		expect(routed).toHaveLength(0);
	});
});

describe("the peer's own sentence", () => {
	test("comes back as a value when the peer sent a typed reason", async ({ peer, client: build }) => {
		const { client } = accountClient(
			{ peer, client: build },
			{
				code: "failed_precondition",
				message: "envelope prose",
				details: [
					{
						type: "fora.v1.ErrorDetail",
						debug: {
							domain: "fora.v1.ExchangeService",
							message: "terms have moved",
							registrationFailure: { reason: "REGISTRATION_FAILURE_REASON_TERMS_DIGEST_STALE" },
						},
					},
				],
			},
			publishesNothing,
			412,
		);
		const err = await callError(client.register({ exchange: peer.host }));
		expect(err.peerMessage).toBe("terms have moved");
		// The token stays a token: prose never leaks into the field a caller branches on.
		expect(err.reason).not.toContain(" ");
	});

	// The content leg builds a typed detail LOCALLY, out of the edge's refusal token:
	// the token is the edge's, the sentence around it is this SDK's. So a detail is
	// present and the peer's message is still empty — the one case that separates
	// "fill it from the detail" from "fill it where the peer's own answer was decoded".
	test("stays empty for a detail this SDK synthesized", () => {
		const err = new ForaCallError({
			kind: "refused",
			op: "fetch content",
			status: 403,
			reason: "keyid_mismatch",
			detail: retrievalAuthFailureDetail(
				"fora.v1.Edge",
				"delivery refused: keyid_mismatch",
				"RETRIEVAL_AUTH_FAILURE_REASON_KEYID_MISMATCH",
			),
		});
		// The typed reason still reaches the caller — this is not about losing it.
		expect(err.detail).toBeDefined();
		expect(err.peerMessage).toBe("");
	});

	// The registration pre-check is the same rule with no peer involved at all: the
	// request never left the process, so there is no remote party whose words this field
	// could hold. A detail is present because the schema failures are worth carrying; the
	// sentence around them is ours.
	test("stays empty for a detail the registration pre-check synthesized", async ({ peer, client }) => {
		const err = await refusedByTheSchema({ peer, client }, SCHEMA, { trading_name: "Thistlecomb" });

		expect(err.detail).toBeDefined();
		expect(err.peerMessage).toBe("");
	});

	test("is empty when the answer carried no typed reason", async ({ peer, client: build }) => {
		const { client } = accountClient(
			{ peer, client: build },
			{ code: "unavailable", message: "draining" },
			publishesNothing,
			503,
		);
		const err = await callError(client.getAccountStatus({ exchange: peer.host }));
		expect(err.peerMessage).toBe("");
		// The transport's own account is not lost, only kept out of the field that
		// claims to hold the peer's words.
		expect(err.message).toContain("draining");
	});
});
