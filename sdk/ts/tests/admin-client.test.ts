// The operator client: createAdminClient covers every fora.admin.v1.AdminService RPC and
// the two domain-verification RPCs of ExchangeService.
//
// The RPC list is read from the proto files rather than written here, so an RPC added to
// AdminService fails this suite until the client has a verb for it. Each verb is driven
// through the injected send against a peer that verifies the signature.
import { readFileSync } from "node:fs";
import { describe } from "vitest";
import type { AdminClient } from "../client/index.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { callError, EXCHANGE_HOST, EXCHANGE_URL } from "./harness/client.ts";
import { REPO_ROOT } from "./harness/paths.ts";
import { expect, type Fixtures, test } from "./harness/test.ts";

const PROTO = `${REPO_ROOT}proto/`;

/** The RPC names a service declares in a proto file. */
function rpcsOf(file: string, service: string): string[] {
	const text = readFileSync(`${PROTO}${file}`, "utf8");
	const start = text.indexOf(`service ${service} {`);
	if (start < 0) throw new Error(`${service} not found in ${file}`);
	const body = text.slice(start, text.indexOf("\n}", start));
	return [...body.matchAll(/^\s*rpc (\w+)\(/gm)].map((m) => m[1] as string);
}

const ADMIN_RPCS = rpcsOf("fora/admin/v1/admin.proto", "AdminService");
const DOMAIN_RPCS = rpcsOf("fora/v1/fora.proto", "ExchangeService").filter((n) => n.endsWith("DomainVerification"));

const verbOf = (rpc: string) => `${rpc[0]?.toLowerCase()}${rpc.slice(1)}` as keyof AdminClient;

/** A valid request and a valid answer per RPC. */
const CALLS: Record<string, { request: Record<string, unknown>; answer: Record<string, unknown> }> = {
	SetTenantFeeRate: {
		request: { rate: { tenant_id: "t-1", fee_rate_bps: 250 } },
		answer: { ver: ProtocolVersion, rate: { tenant_id: "t-1", fee_rate_bps: 250 } },
	},
	SetReportingPolicy: {
		request: { policy: { tenant_id: "t-1", required_fields: ["tokens"], window_seconds: 3600 } },
		answer: { ver: ProtocolVersion, policy: { tenant_id: "t-1", required_fields: ["tokens"], window_seconds: 3600 } },
	},
	RequestDomainVerification: {
		request: { exchange: EXCHANGE_HOST, domain: "publisher.test" },
		answer: {
			ver: ProtocolVersion,
			token: "tok",
			verification_url: "https://publisher.test/.well-known/fora-verify/tok",
		},
	},
	ConfirmDomainVerification: {
		request: { exchange: EXCHANGE_HOST, domain: "publisher.test", token: "tok" },
		answer: { ver: ProtocolVersion, key_id: "k-1" },
	},
};

/** The operator client of `peer`, which verifies each request against the agent's key and
 * answers it with its RPC's answer. */
function fixture({ peer, agent, client }: Pick<Fixtures, "peer" | "agent" | "client">) {
	agent.verifiedOn(peer);
	peer.answer((req) => Answer.json(CALLS[req.path.slice(req.path.lastIndexOf("/") + 1)]?.answer ?? {}));
	return client(peer, { role: "admin" });
}

/** Drives the verb of `rpc` with its fixture request, and checks what the peer received. */
async function driveRpc(ctx: Pick<Fixtures, "peer" | "agent" | "client">, service: string, rpc: string) {
	const call = CALLS[rpc];
	if (call === undefined) throw new Error(`no fixture for ${rpc}: add one when the RPC is added`);
	const admin = fixture(ctx);
	const verb = admin[verbOf(rpc)];
	expect(typeof verb, `AdminClient has no ${verbOf(rpc)}`).toBe("function");
	const answer = await (verb as (r: unknown) => Promise<unknown>)(call.request);
	const received = ctx.peer.only();
	expect(received.path).toBe(`/${service}/${rpc}`);
	expect(received.verdict?.valid).toBe(true);
	expect(received.json()).toEqual({ ver: ProtocolVersion, ...call.request });
	expect(answer).toMatchObject(call.answer);
}

describe("AdminClient", () => {
	test("the proto declares the RPCs this suite covers", () => {
		expect(ADMIN_RPCS.length).toBeGreaterThan(0);
		expect(DOMAIN_RPCS).toEqual(["RequestDomainVerification", "ConfirmDomainVerification"]);
	});

	for (const [service, rpcs] of [
		["fora.admin.v1.AdminService", ADMIN_RPCS],
		["fora.v1.ExchangeService", DOMAIN_RPCS],
	] as const) {
		for (const rpc of rpcs) {
			test(`${service}/${rpc}`, ({ peer, agent, client }) => driveRpc({ peer, agent, client }, service, rpc));
		}
	}

	test("surfaces the Exchange's refusal as a typed failure", async ({ peer, client }) => {
		const refusal = {
			code: "failed_precondition",
			message: "challenge not found",
			details: [
				{
					type: "fora.v1.ErrorDetail",
					debug: {
						domain: "fora.v1.ExchangeService",
						domainVerificationFailure: { reason: "DOMAIN_VERIFICATION_FAILURE_REASON_CHALLENGE_NOT_FOUND" },
					},
				},
			],
		};
		peer.answer(Answer.json(refusal, 412));
		const f = await callError(
			client(peer, { role: "admin" }).confirmDomainVerification(CALLS.ConfirmDomainVerification?.request ?? {}),
		);
		expect(f.kind).toBe("refused");
		expect(f.code).toBe("failed_precondition");
		expect(f.detail?.domain_verification_failure?.reason).toBe(
			"DOMAIN_VERIFICATION_FAILURE_REASON_CHALLENGE_NOT_FOUND",
		);
	});
});

// The client refuses these before signing and attaches no reason token to them, so each
// test names the check that refused by its message.
describe("AdminClient local refusals", () => {
	test("refuses a domain-verification request that names no recipient", async ({ peer, agent, client }) => {
		const admin = fixture({ peer, agent, client });
		for (const call of [
			() => admin.requestDomainVerification({ domain: "publisher.test" }),
			() => admin.confirmDomainVerification({ domain: "p", token: "t" }),
		]) {
			const err = await callError(call());
			expect(err.kind).toBe("not_sent");
			expect(String(err.cause)).toContain("request names no recipient");
		}
		expect(peer.requests).toHaveLength(0);
	});

	test("refuses a domain-verification request whose exchange is not a bare domain", async ({ peer, agent, client }) => {
		const admin = fixture({ peer, agent, client });
		for (const call of [
			() => admin.requestDomainVerification({ exchange: EXCHANGE_URL, domain: "publisher.test" }),
			() => admin.confirmDomainVerification({ exchange: EXCHANGE_URL, domain: "p", token: "t" }),
		]) {
			const err = await callError(call());
			expect(err.kind).toBe("not_sent");
			expect(String(err.cause)).toContain("is not a bare domain");
		}
		expect(peer.requests).toHaveLength(0);
	});

	test("refuses a request its generated schema rejects, before signing it", async ({ peer, agent, client }) => {
		const admin = fixture({ peer, agent, client });
		const f = await callError(admin.setTenantFeeRate({ rate: { tenant_id: "t-1", fee_rate_bps: 10000 } }));
		expect(f.kind).toBe("malformed");
		expect(String(f.cause)).toContain("failed its generated schema");
		expect(peer.requests).toHaveLength(0);
	});
});
