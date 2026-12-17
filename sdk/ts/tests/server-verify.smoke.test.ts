// sdk/ts server-verify (Hono) binding smoke.
//
// An edge worker is a SERVER/VERIFIER: it verifies inbound Ed25519 signed-URLs and
// Web Bot Auth delivery-proof agent-bindings and denies a refusal. It is the only
// TypeScript consumer this binding is shipped for. This smoke drives an
// inbound signed request through the opt-in sdk/ts server/verify binding (a thin
// Hono middleware over sdk/ts/core's verify seam) and asserts the verdict comes
// back through that same binding — the outermost surface Edge actually adopts.
//
// The binding composes the shipped L1 verify primitives (verifyAgentBinding /
// verifyEd25519SignedUrl); the core adds NO new crypto — so the crypto is already
// covered by the L1 parity suites. This smoke pins the BINDING WIRING: a genuinely
// signed inbound request passes; an unsigned/forged one is denied, and the guarded
// handler never runs on the negative path (fail-closed, mirroring the Go
// connectserver verify middleware). A refusal the agent can fix by signing again is
// answered 401 with Accept-Signature; any other refusal is 403.
//
import { describe } from "vitest";
import type { ReplayStore } from "../core/replay.ts";
import { type ForaVerifyOptions, foraVerify } from "../hono/middleware.ts";
import { POP_ACCEPT_SIGNATURE } from "../src/pop.ts";
import type { Agent } from "./harness/agent.ts";
import type { WireResponse } from "./harness/answers.ts";
import { memoryReplayStore } from "./harness/requests.ts";
import { expect, test } from "./harness/test.ts";

/** A Hono-style context around a request that carries no signature. */
function unsignedContext() {
	const naked = new Request("https://edge.example/fora.v1/resource", { method: "GET" });
	return { req: { raw: naked }, res: undefined as WireResponse | undefined };
}

/** The binding under test, and what says whether the guarded handler ran. */
function binding(replayStore: ReplayStore = memoryReplayStore()) {
	let reachedHandler = false;
	return {
		mw: foraVerify({ replayStore }),
		next: async () => {
			reachedHandler = true;
		},
		reached: () => reachedHandler,
	};
}

describe("sdk/ts Hono server-verify binding (Edge's real consumer)", () => {
	test("an inbound signed request verifies through the binding and reaches the guarded handler", async ({ agent }) => {
		const { keyPair: kp } = agent.keys;

		// The opt-in Hono middleware over sdk/ts/core: verifies the inbound RFC 9421
		// signature at the HTTP seam and, on success, passes control to next().
		const { mw, next, reached } = binding();

		// A minimal Hono-style context around a signed inbound Request. The binding
		// reads the request off the context and verifies it; wiring the exact signed
		// headers is the L1 sign side, exercised in the sign-request parity suite —
		// here we assert the seam accepts a genuinely-signed request.
		const signedReq = await signInboundRequest(kp, agent);
		const ctx = { req: { raw: signedReq }, res: undefined as WireResponse | undefined };

		await mw(ctx, next);
		expect(reached()).toBe(true);
	});

	test("an unsigned inbound request is denied and never reaches the guarded handler (fail-closed)", async () => {
		const { mw, next, reached } = binding();
		const ctx = unsignedContext();
		await mw(ctx, next);
		// Fail-closed: the guarded handler MUST NOT run, and the binding sets a deny
		// response.
		expect(reached()).toBe(false);
		expect(ctx.res?.status).toBe(403);
	});
});

describe("sdk/ts Hono server-verify binding — takes no key resolver", () => {
	// These two cases pin that the binding takes no key resolver: the delivery-proof path
	// is self-verifying via the presented key, so ForaVerifyOptions deliberately
	// has no resolver field (one existed once, was never read, and misled a
	// consumer assessment — these cases keep it from growing back unread).
	test("a signed request PASSES through foraVerify called without a resolver (resolver is dead code)", async ({
		agent,
	}) => {
		const { keyPair: kp } = agent.keys;

		const { mw, next, reached } = binding();

		const signedReq = await signInboundRequest(kp, agent);
		const ctx = { req: { raw: signedReq }, res: undefined as WireResponse | undefined };

		await mw(ctx, next);
		// The signed request must reach the handler regardless of whether a resolver
		// was supplied — the middleware derives agentId from the presented key and
		// reads no resolver option.
		expect(reached()).toBe(true);
	});

	test("an unsigned request is DENIED by foraVerify called without a resolver (fail-closed without resolver)", async () => {
		const { mw, next, reached } = binding();
		const ctx = unsignedContext();
		await mw(ctx, next);
		// Fail-closed semantics hold whether or not a resolver was supplied.
		expect(reached()).toBe(false);
		expect(ctx.res?.status).toBe(403);
	});
});

describe("sdk/ts Hono server-verify binding — Accept-Signature on a fixable refusal", () => {
	async function denied(agent: Agent, edit: (h: Headers) => void): Promise<WireResponse | undefined> {
		const signed = await signInboundRequest(agent.keys.keyPair, agent);
		const headers = new Headers(signed.headers);
		edit(headers);
		const ctx = {
			req: { raw: new Request(signed.url, { method: "GET", headers }) },
			res: undefined as WireResponse | undefined,
		};
		let reachedHandler = false;
		await foraVerify({ replayStore: memoryReplayStore() })(ctx, async () => {
			reachedHandler = true;
		});
		expect(reachedHandler).toBe(false);
		return ctx.res;
	}

	test("a presented key with no signature is answered 401 with Accept-Signature", async ({ agent }) => {
		const res = await denied(agent, (h) => {
			h.delete("signature-input");
			h.delete("signature");
		});
		expect(res?.status).toBe(401);
		expect(res?.headers.get("Accept-Signature")).toBe(POP_ACCEPT_SIGNATURE);
	});

	// A refused Signature-Agent member is answered with the same fixed text whatever its rule,
	// so the answer never says which rule refused it.
	for (const [name, value] of [
		["is the bare v1.0.8 value", (agent: Agent) => agent.directoryUrl],
		["member is not an https origin", () => 'sig1="http://agent.example"'],
		["member carries a parameter", (agent: Agent) => `sig1="${agent.directoryUrl}";type=directory`],
	] as const) {
		test(`a proof whose Signature-Agent ${name} is answered 401 with Accept-Signature and fixed text`, async ({
			agent,
		}) => {
			const res = await denied(agent, (h) => h.set("signature-agent", value(agent)));
			expect(res?.status).toBe(401);
			expect(res?.headers.get("Accept-Signature")).toBe(POP_ACCEPT_SIGNATURE);
			expect(await res?.text()).toBe("unauthorized");
		});
	}

	test("a forged signature is answered 403 with no Accept-Signature", async ({ agent }) => {
		const res = await denied(agent, (h) => h.set("signature", `sig1=:${"A".repeat(86)}==:`));
		expect(res?.status).toBe(403);
		expect(res?.headers.get("Accept-Signature")).toBeNull();
	});
});

// signInboundRequest produces a Web Bot Auth delivery-proof-signed inbound Request the
// binding must accept. Its body reuses the L1 sign path via sdk/ts/core's
// sign-over-Fetch-Request seam.
async function signInboundRequest(_kp: CryptoKeyPair, agent: Agent): Promise<Request> {
	const { signInbound } = await import("../core/sign.ts");
	return signInbound(_kp, "https://edge.example/fora.v1/resource", { signatureAgent: agent.directoryUrl });
}

describe("sdk/ts Hono server-verify binding — replay", () => {
	test("a proof it already accepted is refused 403, and the handler runs once", async ({ agent }) => {
		const { mw, next, reached } = binding();
		const signed = await signInboundRequest(agent.keys.keyPair, agent);
		const first = { req: { raw: signed }, res: undefined as WireResponse | undefined };
		await mw(first, next);
		expect(reached(), "the control: the first presentation of the proof is accepted").toBe(true);

		const again = {
			req: { raw: new Request(signed.url, { method: "GET", headers: signed.headers }) },
			res: undefined as WireResponse | undefined,
		};
		let handlerRanAgain = false;
		await mw(again, async () => {
			handlerRanAgain = true;
		});
		expect(handlerRanAgain).toBe(false);
		expect(again.res?.status).toBe(403);
	});

	test("the store is told to keep the nonce until the proof expires", async ({ agent, clock }) => {
		const store = memoryReplayStore();
		const wall = clock().wall();
		const mw = foraVerify({ replayStore: store, now: () => wall });
		const signed = await signInboundRequest(agent.keys.keyPair, agent);
		await mw({ req: { raw: signed }, res: undefined }, async () => undefined);

		const expires = Number(/;expires=(\d+)/.exec(signed.headers.get("signature-input") ?? "")?.[1]);
		expect(store.kept.size, "the proof was recorded once").toBe(1);
		// Under its keyid and its signature, NUL-separated: the nonce a request signature is recorded under.
		const keyid = /keyid="([^"]+)"/.exec(signed.headers.get("signature-input") ?? "")?.[1];
		const signature = /:([^:]+):/.exec(signed.headers.get("signature") ?? "")?.[1];
		expect([...store.kept.keys()]).toEqual([`${keyid}\u0000${signature}`]);
		// The TTL every face gives a nonce, counted from the clock: one second past expires. A proof is
		// refused from its expires on, so the extra second only keeps the nonce a little longer.
		expect([...store.kept.values()]).toEqual([expires - Math.floor(wall / 1000) + 1]);
	});

	test("a binding built with no store is refused at construction", () => {
		expect(() => foraVerify({} as ForaVerifyOptions)).toThrow(TypeError);
	});
});
