// The pre-signing hook: ClientOptions.beforeSign.
//
// A caller that needs to send a request the SDK would not build on its own (a harness
// probing how a server refuses a malformed message) gets ONE supported seam: a function
// that receives the stamped, validated request as a Fetch API Request just before it is
// signed, and returns the request to sign instead. The SDK still signs exactly the bytes
// it sends and decodes the reply with its own decoder.
//
// Every case drives the real client against a peer that
// verifies the RFC 9421 signature with the SDK's own server-side verifier — which is what
// proves the signature covers the PATCHED bytes. The refusals are local and nothing is
// sent for any of them.

import { describe } from "vitest";
import vectorsFile from "../../go/connect/testdata/connect-error-vectors.json";
import type { ClientOptions } from "../client/index.ts";
import { reason } from "../src/errordetail.ts";
import { Answer } from "./harness/answers.ts";
import { callError, EXCHANGE_HOST, samplePush, VERB_ANSWER } from "./harness/client.ts";
import { namedCases } from "./harness/corpus.ts";
import { expect, type Fixtures, test } from "./harness/test.ts";

const PUSH_PATH = "/fora.v1.CatalogService/PushResources";

const [{ row: CATALOG_REJECTION }] = namedCases(
	"connect-error",
	(vectorsFile as { vectors: { name: string; http_status: number; envelope: unknown }[] }).vectors,
	["catalog_rejection"],
);

/** The catalog client of `peer`, which verifies each request against the agent's key and
 * answers with `answer`. */
function fixture({ peer, agent, client }: Pick<Fixtures, "peer" | "agent" | "client">, answer?: Answer) {
	agent.verifiedOn(peer);
	peer.answer(answer ?? Answer.json(VERB_ANSWER));
	return (opts: ClientOptions = {}) => client(peer, { role: "catalog", ...opts });
}

/** A beforeSign hook that sets the header `name` on a copy of the request's headers and returns
 * what `rebuild` makes of the request and those headers. */
function withHeader(name: string, value: string, rebuild: (req: Request, headers: Headers) => Request) {
	return (req: Request) => {
		const headers = new Headers(req.headers);
		headers.set(name, value);
		return rebuild(req, headers);
	};
}

/** A request like `req` with its body replaced, headers carried over verbatim. */
async function withBody(req: Request, body: string): Promise<Request> {
	return new Request(req.url, { method: req.method, headers: req.headers, body });
}

function refusesLocally() {
	const cases: [string, ClientOptions["beforeSign"]][] = [
		[
			"a hook that throws",
			() => {
				throw new Error("boom");
			},
		],
		["a hook that returns something else", () => ({}) as Request],
		["a hook that changes the method", (req) => new Request(req.url, { method: "PUT", headers: req.headers })],
		[
			"a hook that changes the URL",
			async (req) => new Request("https://elsewhere.test/x", { method: "POST", body: await req.text() }),
		],
	];
	for (const name of ["Signature", "signature-input", "Content-Digest", "Signature-Agent", "AUTHORIZATION"]) {
		cases.push([
			`a hook that sets ${name}`,
			async (req) => {
				const headers = new Headers(req.headers);
				headers.set(name, "forged");
				return new Request(req.url, { method: "POST", headers, body: await req.text() });
			},
		]);
	}
	for (const [label, hook] of cases) {
		test(label, async ({ peer, agent, client: build }) => {
			const client = fixture({ peer, agent, client: build });
			const failure = await callError(client(hook && { beforeSign: hook }).pushResources(samplePush()));
			expect(failure.kind).toBe("malformed");
			expect(failure.code).toBeUndefined();
			expect(peer.requests).toHaveLength(0);
		});
	}
}

describe("beforeSign", () => {
	test("is handed the stamped request, before it is signed", async ({ peer, agent, client: build }) => {
		const client = fixture({ peer, agent, client: build });
		let seen: Request | undefined;
		await client({
			beforeSign: (req) => {
				seen = req;
				return req;
			},
		}).pushResources(samplePush());
		expect(seen?.method).toBe("POST");
		expect(seen?.url).toBe(peer.urlFor(PUSH_PATH));
		expect(seen?.headers.get("signature")).toBeNull();
		expect(peer.only().json().ver).toBe("1.0");
		expect(peer.only().verdict?.valid).toBe(true);
	});

	test("signs the patched bytes, and a malformed patch comes back as the typed refusal", async ({
		peer,
		agent,
		client: build,
	}) => {
		const client = fixture(
			{ peer, agent, client: build },
			Answer.json(CATALOG_REJECTION.envelope, CATALOG_REJECTION.http_status),
		);
		// A valid push, made malformed after validation: the recipient is removed, which the
		// client itself would have refused to send.
		const failure = await callError(
			client({
				beforeSign: async (req) => {
					const body = JSON.parse(await req.text()) as Record<string, unknown>;
					delete body.exchange;
					return withBody(req, JSON.stringify(body));
				},
			}).pushResources(samplePush()),
		);
		const received = peer.only();
		expect(received.verdict?.valid, "the signature does not cover the patched body").toBe(true);
		expect(received.json()).not.toHaveProperty("exchange");
		expect(failure.kind).toBe("refused");
		expect(failure.code).toBe("invalid_argument");
		expect(failure.status).toBe(400);
		expect(failure.detail).toBeDefined();
		expect(reason(failure.detail as NonNullable<typeof failure.detail>)).toEqual({
			field: "catalog_rejection",
			value: "CATALOG_REJECTION_REASON_MALFORMED_ENTRY",
		});
	});
});

describe("beforeSign (part 2)", () => {
	test("drops host and content-length from the returned request", async ({ peer, agent, client: build }) => {
		const client = fixture({ peer, agent, client: build });
		await client({
			beforeSign: withHeader("content-length", "3", (req, headers) => {
				return new Request(req.url, { method: "POST", headers, body: JSON.stringify({ exchange: EXCHANGE_HOST }) });
			}),
		}).pushResources(samplePush());
		// The wire carries its own host and content-length: the hook's "3" is not among them.
		const received = peer.only();
		expect(received.headerAll("content-length")).toEqual([String(received.body.length)]);
		expect(received.headerAll("host")).toEqual([peer.host]);
		expect(received.verdict?.valid).toBe(true);
	});

	test("keeps a header the hook adds, outside the signature", async ({ peer, agent, client: build }) => {
		const client = fixture({ peer, agent, client: build });
		await client({
			beforeSign: withHeader("x-probe", "1", (req, headers) => {
				return new Request(req.url, { method: "POST", headers, body: req.body, duplex: "half" } as RequestInit);
			}),
		}).pushResources(samplePush());
		expect(peer.only().header("x-probe")).toBe("1");
		expect(peer.only().verdict?.valid).toBe(true);
	});
});

describe("refuses locally, with nothing sent", refusesLocally);

describe("beforeSign (part 4)", () => {
	test("runs without a signer, and the patched body is what goes out", async ({ peer, client }) => {
		peer.answer(Answer.json({}));
		await client(peer, {
			role: "catalog",
			signer: undefined,
			beforeSign: (req: Request) => withBody(req, '{"patched":true}'),
		}).pushResources(samplePush());
		expect(peer.requests.map((req) => req.text())).toEqual(['{"patched":true}']);
	});
});
