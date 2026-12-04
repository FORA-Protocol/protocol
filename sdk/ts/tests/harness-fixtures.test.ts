// The fixtures of tests/harness/test.ts, each shown to do what its name says.

import { gzipSync } from "node:zlib";
import { createWellKnownEndpointResolver, DirectoryUnavailable } from "../resolvers/index.ts";
import { OFFER_SIGNATURE_ALGORITHM } from "../src/offer-sign.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer, incompressible } from "./harness/answers.ts";
import { strictVerifier, surfacedBy } from "./harness/client.ts";
import { CLOCK_START } from "./harness/clocks.ts";
import { captureWarnings } from "./harness/logs.ts";
import { manifest } from "./harness/origin.ts";
import { Blocked } from "./harness/peers.ts";
import { expect, test } from "./harness/test.ts";

const DISCOVER_PATH = "/fora.v1.ExchangeService/DiscoverResources";

test("a peer answers the SDK client's request and records it", async ({ peer, client }) => {
	peer.route(DISCOVER_PATH, Answer.json({ ver: ProtocolVersion, exchange: peer.host }, 200));

	await client(peer).discover({ exchange: peer.host });

	const request = peer.only();
	expect(request.method).toBe("POST");
	expect(request.path).toBe(DISCOVER_PATH);
	expect(request.json().exchange).toBe(peer.host);
	expect(peer.connections).toBeGreaterThan(0);
	expect(peer.handshakes).toBeGreaterThan(0);
});

test("a peer with no route answers 404, which the client reports as unimplemented", async ({ peer, client }) => {
	const refusal = client(peer).discover({ exchange: peer.host });

	await expect(refusal).rejects.toBeRefused("unimplemented");
	expect(peer.requests).toHaveLength(1);
});

test("a route answers its path and the answer answers the rest", async ({ peer, client }) => {
	peer.answer(Answer.json({ code: "internal", message: "no" }, 500));
	peer.route(DISCOVER_PATH, Answer.json({ ver: ProtocolVersion, exchange: peer.host }));

	await client(peer).discover({ exchange: peer.host });

	expect(peer.only().path).toBe(DISCOVER_PATH);
});

test("keys(name) is one key per name and differs between names", async ({ keys }) => {
	const [a1, a2, b] = [await keys("a"), await keys("a"), await keys("b")];

	expect(a1.thumbprint).toBe(a2.thumbprint);
	expect(a1.thumbprint).not.toBe(b.thumbprint);
	expect((await keys.fromSeed("00".repeat(32))).thumbprint).not.toBe(a1.thumbprint);
});

test("a clock reads its instant until it is advanced", ({ clock }) => {
	const c = clock("2026-05-01T12:00:00Z");

	expect(c.now()).toBe(Date.UTC(2026, 4, 1, 12));
	c.advance(5_000);
	expect(c.now()).toBe(Date.UTC(2026, 4, 1, 12) + 5_000);
	expect(c.unix()).toBe(Date.UTC(2026, 4, 1, 12) / 1000 + 5);
});

test("toBeRefused compares the reason token", async ({ peer, client }) => {
	peer.answer(Answer.json({ code: "unauthenticated", message: "signature" }, 401));
	const refusal = client(peer).discover({ exchange: peer.host });

	await expect(refusal).rejects.toBeRefused("unauthenticated");
	await expect(refusal).rejects.not.toBeRefused("not_found");
});

test("a verifying peer verifies at the instant of the clock it is given", async ({ peer, agent, client, clock }) => {
	peer.answer(Answer.json({ ver: ProtocolVersion, exchange: peer.host }));
	agent.verifiedOn(peer);
	await client(peer).discover({ exchange: peer.host });
	expect(peer.requests[0]?.verdict?.valid, "verified at the wall clock").toBe(true);

	agent.verifiedOn(peer, clock("2099-01-01T00:00:00Z").unix);
	await client(peer).discover({ exchange: peer.host });
	expect(peer.requests[1]?.verdict).toMatchObject({ valid: false, reason: "signature" });
});

test("incompressible bytes are the same on every call, and gzip does not shrink them", () => {
	const bytes = incompressible(1 << 20);

	expect(bytes).toHaveLength(1 << 20);
	expect(incompressible(1 << 20)).toEqual(bytes);
	expect(gzipSync(bytes).length).toBeGreaterThan(bytes.length * 0.99);
	expect(incompressible(16)).not.toEqual(new Uint8Array(16));
});

test("captureWarnings returns what the body warned, and console.warn is the real one after", () => {
	const real = console.warn;

	const { value, warnings } = captureWarnings(() => {
		console.warn("max_scan", 10);
		console.warn("second");
		return 7;
	});

	expect(value).toBe(7);
	expect(warnings).toEqual(["max_scan 10", "second"]);
	expect(console.warn).toBe(real);
	expect(captureWarnings(() => undefined).warnings).toEqual([]);
	expect(() =>
		captureWarnings(() => {
			throw new Error("body failed");
		}),
	).toThrow("body failed");
	expect(console.warn).toBe(real);
});

test("blocked counts a connection that reaches it", async ({ onTestFinished }) => {
	const target = await Blocked.start();
	onTestFinished(() => target.close());
	expect(target.connections, "no one has dialled the target yet").toBe(0);

	await target.dial();

	expect(target.connections).toBe(1);
});

test.fails("the blocked fixture fails its test when a connection arrived", async ({ blocked }) => {
	await blocked.dial();
});

test("ownClient dials its peer for any host and trusts the peer's CA", async ({ peer, ownClient }) => {
	peer.answer(Answer.json({ ok: true }));
	const own = ownClient(peer);
	expect(peer.requests, "nothing was sent yet").toHaveLength(0);

	const fetched = await own.fetch("https://elsewhere.example/a/path?x=1");
	const sent = await own.outbound(peer.urlFor("/outbound"), { method: "POST", headers: {} });

	expect(fetched.status).toBe(200);
	expect(sent.status).toBe(200);
	expect(peer.requests.map((r) => r.target)).toEqual(["/a/path?x=1", "/outbound"]);
	expect(peer.handshakes, "the dial was TLS, verified against the test CA").toBeGreaterThan(0);
});

test("an origin serves the well-known manifest the SDK reads", async ({ origin }) => {
	const endpoint = `${origin.url}/rpc`;
	const resolver = createWellKnownEndpointResolver({ ca: origin.trust });
	await expect(resolver.resolveEndpoint(origin.host)).rejects.toBeInstanceOf(DirectoryUnavailable);
	expect(origin.requests, "the read reached the origin, which had nothing to serve").toHaveLength(1);

	origin.manifest(manifest(endpoint));

	expect(await createWellKnownEndpointResolver({ ca: origin.trust }).resolveEndpoint(origin.host)).toBe(endpoint);
	expect(origin.requests).toHaveLength(2);
});

test("Answer.stall sends its first bytes and then holds the connection open", async ({ peer, ownClient }) => {
	peer.answer(Answer.stall("first"));
	const abort = new AbortController();
	const response = await ownClient(peer).fetch(peer.url, { signal: abort.signal });
	const reader = response.body?.getReader();
	expect(reader, "the answer carries a streamed body").toBeDefined();

	const first = await reader?.read();
	expect(new TextDecoder().decode(first?.value)).toBe("first");
	const next = reader?.read();
	const settled = await Promise.race([next, Promise.resolve("held")]);
	abort.abort();

	expect(settled, "the connection was not ended after the first bytes").toBe("held");
	await expect(next).rejects.toThrow();
});

test("Answer.reset drops the connection after the request arrived", async ({ peer, ownClient }) => {
	peer.answer(Answer.reset());

	await expect(ownClient(peer).fetch(peer.url)).rejects.toThrow();

	expect(peer.requests, "the peer received the request it then dropped").toHaveLength(1);
});

test("driveDate makes Date read the clock and follow it", ({ clock }) => {
	const c = clock("2026-05-01T12:00:00Z");
	expect(c.wall(), "the real clock is not at the fixture instant").not.toBe(c.now());

	c.driveDate();

	expect(c.wall()).toBe(CLOCK_START);
	c.advance(5_000);
	expect(c.wall()).toBe(CLOCK_START + 5_000);
});

test("the real clock is back in the test after one that drove Date", ({ clock }) => {
	expect(clock().wall()).toBeGreaterThan(CLOCK_START + 5_000);
});

test("an Exchange's offer is signed under its key and under no other", async ({ exchange, keys }) => {
	const issued = await exchange.offer("offer-7");

	expect(issued.publicKey).toEqual((await keys("exchange")).pub);
	expect(issued.offer).toMatchObject({
		offer_id: "offer-7",
		exchange: exchange.host,
		signature_algorithm: OFFER_SIGNATURE_ALGORITHM,
	});
	expect(await surfacedBy(strictVerifier(issued.publicKey), issued.offer), "the right key verifies it").toBeDefined();
	await expect(surfacedBy(strictVerifier((await keys("other")).pub), issued.offer)).rejects.toThrow("did not verify");
});
