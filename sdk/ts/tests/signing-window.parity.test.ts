// Signing-window parity: replay sdk/go/core/testdata/signing-window-vectors.json.
//
// Each row names a window kind, its TTL and a sequence of clock readings in unix
// milliseconds. Every reading is one request through createSigningTransport with the
// clock set to that reading, and the row records, per request, the created and expires
// the Go signing transport stamped; a row's outcome is "accepted" when every request is
// signed, or "refused:<token>" when each request refused and sent nothing (its expected
// entry is then empty). The window kinds map to clockWindow,
// monotonicWindow and, for "default", a transport given no window, which builds its own
// from Date.now with the default TTL; those rows move Date.now with fake timers.
import { describe } from "vitest";
import corpus from "../../go/core/testdata/signing-window-vectors.json";
import { createSigningTransport } from "../core/signing-transport.ts";
import { MAX_SIGNATURE_LIFETIME } from "../core/wba.ts";
import { clockWindow, monotonicWindow, type Window } from "../core/window.ts";
import { utf8Bytes } from "../src/base64url.ts";
import { ACCEPTED, rowRefusal } from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";

type Expectation = { created?: number; expires?: number };
type SigningWindowVector = {
	name: string;
	window: string;
	outcome: string;
	ttl_sec: number;
	clock_ms: number[];
	expected: Expectation[];
};

const VECTORS = corpus.vectors as SigningWindowVector[];
const PATH = "/fora.exchange.v1.ExchangeService/DiscoverResources";
const BODY = utf8Bytes('{"test":true}');

function windowFor(v: SigningWindowVector, nowSec: () => number): Window | undefined {
	switch (v.window) {
		case "clock":
			return clockWindow(nowSec, v.ttl_sec);
		case "monotonic":
			return monotonicWindow(nowSec, v.ttl_sec);
		case "default":
			expect(v.ttl_sec, "a default row records the default TTL").toBe(MAX_SIGNATURE_LIFETIME);
			return undefined;
	}
	throw new Error(`unknown window kind ${v.window}`);
}

describe("signing-window corpus", () => {
	test("records this SDK's MAX_SIGNATURE_LIFETIME", () => {
		expect(corpus.max_signature_lifetime_sec).toBe(MAX_SIGNATURE_LIFETIME);
	});

	test("is not empty", () => {
		expect(VECTORS.length).toBeGreaterThan(0);
	});

	for (const v of VECTORS) {
		test(v.name, async ({ peer, ownClient, clock, agent }) => {
			const reading = clock(0);
			reading.driveDate();
			const window = windowFor(v, () => reading.now() / 1000);
			const { privKey, keyid } = agent.signer;
			const signing = createSigningTransport(ownClient(peer).outbound, {
				privKey,
				keyid,
				signatureAgent: agent.directoryUrl,
				...(window !== undefined ? { window } : {}),
			});
			expect(v.expected).toHaveLength(v.clock_ms.length);
			for (const [i, ms] of v.clock_ms.entries()) {
				reading.set(ms);
				const want = v.expected[i] as Expectation;
				const before = peer.requests.length;
				const send = signing(peer.urlFor(PATH), { method: "POST", headers: {}, body: BODY });
				if (v.outcome !== ACCEPTED) {
					await expect(send, `request ${i} at ${ms} ms`).rejects.toBeRefused(rowRefusal(v.outcome));
					expect(peer.requests, `request ${i}: a refused signature was sent`).toHaveLength(before);
					continue;
				}
				await send;
				expect(peer.requests, `request ${i}: nothing was sent`).toHaveLength(before + 1);
				const input = peer.requests[before]?.header("signature-input") ?? "";
				const m = /;created=(\d+);expires=(\d+)/.exec(input);
				expect(m, input).not.toBeNull();
				expect([Number(m?.[1]), Number(m?.[2])], `request ${i} at ${ms} ms`).toEqual([want.created, want.expires]);
			}
		}, 30_000);
	}
});
