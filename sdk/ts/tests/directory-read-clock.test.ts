// The offer-key cache's clock.
//
// The offer-key cache selects keys at its own clock, which it reads before it dials.
import { describe } from "vitest";
import { createCachedOfferKeyResolver } from "../resolvers/index.ts";
import type { KeyPair } from "./harness/keys.ts";
import { HOUR_MS, iso, type Origin, wbaDirectory, wbaJwk } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

const IN_WINDOW_MS = 1_000_000_030 * 1000;

// serve makes the origin answer the directory path with one key, valid around IN_WINDOW_MS.
async function serve(origin: Origin, keys: (name: string) => Promise<KeyPair>): Promise<KeyPair> {
	const key = await keys("k");
	origin.directory(
		wbaDirectory([key], undefined, (x) => wbaJwk(x, iso(IN_WINDOW_MS - HOUR_MS), iso(IN_WINDOW_MS + HOUR_MS))),
	);
	return key;
}

describe("createCachedOfferKeyResolver", () => {
	test("a clock that throws rejects the read with its own error and dials nothing", async ({ origin, keys, clock }) => {
		const key = await serve(origin, keys);
		const broken = createCachedOfferKeyResolver({
			ca: origin.trust,
			now: () => {
				throw new Error("no clock");
			},
		});
		await expect(broken.resolve(origin.host)).rejects.toThrow("no clock");
		expect(origin.requests).toHaveLength(0);

		// The control: the same origin answers a resolver whose clock works.
		const working = createCachedOfferKeyResolver({ ca: origin.trust, now: clock(IN_WINDOW_MS).now });
		expect(await working.resolve(origin.host)).toEqual(key.pub);
		expect(origin.requests).not.toHaveLength(0);
	});
});
