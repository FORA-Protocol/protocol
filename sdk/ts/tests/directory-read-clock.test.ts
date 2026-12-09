// The directory reads and their clock.
//
// A key directory's response signature is not checked, so readWBADirectory reads a
// directory whose response signature is good only inside a narrow window long before the
// wall clock, and one served with no response signature. The offer-key cache selects keys
// at its own clock, which it reads before it dials.
import { describe } from "vitest";
import { createCachedOfferKeyResolver, readWBADirectory } from "../resolvers/edge.ts";
import { WBA_DIRECTORY_PATH } from "../resolvers/index.ts";
import { Answer } from "./harness/answers.ts";
import type { KeyPair } from "./harness/keys.ts";
import { HOUR_MS, iso, type Origin, signedDirectoryHeaders, wbaDirectory, wbaJwk } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

const CREATED = 1_000_000_000; // unix seconds
const EXPIRES = CREATED + 60;
const IN_WINDOW_MS = (CREATED + 30) * 1000;

// serve makes the origin answer the directory path with one key, valid around IN_WINDOW_MS,
// whose response signature is good only inside [CREATED, EXPIRES], or that carries none.
async function serve(origin: Origin, keys: (name: string) => Promise<KeyPair>, signed = true): Promise<KeyPair> {
	const key = await keys("k");
	const doc = wbaDirectory([key], undefined, (x) =>
		wbaJwk(x, iso(IN_WINDOW_MS - HOUR_MS), iso(IN_WINDOW_MS + HOUR_MS)),
	);
	const body = JSON.stringify(doc);
	origin.route(WBA_DIRECTORY_PATH, async (req) => {
		const headers = await signedDirectoryHeaders(req.header("host") ?? origin.host, body, signed ? undefined : [], {
			created: CREATED,
			expires: EXPIRES,
		});
		return Answer.bytes(body, 200, headers);
	});
	return key;
}

describe("readWBADirectory", () => {
	test.for([
		{ served: "a response signature that expired long before the wall clock", signed: true },
		{ served: "no response signature", signed: false },
	])("reads a directory served with $served", async ({ signed }, { origin, keys, ownClient }) => {
		const key = await serve(origin, keys, signed);
		const { fetch } = ownClient(origin);
		const doc = await readWBADirectory(origin.host, { fetch });
		expect(doc.message.keys?.map((k) => k.x)).toEqual([key.jwk.x]);
	});
});

describe("createCachedOfferKeyResolver", () => {
	test("a clock that throws rejects the read with its own error and dials nothing", async ({
		origin,
		keys,
		ownClient,
		clock,
	}) => {
		const key = await serve(origin, keys);
		const { fetch } = ownClient(origin);
		const broken = createCachedOfferKeyResolver({
			fetch,
			now: () => {
				throw new Error("no clock");
			},
		});
		await expect(broken.resolve(origin.host)).rejects.toThrow("no clock");
		expect(origin.requests).toHaveLength(0);

		// The control: the same origin and transport answer a resolver whose clock works.
		const working = createCachedOfferKeyResolver({ fetch, now: clock(IN_WINDOW_MS).now });
		expect(await working.resolve(origin.host)).toEqual(key.pub);
		expect(origin.requests).not.toHaveLength(0);
	});
});
