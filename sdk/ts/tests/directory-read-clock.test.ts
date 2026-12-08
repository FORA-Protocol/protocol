// The directory reads judge a directory's response signatures at a clock.
//
// readWBADirectory takes it as `now`, and so does the offer-key cache, which reads the
// directory itself, so the cache selects keys and checks the directory on one clock. Each case
// serves a directory whose response signature is good only inside a narrow window long before
// the wall clock.
import { describe } from "vitest";
import { createCachedOfferKeyResolver, DirectoryResponseUnsigned, readWBADirectory } from "../resolvers/edge.ts";
import { WBA_DIRECTORY_PATH } from "../resolvers/index.ts";
import { Answer } from "./harness/answers.ts";
import type { KeyPair } from "./harness/keys.ts";
import { HOUR_MS, iso, type Origin, signedDirectoryHeaders, wbaDirectory, wbaJwk } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

const CREATED = 1_000_000_000; // unix seconds
const EXPIRES = CREATED + 60;
const IN_WINDOW_MS = (CREATED + 30) * 1000;

// serve makes the origin answer the directory path with one key, valid around IN_WINDOW_MS,
// whose response signature is good only inside [CREATED, EXPIRES].
async function serve(origin: Origin, keys: (name: string) => Promise<KeyPair>): Promise<KeyPair> {
	const key = await keys("k");
	const doc = wbaDirectory([key], undefined, (x) =>
		wbaJwk(x, iso(IN_WINDOW_MS - HOUR_MS), iso(IN_WINDOW_MS + HOUR_MS)),
	);
	const body = JSON.stringify(doc);
	origin.route(WBA_DIRECTORY_PATH, async (req) => {
		const headers = await signedDirectoryHeaders(req.header("host") ?? origin.host, body, undefined, {
			created: CREATED,
			expires: EXPIRES,
		});
		return Answer.bytes(body, 200, headers);
	});
	return key;
}

describe("readWBADirectory", () => {
	test("judges the response signatures at `now`, and at the wall clock by default", async ({
		origin,
		keys,
		ownClient,
		clock,
	}) => {
		const key = await serve(origin, keys);
		const { fetch } = ownClient(origin);
		const doc = await readWBADirectory(origin.host, { fetch, now: clock(IN_WINDOW_MS).now });
		expect(doc.message.keys?.map((k) => k.x)).toEqual([key.jwk.x]);
		await expect(readWBADirectory(origin.host, { fetch })).rejects.toBeInstanceOf(DirectoryResponseUnsigned);
	});
});

describe("createCachedOfferKeyResolver", () => {
	test("judges the directory's response signatures at its clock, on every directory read", async ({
		origin,
		keys,
		ownClient,
		clock,
	}) => {
		const key = await serve(origin, keys);
		const { fetch } = ownClient(origin);
		// The wall clock is long past the window, so no listed key signed the response.
		expect(await createCachedOfferKeyResolver({ fetch }).resolve(origin.host)).toBeUndefined();

		const c = clock(IN_WINDOW_MS);
		const resolver = createCachedOfferKeyResolver({ fetch, now: c.now });
		expect(await resolver.resolve(origin.host)).toEqual(key.pub);
		// Past the cache's TTL the directory is read again, and its signature has expired.
		c.advance((EXPIRES + 1) * 1000 - IN_WINDOW_MS + 300_000);
		expect(await resolver.resolve(origin.host)).toBeUndefined();
	});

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
