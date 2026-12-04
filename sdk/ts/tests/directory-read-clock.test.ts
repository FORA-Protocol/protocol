// The directory reads judge a directory's response signatures at a clock.
//
// readWBADirectory takes it as `now`, and so does createWBAOfferDirectoryFetch, which
// reads it on every fetch, so the offer-key cache that selects keys and the fetch that
// checks the directory can run on one clock. Each case serves a directory whose response
// signature is good only inside a narrow window long before the wall clock.
import { describe } from "vitest";
import {
	createCachedOfferKeyResolver,
	createWBAOfferDirectoryFetch,
	DirectoryResponseUnsigned,
	type FetchLike,
	readWBADirectory,
} from "../resolvers/edge.ts";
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

/** The offer-directory fetch of `origin`, whose directory is read at its port. */
function offerFetch(origin: Origin, fetch: FetchLike, now?: () => number) {
	const port = origin.host.split(":")[1] ?? "";
	return createWBAOfferDirectoryFetch({ fetch, port, ...(now === undefined ? {} : { now }) });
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

describe("createWBAOfferDirectoryFetch", () => {
	test("judges the response signatures at `now`, read on every fetch", async ({ origin, keys, ownClient, clock }) => {
		const key = await serve(origin, keys);
		const { fetch } = ownClient(origin);
		expect((await offerFetch(origin, fetch)(origin.name))?.keys ?? []).toHaveLength(0);
		const c = clock(IN_WINDOW_MS);
		const read = offerFetch(origin, fetch, c.now);
		expect((await read(origin.name))?.keys?.map((k) => k.x)).toEqual([key.jwk.x]);
		c.advance((EXPIRES + 1) * 1000 - IN_WINDOW_MS);
		expect((await read(origin.name))?.keys ?? []).toHaveLength(0);
	});

	test("shares one clock with the offer-key cache", async ({ origin, keys, ownClient, clock }) => {
		const key = await serve(origin, keys);
		const { fetch } = ownClient(origin);
		const { now } = clock(IN_WINDOW_MS);
		const shared = createCachedOfferKeyResolver({ fetch: offerFetch(origin, fetch, now), now });
		expect(await shared.resolve(origin.name)).toEqual(key.pub);
		const split = createCachedOfferKeyResolver({ fetch: offerFetch(origin, fetch), now });
		expect(await split.resolve(origin.name)).toBeUndefined();
	});

	test("contains a clock that throws as undefined", async ({ origin, keys, ownClient }) => {
		await serve(origin, keys);
		const read = offerFetch(origin, ownClient(origin).fetch, () => {
			throw new Error("no clock");
		});
		expect(await read(origin.name)).toBeUndefined();
	});
});
