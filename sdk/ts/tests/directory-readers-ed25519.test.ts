// The directory readers check response signatures through an injected Ed25519 primitive.
//
// A runtime without WebCrypto Ed25519, such as Fastly Compute, supplies its own verify
// primitive. readWBADirectory, the WBA key resolver and the offer-directory fetch each
// take it as `verifyEd25519` and hand it to verifyDirectoryResponse; before they did,
// every listed key read as unsigned on such a runtime. Each case shows the injected
// primitive decides the verdict both ways: one that refuses everything drops a genuinely
// signed key, and one that accepts everything keeps a key whose signature is corrupted,
// which the WebCrypto default refuses.

import { describe } from "vitest";
import {
	createWBAKeyResolver,
	createWBAOfferDirectoryFetch,
	DirectoryResponseUnsigned,
	type FetchLike,
	readWBADirectory,
} from "../resolvers/edge.ts";
import { WBA_DIRECTORY_PATH } from "../resolvers/index.ts";
import type { Ed25519Verify } from "../src/pop.ts";
import { Answer } from "./harness/answers.ts";
import type { OwnClient } from "./harness/clients.ts";
import type { Clock } from "./harness/clocks.ts";
import type { KeyPair } from "./harness/keys.ts";
import { HOUR_MS, iso, type Origin, signedDirectoryHeaders, wbaDirectory, wbaJwk } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

interface Served {
	key: KeyPair;
	origin: Origin;
	fetch: FetchLike;
	/** The offer-directory fetch of the origin's port, with `verifyEd25519` when given. */
	offerFetch(verifyEd25519?: Ed25519Verify): ReturnType<typeof createWBAOfferDirectoryFetch>;
}

/** The fixtures `serve` takes. */
interface Fixtures {
	origin: Origin;
	keys: (name: string) => Promise<KeyPair>;
	ownClient: (peer: Origin) => OwnClient;
	clock: () => Clock;
}

// serve makes the origin answer the directory path with a directory listing one key, signed
// by it; `corrupt` flips the first byte of the signature so the WebCrypto default refuses it.
async function serve({ origin, keys, ownClient, clock }: Fixtures, corrupt: boolean): Promise<Served> {
	const key = await keys("k");
	const now = clock().wall();
	const body = JSON.stringify(wbaDirectory([key], undefined, (x) => wbaJwk(x, iso(now - HOUR_MS), iso(now + HOUR_MS))));
	origin.route(WBA_DIRECTORY_PATH, async (req) => {
		const headers = await signedDirectoryHeaders(req.header("host") ?? origin.host, body);
		if (corrupt) {
			const sig = headers.signature as string;
			headers.signature = sig.replace(
				/:([^:]+):/,
				(_m, b64: string) => `:${b64.startsWith("A") ? "B" : "A"}${b64.slice(1)}:`,
			);
		}
		return Answer.bytes(body, 200, headers);
	});
	const { fetch } = ownClient(origin);
	const port = origin.host.split(":")[1] ?? "";
	return {
		key,
		origin,
		fetch,
		offerFetch: (verifyEd25519) =>
			createWBAOfferDirectoryFetch({ fetch, port, ...(verifyEd25519 === undefined ? {} : { verifyEd25519 }) }),
	};
}

function recording(answer: boolean): { verify: Ed25519Verify; calls: () => number } {
	let calls = 0;
	return {
		verify: async () => {
			calls += 1;
			return answer;
		},
		calls: () => calls,
	};
}

describe("readWBADirectory", () => {
	test("an injected primitive that refuses every signature leaves the directory unsigned", async ({
		origin: o,
		keys,
		ownClient,
		clock,
	}) => {
		const { fetch, origin } = await serve({ origin: o, keys, ownClient, clock }, false);
		await expect(readWBADirectory(origin.host, { fetch })).resolves.toBeDefined();
		const refuse = recording(false);
		await expect(readWBADirectory(origin.host, { fetch, verifyEd25519: refuse.verify })).rejects.toBeInstanceOf(
			DirectoryResponseUnsigned,
		);
		expect(refuse.calls()).toBeGreaterThan(0);
	});

	test("an injected primitive that accepts every signature reads a directory the default refuses", async ({
		origin: o,
		keys,
		ownClient,
		clock,
	}) => {
		const { fetch, origin } = await serve({ origin: o, keys, ownClient, clock }, true);
		await expect(readWBADirectory(origin.host, { fetch })).rejects.toBeInstanceOf(DirectoryResponseUnsigned);
		const accept = recording(true);
		const doc = await readWBADirectory(origin.host, { fetch, verifyEd25519: accept.verify });
		expect(doc.message.keys).toHaveLength(1);
		expect(accept.calls()).toBeGreaterThan(0);
	});
});

describe("createWBAKeyResolver", () => {
	test("hands out no key when the injected primitive refuses every signature", async ({
		origin: o,
		keys,
		ownClient,
		clock,
	}) => {
		const { key, fetch, origin } = await serve({ origin: o, keys, ownClient, clock }, false);
		const ref = `https://${origin.host}`;
		expect(await createWBAKeyResolver({ fetch }).resolve(key.thumbprint, ref)).toEqual(key.pub);
		const refuse = recording(false);
		expect(
			await createWBAKeyResolver({ fetch, verifyEd25519: refuse.verify }).resolve(key.thumbprint, ref),
		).toBeUndefined();
		expect(refuse.calls()).toBeGreaterThan(0);
	});

	test("hands out the key when the injected primitive accepts a signature the default refuses", async ({
		origin: o,
		keys,
		ownClient,
		clock,
	}) => {
		const { key, fetch, origin } = await serve({ origin: o, keys, ownClient, clock }, true);
		const ref = `https://${origin.host}`;
		expect(await createWBAKeyResolver({ fetch }).resolve(key.thumbprint, ref)).toBeUndefined();
		const accept = recording(true);
		expect(await createWBAKeyResolver({ fetch, verifyEd25519: accept.verify }).resolve(key.thumbprint, ref)).toEqual(
			key.pub,
		);
	});
});

describe("createWBAOfferDirectoryFetch", () => {
	test("lists no key when the injected primitive refuses every signature", async ({
		origin: o,
		keys,
		ownClient,
		clock,
	}) => {
		const { offerFetch, origin } = await serve({ origin: o, keys, ownClient, clock }, false);
		expect((await offerFetch()(origin.name))?.keys).toHaveLength(1);
		const refuse = recording(false);
		expect((await offerFetch(refuse.verify)(origin.name))?.keys).toHaveLength(0);
		expect(refuse.calls()).toBeGreaterThan(0);
	});

	test("lists the key when the injected primitive accepts a signature the default refuses", async ({
		origin: o,
		keys,
		ownClient,
		clock,
	}) => {
		const { offerFetch, origin } = await serve({ origin: o, keys, ownClient, clock }, true);
		expect((await offerFetch()(origin.name))?.keys).toHaveLength(0);
		const accept = recording(true);
		expect((await offerFetch(accept.verify)(origin.name))?.keys).toHaveLength(1);
	});
});
