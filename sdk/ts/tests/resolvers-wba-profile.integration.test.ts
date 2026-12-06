// The WBA key resolver under the Web Bot Auth profile, and its https-only directory fetch.

import { describe } from "vitest";
import { appendSignature, signRequest } from "../core/sign-request.ts";
import { verifyMultisigRequestServer } from "../core/verify-multisig-request.ts";
import type { FetchLike } from "../resolvers/http.ts";
import {
	createCachedOfferKeyResolver,
	createWBAKeyResolver,
	DirectoryUnavailable,
	RedirectRefused,
	WBA_DIRECTORY_PATH,
} from "../resolvers/index.ts";
import { utf8Bytes } from "../src/base64url.ts";
import { refusalReason } from "../src/refusal.ts";
import { Answer } from "./harness/answers.ts";
import { rejection } from "./harness/client.ts";
import { ANCHOR_MS, longJwk, signedDirectoryHeaders, wbaDirectory } from "./harness/origin.ts";
import { headersFor, memoryReplayStore } from "./harness/requests.ts";
import { expect, test } from "./harness/test.ts";

// The Web Bot Auth profile at the resolver (ported from Go
// wbakeyresolver_profile_test.go): a directory is fetched with no redirect, must be
// served as WBA_DIRECTORY_MEDIA_TYPE, and only the keys that signed its response are
// handed out; each signature is resolved in the directory its own member names.
describe("createWBAKeyResolver under the Web Bot Auth profile", () => {
	test("hands out only the keys that signed the response", async ({ keys, origin, clock }) => {
		const signed = await keys("signed");
		const unsigned = await keys("unsigned");
		origin.directory(wbaDirectory([signed, unsigned]), [String(signed.jwk.x)]);

		const r = createWBAKeyResolver({ ca: origin.trust, now: clock().now });
		expect(await r.resolve(signed.thumbprint, origin.host)).toEqual(signed.pub);
		expect(await r.resolve(unsigned.thumbprint, origin.host)).toBeUndefined();
	});

	test("the offer-key cache selects among the signing keys only, and refuses an unsigned directory", async ({
		keys,
		origin,
		clock,
	}) => {
		const signed = await keys("signed");
		const unsigned = await keys("unsigned");
		// The exchange domain is the origin's host, its port included, as an offer names it. The
		// unsigned key is listed first, so a read that kept it would select it.
		const offerKeys = () => createCachedOfferKeyResolver({ ca: origin.trust, now: clock().now });

		origin.directory(wbaDirectory([unsigned, signed]), [String(signed.jwk.x)]);
		expect(await offerKeys().resolve(origin.host)).toEqual(signed.pub);

		origin.directory(wbaDirectory([signed]), []);
		await expect(offerKeys().resolve(origin.host)).rejects.toBeInstanceOf(DirectoryUnavailable);
	});

	test("refuses a directory with no response signature at all", async ({ keys, origin, clock }) => {
		const k = await keys("k");
		origin.directory(wbaDirectory([k]), []);
		const r = createWBAKeyResolver({ ca: origin.trust, now: clock().now });
		await expect(r.resolve(k.thumbprint, origin.host)).rejects.toBeInstanceOf(DirectoryUnavailable);
	});

	test("refuses a directory served under another media type, application/jwk-set+json included", async ({
		keys,
		origin,
		clock,
	}) => {
		const k = await keys("k");
		const body = JSON.stringify(wbaDirectory([k]));
		origin.route(WBA_DIRECTORY_PATH, async (req) => {
			const headers = await signedDirectoryHeaders(req.header("host") ?? origin.host, body);
			return Answer.bytes(body, 200, { ...headers, "content-type": "application/jwk-set+json" });
		});
		const r = createWBAKeyResolver({ ca: origin.trust, now: clock().now });
		await expect(r.resolve(k.thumbprint, origin.host)).rejects.toBeInstanceOf(DirectoryUnavailable);
		expect(origin.hits(WBA_DIRECTORY_PATH), "the directory was read").toBeGreaterThan(0);
	});
});

describe("createWBAKeyResolver under the Web Bot Auth profile (part 2)", () => {
	test("never follows a redirect to a directory, whether or not the transport honours the request", async ({
		keys,
		origin,
		origins,
		ownClient,
		clock,
	}) => {
		const k = await keys("k");
		const target = await origins("exchange");
		target.directory(wbaDirectory([k]));
		origin.directory(Answer.redirect(`${target.url}${WBA_DIRECTORY_PATH}`));

		// The default transport honours redirect: "manual" and answers the 302 itself.
		const honouring = createWBAKeyResolver({ ca: origin.trust, now: clock().now });
		await expect(honouring.resolve(k.thumbprint, origin.host)).rejects.toBeInstanceOf(RedirectRefused);

		// A transport that follows anyway is caught by the response it reports. It is the
		// user's fetch without the "manual" it is asked for, so the read meets a response
		// marked redirected.
		const own = ownClient(origin);
		const following: FetchLike = (url) => own.fetch(url);
		const ignoring = createWBAKeyResolver({ fetch: following, now: clock().now });
		await expect(ignoring.resolve(k.thumbprint, origin.host)).rejects.toBeInstanceOf(RedirectRefused);
	});
});

describe("a directory reference is an https origin or a bare host, and nothing else", () => {
	/** `origin.host`, as the Signature-Agent member may spell it. */
	const REFERENCES: readonly [string, (host: string) => string][] = [
		["a path", (host) => `https://${host}/extra`],
		["a query", (host) => `https://${host}/?a=1`],
		["a fragment", (host) => `https://${host}/#f`],
		["credentials", (host) => `https://user:secret@${host}`],
	];

	for (const [what, reference] of REFERENCES) {
		test(`a reference with ${what} names no directory: no key, and nothing is dialled`, async ({
			keys,
			origin,
			clock,
		}) => {
			const k = await keys("k");
			origin.directory(wbaDirectory([k], undefined, longJwk));
			const r = createWBAKeyResolver({ ca: origin.trust, now: clock().now });

			expect(await r.resolve(k.thumbprint, reference(origin.host))).toBeUndefined();
			expect(origin.requests, "a reference that names no directory was dialled").toEqual([]);
			// The control: the same key, named by the origin alone, resolves.
			expect(await r.resolve(k.thumbprint, `https://${origin.host}`)).toEqual(k.pub);
		});
	}

	test("a reference that names plaintext is refused as scheme_refused, with nothing dialled", async ({
		origin,
		clock,
	}) => {
		const r = createWBAKeyResolver({ ca: origin.trust, now: clock().now });
		const err = await rejection(r.resolve("tp", `http://${origin.host}`));

		expect(err).toBeInstanceOf(DirectoryUnavailable);
		expect(refusalReason(err)).toBe("scheme_refused");
		expect(origin.requests).toEqual([]);
	});
});

describe("createWBAKeyResolver under the Web Bot Auth profile (part 3)", () => {
	test("resolves each signature in its own signer's directory", async ({ keys, origin, origins, clock }) => {
		const agentKey = await keys("agent");
		const brokerKey = await keys("broker");
		const brokerOrigin = await origins("exchange");
		origin.directory(wbaDirectory([agentKey], undefined, longJwk));
		brokerOrigin.directory(wbaDirectory([brokerKey], undefined, longJwk));
		const agentDir = `https://${origin.host}`;
		const brokerDir = `https://${brokerOrigin.host}`;

		const body = utf8Bytes('{"q":1}');
		const created = Math.floor(ANCHOR_MS / 1000);
		const base = {
			method: "POST",
			url: "https://exchange.fora.test/x",
			body,
			authorization: "",
			created,
			expires: created + 300,
		};
		const sig1 = await signRequest(agentKey.private, {
			...base,
			signatureAgent: agentDir,
			keyid: agentKey.thumbprint,
		});
		const prior = {
			signatureInput: sig1.signatureInput,
			signature: sig1.signature,
			signatureAgent: sig1.signatureAgent,
		};
		const sig2 = await appendSignature(brokerKey.private, prior, {
			...base,
			signatureAgent: brokerDir,
			keyid: brokerKey.thumbprint,
		});

		const r = createWBAKeyResolver({ ca: origin.trust, now: clock().now });
		const asked: string[] = [];
		const resolve = {
			resolve: async (keyid: string, directory: string) => {
				asked.push(`${directory} ${keyid}`);
				return (await r.resolve(keyid, directory)) as Uint8Array<ArrayBuffer> | undefined;
			},
		};
		const verify = (signatureAgent: string) =>
			verifyMultisigRequestServer({
				...base,
				headers: headersFor({ ...sig2, signatureAgent }),
				resolve,
				replayStore: memoryReplayStore(),
				now: clock(ANCHOR_MS + 10_000).unix,
			});
		expect(await verify(sig2.signatureAgent)).toEqual({
			valid: true,
			keyids: [agentKey.thumbprint, brokerKey.thumbprint],
			signatureAgents: [agentDir, brokerDir],
		});
		expect(asked).toEqual([`${agentDir} ${agentKey.thumbprint}`, `${brokerDir} ${brokerKey.thumbprint}`]);
		// Swap the members: each signature now names the other signer's directory, where
		// its key is not published, and the first lookup there finds nothing.
		asked.length = 0;
		expect(await verify(`sig1="${brokerDir}", sig2="${agentDir}"`)).toEqual({ valid: false, reason: "signature" });
		expect(asked).toEqual([`${brokerDir} ${agentKey.thumbprint}`]);
	});
});

// A directory is always requested over https (Go removed WBAKeyResolverOptions.Scheme
// for the same reason): a bare host is prefixed with https://, an https origin is never
// downgraded, and no option fetches it in plaintext. The peer serves TLS only, so a
// request that reaches it, whatever the reference's form, arrived over https.
describe("createWBAKeyResolver requests a directory over https", () => {
	async function requested(
		origin: { trust: string; requests: readonly { path: string }[] },
		directory: string,
		opts: Record<string, unknown> = {},
	): Promise<string[]> {
		const r = createWBAKeyResolver({ ...opts, ca: origin.trust });
		await r.resolve("some-thumbprint", directory).catch(() => undefined);
		return [...new Set(origin.requests.map((req) => req.path))];
	}

	test("prefixes a bare host and port with https://", async ({ origin }) => {
		expect(await requested(origin, origin.host)).toEqual([WBA_DIRECTORY_PATH]);
	});

	// The user's own fetch sends every host to the origin, so a name with no port, which no
	// peer serves on 443, is read too. The origin records the URL each request was for.
	test("prefixes a bare host, with or without a port, with https://", async ({ origin, ownClient }) => {
		const { fetch } = ownClient(origin);
		for (const directory of ["agent.example", "agent.example:8443"]) {
			const before = origin.requests.length;
			await createWBAKeyResolver({ fetch })
				.resolve("some-thumbprint", directory)
				.catch(() => undefined);
			const urls = new Set(origin.requests.slice(before).map((req) => req.url));
			expect([...urls], directory).toEqual([`https://${directory}${WBA_DIRECTORY_PATH}`]);
		}
	});

	test("never fetches an https origin in plaintext, even when a caller still passes the removed scheme option", async ({
		origin,
	}) => {
		const withScheme = { scheme: "http" };
		expect(await requested(origin, `https://${origin.host}`, withScheme)).toEqual([WBA_DIRECTORY_PATH]);
		expect(await requested(origin, origin.host, withScheme)).toEqual([WBA_DIRECTORY_PATH]);
	});
});
