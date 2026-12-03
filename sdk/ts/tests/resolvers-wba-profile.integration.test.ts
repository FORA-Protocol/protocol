// The WBA key resolver under the Web Bot Auth profile, and its https-only directory fetch.

import { afterEach, describe, expect, it } from "vitest";
import { appendSignature, signRequest } from "../core/sign-request.ts";
import { verifyMultisigRequestServer } from "../core/verify-multisig-request.ts";
import type { FetchLike } from "../resolvers/http.ts";
// RED: the WBA face and its typed sentinels do not exist yet.
import {
	createWBAKeyResolver,
	createWBAOfferDirectoryFetch,
	DirectoryUnavailable,
	RedirectRefused,
	WBA_DIRECTORY_PATH,
} from "../resolvers/index.ts";
import { EXCHANGE_URL } from "./harness/client.ts";
import { fetchAnswering, fetchRouting, listenAnswering } from "./harness/loopback.ts";
import {
	ANCHOR_MS,
	activeJwk,
	anchoredResolver,
	httpsToLoopback,
	longJwk,
	makeKey,
	signedDirectoryHeaders,
	startOrigin,
	wbaFileJson,
} from "./harness/origin.ts";
import { fixedClock, headersFor } from "./harness/requests.ts";

// The Web Bot Auth profile at the resolver (ported from Go
// wbakeyresolver_profile_test.go): a directory is fetched with no redirect, must be
// served as WBA_DIRECTORY_MEDIA_TYPE, and only the keys that signed its response are
// handed out; each signature is resolved in the directory its own member names.
describe("createWBAKeyResolver under the Web Bot Auth profile", () => {
	let origins: Array<{ close(): Promise<void> }> = [];
	afterEach(async () => {
		for (const o of origins) await o.close();
		origins = [];
	});

	it("hands out only the keys that signed the response", async () => {
		const signed = await makeKey();
		const unsigned = await makeKey();
		const origin = await startOrigin();
		origins.push(origin);
		origin.setWBA(wbaFileJson([activeJwk(signed.x), activeJwk(unsigned.x)]), [signed.x]);

		const r = anchoredResolver();
		expect(await r.resolve(signed.tp, origin.host)).toEqual(signed.rawPub);
		expect(await r.resolve(unsigned.tp, origin.host)).toBeUndefined();
	});

	it("the offer-directory fetch keeps only the signing keys, and refuses an unsigned directory", async () => {
		const signed = await makeKey();
		const unsigned = await makeKey();
		const origin = await startOrigin();
		origins.push(origin);
		// The exchange domain is the origin's host, its port included, as an offer names it.
		const fetchDir = createWBAOfferDirectoryFetch({ fetch: httpsToLoopback });

		origin.setWBA(wbaFileJson([activeJwk(signed.x), activeJwk(unsigned.x)]), [signed.x]);
		expect((await fetchDir(origin.host))?.keys?.map((k) => k.x)).toEqual([signed.x]);

		origin.setWBA(wbaFileJson([activeJwk(signed.x)]), []);
		expect(await fetchDir(origin.host)).toBeUndefined();
	});

	it("refuses a directory with no response signature at all", async () => {
		const k = await makeKey();
		const origin = await startOrigin();
		origins.push(origin);
		origin.setWBA(wbaFileJson([activeJwk(k.x)]), []);
		const r = anchoredResolver();
		await expect(r.resolve(k.tp, origin.host)).rejects.toBeInstanceOf(DirectoryUnavailable);
	});

	it("refuses a directory served under another media type, application/jwk-set+json included", async () => {
		const k = await makeKey();
		const body = wbaFileJson([activeJwk(k.x)]);
		const { fetch } = fetchRouting(async (url) => {
			const headers = await signedDirectoryHeaders(new URL(url).host, body);
			return new Response(body, { headers: { ...headers, "content-type": "application/jwk-set+json" } });
		});
		const r = anchoredResolver({ fetch });
		await expect(r.resolve(k.tp, "a.example")).rejects.toBeInstanceOf(DirectoryUnavailable);
	});

	it("never follows a redirect to a directory, whether or not the transport honours the request", async () => {
		const k = await makeKey();
		const target = await startOrigin();
		origins.push(target);
		target.setWBA(wbaFileJson([activeJwk(k.x)]));
		const redirecting = await listenAnswering(302, "", { location: `${target.url}${WBA_DIRECTORY_PATH}` });
		origins.push({ close: redirecting.stop });
		const { host } = redirecting;

		// The global fetch honours redirect: "manual" and answers the 302 itself.
		const honouring = anchoredResolver();
		await expect(honouring.resolve(k.tp, host)).rejects.toBeInstanceOf(RedirectRefused);

		// A transport that follows anyway is caught by the response it reports. It is
		// httpsToLoopback without the "manual" it is asked for, so the read meets a response
		// marked redirected.
		const following: FetchLike = (url) => httpsToLoopback(url);
		const ignoring = anchoredResolver({ fetch: following });
		await expect(ignoring.resolve(k.tp, host)).rejects.toBeInstanceOf(RedirectRefused);
	});

	it("resolves each signature in its own signer's directory", async () => {
		const agentKey = await makeKey();
		const brokerKey = await makeKey();
		const agentOrigin = await startOrigin();
		const brokerOrigin = await startOrigin();
		origins.push(agentOrigin, brokerOrigin);
		agentOrigin.setWBA(wbaFileJson([longJwk(agentKey.x)]));
		brokerOrigin.setWBA(wbaFileJson([longJwk(brokerKey.x)]));
		const agentDir = `https://${agentOrigin.host}`;
		const brokerDir = `https://${brokerOrigin.host}`;

		const body = new TextEncoder().encode('{"q":1}') as Uint8Array<ArrayBuffer>;
		const created = Math.floor(ANCHOR_MS / 1000);
		const base = {
			method: "POST",
			url: `${EXCHANGE_URL}/x`,
			body,
			authorization: "",
			created,
			expires: created + 300,
		};
		const sig1 = await signRequest(agentKey.privKey, { ...base, signatureAgent: agentDir, keyid: agentKey.tp });
		const prior = {
			signatureInput: sig1.signatureInput,
			signature: sig1.signature,
			signatureAgent: sig1.signatureAgent,
		};
		const sig2 = await appendSignature(brokerKey.privKey, prior, {
			...base,
			signatureAgent: brokerDir,
			keyid: brokerKey.tp,
		});

		const r = anchoredResolver();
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
				now: fixedClock(created + 10),
			});
		expect(await verify(sig2.signatureAgent)).toEqual({
			valid: true,
			keyids: [agentKey.tp, brokerKey.tp],
			signatureAgents: [agentDir, brokerDir],
		});
		expect(asked).toEqual([`${agentDir} ${agentKey.tp}`, `${brokerDir} ${brokerKey.tp}`]);
		// Swap the members: each signature now names the other signer's directory, where
		// its key is not published, and the first lookup there finds nothing.
		asked.length = 0;
		expect(await verify(`sig1="${brokerDir}", sig2="${agentDir}"`)).toEqual({ valid: false, reason: "signature" });
		expect(asked).toEqual([`${brokerDir} ${agentKey.tp}`]);
	});
});

// A directory is always requested over https (Go removed WBAKeyResolverOptions.Scheme
// for the same reason): a bare host is prefixed with https://, an https origin is never
// downgraded, and no option fetches it in plaintext.
describe("createWBAKeyResolver requests a directory over https", () => {
	async function requested(directory: string, opts: Record<string, unknown> = {}): Promise<string[]> {
		const { fetch, seen } = fetchAnswering(404);
		const r = createWBAKeyResolver({ ...opts, fetch });
		await r.resolve("some-thumbprint", directory).catch(() => undefined);
		return [...new Set(seen)];
	}

	it("prefixes a bare host, with or without a port, with https://", async () => {
		expect(await requested("agent.example")).toEqual([`https://agent.example${WBA_DIRECTORY_PATH}`]);
		expect(await requested("agent.example:8443")).toEqual([`https://agent.example:8443${WBA_DIRECTORY_PATH}`]);
	});

	it("never fetches an https origin in plaintext, even when a caller still passes the removed scheme option", async () => {
		const withScheme = { scheme: "http" };
		expect(await requested("https://agent.example", withScheme)).toEqual([
			`https://agent.example${WBA_DIRECTORY_PATH}`,
		]);
		expect(await requested("agent.example", withScheme)).toEqual([`https://agent.example${WBA_DIRECTORY_PATH}`]);
	});
});
