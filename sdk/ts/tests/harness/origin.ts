// A real in-process origin for the resolver suites, and the keys and documents it serves.

import { Agent, fetch as undiciFetch } from "undici";

import { WBAFileSchema } from "../../../../gen/ts/wire/schemas.ts";
import { type DirectoryResponseSigner, signDirectoryResponse } from "../../core/directory-response.ts";
import { MANIFEST_MEDIA_TYPE, WBA_DIRECTORY_MEDIA_TYPE, WBA_DIRECTORY_PATH } from "../../resolvers/documents.ts";
import type { FetchLike } from "../../resolvers/fetch.ts";
import { createWBAKeyResolver, type WBAKeyResolver, type WBAKeyResolverOptions } from "../../resolvers/wba.ts";
import { encodeBase64Url } from "../../src/base64url.ts";
import { WellKnownManifestVersion, WellKnownPath } from "../../src/wire.ts";
import { type Ed25519Identity, ed25519Identity } from "./keys.ts";
import { type Answer, countConnections, fetchAnswering, JSON_TYPE, listenLoopback, writeAnswer } from "./loopback.ts";
import { fixedClock } from "./requests.ts";

// Well-known paths the origin serves beside the SDK's WBA_DIRECTORY_PATH and
// WellKnownPath. The JWKS key doc sits apart from the endpoint manifest so the key
// face (fixed URL) and endpoint face (host-keyed fora.json) never collide.
export const REVOCATION_PATH = "/.well-known/fora-key-revocations.json";
export const JWKS_PATH = "/keys.json";

/** A real Ed25519 key: raw 32-byte public key, its base64url `x`, its RFC 7638
 * thumbprint (the WBA keyid), and the private key a served directory is signed with. */
export interface TestKey {
	rawPub: Uint8Array;
	x: string;
	tp: string;
	privKey: CryptoKey;
}

// Every key the harness minted, by its base64url public half, so a served directory is
// signed by the keys it lists.
const registered = new Map<string, TestKey>();

function register({ keyPair, pub, thumbprint }: Ed25519Identity): TestKey {
	const key = { rawPub: pub, x: encodeBase64Url(pub), tp: thumbprint, privKey: keyPair.privateKey };
	registered.set(key.x, key);
	return key;
}

/** Mint a fresh Ed25519 key and register it. */
export async function makeKey(): Promise<TestKey> {
	return register(await ed25519Identity());
}

/** Register the key a 32-byte Ed25519 seed derives, for a directory another oracle
 * minted from a fixed seed. */
export async function registerSeed(seed: Uint8Array): Promise<TestKey> {
	return register(await ed25519Identity(seed));
}

// The response-signature window: wide enough to contain every injected test clock.
const RESPONSE_CREATED = 1;
const RESPONSE_EXPIRES = 2 ** 40;

/** The registered keys `body` lists, all of them or only those whose `x` is in `signedBy`. */
function listedSigners(body: string, signedBy?: readonly string[]): DirectoryResponseSigner[] {
	let listed: string[] = [];
	try {
		const doc = JSON.parse(body) as { keys?: Array<{ x?: string }> };
		listed = (doc.keys ?? []).map((k) => k.x ?? "");
	} catch {
		return [];
	}
	return listed
		.filter((x) => signedBy === undefined || signedBy.includes(x))
		.map((x) => registered.get(x))
		.filter((k): k is TestKey => k !== undefined)
		.map((k) => ({ privKey: k.privKey, keyid: k.tp }));
}

/** The headers a key directory response carries: the profile's media type and a
 * response signature for `authority` by each listed key the harness registered (all of
 * them, or only those whose `x` is in `signedBy`), or by exactly the signers `signedBy`
 * gives. The signatures' window is the wide default unless `window` gives one: a test of
 * the clock a read judges them at signs for a narrow one (unix seconds). */
export async function signedDirectoryHeaders(
	authority: string,
	body: string,
	signedBy?: readonly string[] | readonly DirectoryResponseSigner[],
	window: { created: number; expires: number } = { created: RESPONSE_CREATED, expires: RESPONSE_EXPIRES },
): Promise<Record<string, string>> {
	const headers: Record<string, string> = { "content-type": WBA_DIRECTORY_MEDIA_TYPE };
	const signers =
		signedBy !== undefined && typeof signedBy[0] === "object"
			? (signedBy as readonly DirectoryResponseSigner[])
			: listedSigners(body, signedBy as readonly string[] | undefined);
	if (signers.length === 0) return headers;
	const sig = await signDirectoryResponse(
		authority,
		new TextEncoder().encode(body) as Uint8Array<ArrayBuffer>,
		signers,
		window.created,
		window.expires,
	);
	headers["content-digest"] = sig.contentDigest;
	headers["signature-input"] = sig.signatureInput;
	headers.signature = sig.signature;
	return headers;
}

/** The public JWK of the Ed25519 key whose raw public key is `x`. */
export function ed25519Jwk(x: string): { kty: string; crv: string; x: string } {
	return { kty: "OKP", crv: "Ed25519", x };
}

/** One JWK member of a WBA directory, snake_case exactly as the Go oracle emits
 * it via protojson (UseProtoNames). */
export function wbaJwk(
	x: string,
	notBefore: string,
	notAfter: string,
): ReturnType<typeof ed25519Jwk> & Record<"use" | "alg" | "not_before" | "not_after", string> {
	return {
		...ed25519Jwk(x),
		use: "sig",
		alg: "EdDSA",
		not_before: notBefore,
		not_after: notAfter,
	};
}

/** Serialize a WBAFile carrying keys (and optionally a revocation_url). */
export function wbaFileJson(keys: Record<string, unknown>[], revocationUrl?: string): string {
	const doc: Record<string, unknown> = { keys };
	if (revocationUrl !== undefined) doc.revocation_url = revocationUrl;
	return JSON.stringify(doc);
}

/** Serialize a KeyRevocationList snapshot (as_of RFC3339-Z + revoked thumbprints). */
export function revocationJson(asOf: string, revoked: string[]): string {
	return JSON.stringify({ as_of: asOf, revoked });
}

/** Serialize the ad-hoc kid-carrying JWKS key doc (shape:
 * `{keys:[{kid,kty,crv,x}]}`) the WellKnownKeyResolver reads. */
export function jwksKeyDocJson(entries: Record<string, unknown>[]): string {
	return JSON.stringify({ keys: entries });
}

/** A valid Ed25519 JWKS entry keyed by kid. */
export function jwksEntry(kid: string, x: string): Record<string, unknown> {
	return { kid, ...ed25519Jwk(x) };
}

/** Serialize a WellKnownManifest projection ({ver, role, endpoint}) with `extra` members
 * over it; omit endpoint to model a valid-but-inert manifest, and pass `ver: null` to omit
 * the version member and model a manifest with no version at all. */
export function manifestJson(
	endpoint?: string,
	ver: string | null = WellKnownManifestVersion,
	extra: Record<string, unknown> = {},
): string {
	const doc: Record<string, unknown> = { role: "ROLE_EXCHANGE" };
	if (ver !== null) doc.ver = ver;
	if (endpoint !== undefined) doc.endpoint = endpoint;
	return JSON.stringify({ ...doc, ...extra });
}

/** The headers a manifest is served with: the SDK's manifest media type. */
export const MANIFEST_HEADERS: Readonly<Record<string, string>> = { "content-type": MANIFEST_MEDIA_TYPE };

/** A fetch that answers every request with the manifest manifestJson renders for `endpoint`
 * and `ver`, under MANIFEST_HEADERS. */
export function manifestFetch(endpoint?: string, ver: string | null = WellKnownManifestVersion): FetchLike {
	return fetchAnswering(200, manifestJson(endpoint, ver), MANIFEST_HEADERS).fetch;
}

interface OriginState {
	wba?: string;
	wbaSignedBy?: readonly string[] | undefined;
	wbaStatus: number;
	wbaHits: number;
	rev?: string;
	jwks?: string;
	jwksStatus: number;
	jwksHits: number;
	manifest?: string;
	manifestStatus: number;
	manifestHits: number;
}

/** A real in-process origin serving the WBA directory, revocation snapshot,
 * JWKS key doc, and fora.json manifest. Each doc is independently settable so a
 * test can rotate keys, publish a new revocation snapshot, or force a 500. */
export interface Origin {
	url: string;
	host: string;
	port: number;
	/** Serve `body` as the key directory, signed by every listed registered key, or only
	 * by those whose `x` is in `signedBy`. */
	setWBA(body: string, signedBy?: readonly string[]): void;
	setWBAStatus(code: number): void;
	wbaHits(): number;
	setRevocation(body: string): void;
	setJwks(body: string): void;
	setJwksStatus(code: number): void;
	jwksHits(): number;
	setManifest(body: string): void;
	setManifestStatus(code: number): void;
	manifestHits(): number;
	/** How many TCP connections the origin has accepted. A refusal before the dial makes
	 * none, so this, not a request count, tells a refused fetch from one that reached the
	 * origin and then failed (on a TLS handshake, say). */
	connections(): number;
	revocationURL(): string;
	close(): Promise<void>;
}

/** What the origin serves at a path: the status a test forced (0 for none) and the document,
 * if one is set. Reading it counts a hit on the paths whose hits a test reads. */
function documentAt(state: OriginState, path: string): { status: number; body: string | undefined } | undefined {
	switch (path) {
		case WBA_DIRECTORY_PATH:
			state.wbaHits += 1;
			return { status: state.wbaStatus, body: state.wba };
		case REVOCATION_PATH:
			return { status: 0, body: state.rev };
		case JWKS_PATH:
			state.jwksHits += 1;
			return { status: state.jwksStatus, body: state.jwks };
		case WellKnownPath:
			state.manifestHits += 1;
			return { status: state.manifestStatus, body: state.manifest };
		default:
			return undefined;
	}
}

/** The origin's answer at `path`: the forced status with no body, else the document, else a
 * 404; undefined at a path the origin does not serve. */
function route(state: OriginState, path: string): (Answer & { body: string }) | undefined {
	const doc = documentAt(state, path);
	if (doc === undefined) return undefined;
	if (doc.status !== 0) return { status: doc.status, body: "" };
	return doc.body === undefined ? { status: 404, body: "" } : { status: 200, body: doc.body };
}

/** Start a real origin on 127.0.0.1:0. */
export async function startOrigin(): Promise<Origin> {
	const state: OriginState = {
		wbaStatus: 0,
		wbaHits: 0,
		jwksStatus: 0,
		jwksHits: 0,
		manifestStatus: 0,
		manifestHits: 0,
	};
	const { server, host, url, stop } = await listenLoopback((req, res) => {
		const path = (req.url ?? "").split("?")[0] ?? "";
		const hit = route(state, path);
		if (hit === undefined) {
			writeAnswer(res, { status: 404, body: "" });
			return;
		}
		if (path !== WBA_DIRECTORY_PATH || hit.status !== 200) {
			writeAnswer(res, { ...hit, headers: JSON_TYPE });
			return;
		}
		void signedDirectoryHeaders(req.headers.host ?? "", hit.body, state.wbaSignedBy).then((headers) => {
			writeAnswer(res, { ...hit, headers });
		});
	});
	const connections = countConnections(server);
	return {
		url,
		host,
		port: Number(new URL(url).port),
		setWBA: (b, signedBy) => {
			state.wba = b;
			state.wbaSignedBy = signedBy;
		},
		setWBAStatus: (c) => {
			state.wbaStatus = c;
		},
		wbaHits: () => state.wbaHits,
		setRevocation: (b) => {
			state.rev = b;
		},
		setJwks: (b) => {
			state.jwks = b;
		},
		setJwksStatus: (c) => {
			state.jwksStatus = c;
		},
		jwksHits: () => state.jwksHits,
		setManifest: (b) => {
			state.manifest = b;
		},
		setManifestStatus: (c) => {
			state.manifestStatus = c;
		},
		manifestHits: () => state.manifestHits,
		connections,
		revocationURL: () => url + REVOCATION_PATH,
		close: stop,
	};
}

// Time constants shared by the suites. The anchor sits well inside the validity
// windows the active-key builders emit.
export const HOUR_MS = 3_600_000;
export const ANCHOR_MS = Date.UTC(2026, 4, 1, 12, 0, 0); // 2026-05-01T12:00:00Z

/** RFC3339-Z rendering of an epoch-ms instant. */
export function iso(ms: number): string {
	return new Date(ms).toISOString();
}

/** The dispatcher of the suites' own loopback fetches: an undici Agent, which takes no proxy
 * from the environment (only undici's EnvHttpProxyAgent reads HTTP_PROXY and its
 * siblings), so a proxy the shell names never carries their requests, as it carries none
 * of the SDK's own transports. */
const loopbackDispatcher = new Agent();

/** The unguarded transport the integration suites inject to reach the in-process
 * 127.0.0.1 origin. The SDK's DEFAULT transport is now SSRF-guarded (it refuses
 * loopback / private targets — see resolvers/ssrf.ts), which is exactly the
 * pre-auth SSRF lever these faces close. A test origin is loopback, so — like
 * the Go oracle's tests, which inject an httptest client — the suites inject
 * this bare undici fetch over loopbackDispatcher as the escape hatch, keeping the guard on
 * the production default while still exercising the resolver logic against a real
 * server. It is a REAL fetch, never a mock; only the clock/poll seams are stubbed. */
export const loopbackFetch = (url: string): Promise<{ status: number; text(): Promise<string> }> =>
	undiciFetch(url, { dispatcher: loopbackDispatcher });

/** A real fetch for the WBA key resolver, which always requests a directory over
 * https: a bare host is prefixed with https:// and there is no option to fetch an https
 * origin any other way. The in-process origins listen in plaintext, so this routes an
 * https request for a 127.0.0.1 origin to that origin's plaintext listener, leaving the
 * host (and so the response signatures' @authority) unchanged. Every other URL is
 * fetched as given, by undici's fetch over loopbackDispatcher. A redirect: "manual" request
 * is passed on, so the fetch answers a 3xx itself. Only the test dials plaintext; the
 * resolver never builds an http URL for an https reference. */
export const httpsToLoopback: FetchLike = (url, init) =>
	undiciFetch(url.replace(/^https:\/\/127\.0\.0\.1:/, "http://127.0.0.1:"), {
		dispatcher: loopbackDispatcher,
		...(init?.redirect === "manual" ? { redirect: "manual" } : {}),
	});

/** A WBA key resolver over httpsToLoopback whose clock reads ANCHOR_MS, with `opts`
 * on top. */
export function anchoredResolver(opts: Partial<WBAKeyResolverOptions> = {}): WBAKeyResolver {
	return createWBAKeyResolver({ fetch: httpsToLoopback, now: fixedClock(ANCHOR_MS), ...opts });
}

/** A served body that yields `first`, when given, and then never another chunk, recording
 * whether its reader cancelled it: what a document read meets from an origin that stops
 * sending, before or after its first bytes. */
export function stalledBody(first?: Uint8Array): { stream: ReadableStream<Uint8Array>; cancelled: () => boolean } {
	let cancelled = false;
	let sent = false;
	const stream = new ReadableStream<Uint8Array>({
		pull(controller) {
			if (first !== undefined && !sent) {
				sent = true;
				controller.enqueue(first);
				return;
			}
			return new Promise<void>(() => undefined);
		},
		cancel() {
			cancelled = true;
		},
	});
	return { stream, cancelled: () => cancelled };
}

// Parsed-WBAFile builders. These mirror the inline helpers the active-key
// behavior suite uses, hoisted here so the offer-key-cache suite consumes a
// PARSED WBAFile (the shape the cache's injected OfferDirectoryFetch seam
// returns) without re-deriving window arithmetic. `WBAFileSchema` is a generated
// schema (always present), so importing it here does NOT couple the harness to
// the not-yet-existing offer-key-cache face — a RED run still points at that
// missing module, not at this fixture.
export type WBAFile = ReturnType<typeof WBAFileSchema.parse>;

/** Parse raw JWK member objects into a WBAFile, exactly as an injected
 * directory-fetch seam would hand one to the cache. */
export function directory(keys: readonly object[]): WBAFile {
	return WBAFileSchema.parse({ keys });
}

/** A window-active JWK member: validity window straddles ANCHOR
 * ([ANCHOR-1h, ANCHOR+1h]), so its `not_after` is ANCHOR+1h — the bound the
 * cache clamps its TTL against. */
export function activeJwk(x: string): Record<string, unknown> {
	return wbaJwk(x, iso(ANCHOR_MS - HOUR_MS), iso(ANCHOR_MS + HOUR_MS));
}

/** A retired JWK member: validity window sits entirely before ANCHOR, so it is
 * never window-active at ANCHOR. */
export function expiredJwk(x: string): Record<string, unknown> {
	return wbaJwk(x, iso(ANCHOR_MS - 2 * HOUR_MS), iso(ANCHOR_MS - HOUR_MS));
}

/** A long-window JWK member: active at ANCHOR with a far `not_after` (ANCHOR+1000h). */
export function longJwk(x: string): Record<string, unknown> {
	return wbaJwk(x, iso(ANCHOR_MS - HOUR_MS), iso(ANCHOR_MS + 1000 * HOUR_MS));
}
