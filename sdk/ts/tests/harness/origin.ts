// The keys and documents the resolver suites serve.

import { WBAFileSchema } from "../../../../gen/ts/wire/schemas.ts";
import { type DirectoryResponseSigner, signDirectoryResponse } from "../../core/directory-response.ts";
import { MANIFEST_MEDIA_TYPE, WBA_DIRECTORY_MEDIA_TYPE, WBA_DIRECTORY_PATH } from "../../resolvers/documents.ts";
import { SsrfBlockedError } from "../../resolvers/http.ts";
import { encodeBase64Url } from "../../src/base64url.ts";
import { WellKnownManifestVersion, WellKnownPath } from "../../src/wire.ts";
import { Answer } from "./answers.ts";
import type { Ed25519Identity, KeyPair } from "./keys.ts";
import type { CastName } from "./peer-material.ts";
import { bind, Peer, type Responder } from "./peers.ts";

// Well-known paths the origin serves beside the SDK's WBA_DIRECTORY_PATH and WellKnownPath.
// The JWKS key doc sits apart from the endpoint manifest so the key face (fixed URL)
// and endpoint face (host-keyed fora.json) never collide.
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

/** Register `key`, so a directory listing it is served signed by it. */
export function registerKey(key: KeyPair): void {
	register(key);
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

// Time constants shared by the suites. The anchor sits well inside the validity
// windows the active-key builders emit.
export const HOUR_MS = 3_600_000;
export const ANCHOR_MS = Date.UTC(2026, 4, 1, 12, 0, 0); // 2026-05-01T12:00:00Z

/** RFC3339-Z rendering of an epoch-ms instant. */
export function iso(ms: number): string {
	return new Date(ms).toISOString();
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

/** The first error in `err`'s cause chain, `err` included, that `match` accepts, or
 * undefined. The chain follows `cause` while it holds an Error, and stops at a link it
 * has seen, so a cycle ends it: the rule of Python's `caused_by`
 * (sdk/python/tests/resolvers_harness.py). */
export function causedBy(err: unknown, match: (e: Error) => boolean): Error | undefined {
	const seen = new Set<Error>();
	for (let e: unknown = err; e instanceof Error && !seen.has(e); e = e.cause) {
		if (match(e)) return e;
		seen.add(e);
	}
	return undefined;
}

/** The guard's refusal, as the delivery leg keeps it: that leg redacts its cause to a plain
 * Error carrying the message alone, because a delivery URL holds a credential. */
const GUARD_REFUSAL = /^SSRF guard: refusing to dial /;

/** Reports whether `err`, or an error in its cause chain, is the guard's refusal. */
export function refusedByGuard(err: unknown): boolean {
	return causedBy(err, (e) => e instanceof SsrfBlockedError || GUARD_REFUSAL.test(e.message)) !== undefined;
}

/** A long-window JWK member: active at ANCHOR with a far `not_after` (ANCHOR+1000h). */
export function longJwk(x: string): Record<string, unknown> {
	return wbaJwk(x, iso(ANCHOR_MS - HOUR_MS), iso(ANCHOR_MS + 1000 * HOUR_MS));
}

/** The parsed Web Bot Auth directory listing `keys`, each as `member` builds it (valid at ANCHOR
 * by default), with the revocation list's URL when given. The keys are registered, so an Origin
 * signs the directory it serves with them. */
export function wbaDirectory(
	keys: readonly KeyPair[],
	revocationUrl?: string,
	member: (x: string) => Record<string, unknown> = activeJwk,
): Record<string, unknown> {
	const members = keys.map((k) => {
		register(k);
		return member(encodeBase64Url(k.pub));
	});
	return JSON.parse(wbaFileJson(members, revocationUrl)) as Record<string, unknown>;
}

/** The parsed JWKS key document of `entries`. */
export function jwks(entries: Record<string, unknown>[]): Record<string, unknown> {
	return JSON.parse(jwksKeyDocJson(entries)) as Record<string, unknown>;
}

/** The parsed revocation list. */
export function revocations(asOf: string, revoked: string[]): Record<string, unknown> {
	return JSON.parse(revocationJson(asOf, revoked)) as Record<string, unknown>;
}

/** The parsed manifest of an Exchange at `endpoint`. */
export function manifest(endpoint?: string, ver: string | null = WellKnownManifestVersion): Record<string, unknown> {
	return JSON.parse(manifestJson(endpoint, ver)) as Record<string, unknown>;
}

/** A document the Origin serves: its value, or an Answer to serve a malformed one. */
type Doc = Record<string, unknown> | Answer | Responder;

/** A peer that serves the well-known documents (ADR-005 `origin`). */
export class Origin extends Peer {
	static async startOrigin(name: CastName = "publisher"): Promise<Origin> {
		return new Origin(await bind(name));
	}

	private serve(path: string, doc: Doc, headers: Record<string, string>): this {
		const served = doc instanceof Answer || typeof doc === "function" ? doc : Answer.json(doc, 200, headers);
		this.route(path, served);
		return this;
	}

	/** Serves the key directory, its response signed by every listed key a builder registered, or
	 * only by those whose `x` is in `signedBy` (none, for an unsigned response). */
	directory(doc: Doc, signedBy?: readonly string[]): this {
		if (doc instanceof Answer || typeof doc === "function") return this.serve(WBA_DIRECTORY_PATH, doc, {});
		const body = JSON.stringify(doc);
		this.route(WBA_DIRECTORY_PATH, async (req) =>
			Answer.bytes(body, 200, await signedDirectoryHeaders(req.header("host") ?? this.host, body, signedBy)),
		);
		return this;
	}

	/** Serves the endpoint manifest at the well-known path. */
	manifest(doc: Doc): this {
		return this.serve(WellKnownPath, doc, MANIFEST_HEADERS);
	}

	/** Serves the revocation list. */
	revocations(doc: Doc): this {
		return this.serve(REVOCATION_PATH, doc, {});
	}

	/** Serves the JWKS key document. */
	jwks(doc: Doc): this {
		return this.serve(JWKS_PATH, doc, {});
	}
}
