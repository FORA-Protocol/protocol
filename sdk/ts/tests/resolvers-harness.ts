// Shared served-directory harness for the resolver integration suites
// (resolvers-wellknown.integration.test.ts + resolvers-wba.integration.test.ts).
//
// Per the FORA testing doctrine these resolvers are IO-BOUND, so the suites
// exercise them against a REAL in-process node:http server on 127.0.0.1:0 — never
// a mocked fetch. The suites inject a real fetch that reaches the loopback origin
// (loopbackFetch, httpsToLoopback below); only the clock (and the poll timer/seams) are
// injected for determinism. loopback-origin.ts
// stands up that real origin, and this module mints real Ed25519 keys.
//
// A key directory is served under the Web Bot Auth profile: its own media type and a
// response signed by every key it lists, for the authority it was fetched from. Every
// key this harness mints is registered by its public half, and the origin signs a
// served directory with the registered keys it lists. A listed key nobody registered
// is left unsigned, which a resolver treats as absent.

import { expect } from "vitest";

import { WBAFileSchema } from "../../../gen/ts/wire/schemas.ts";
import addressVectorsFile from "../../go/resolvers/testdata/ssrf-address-vectors.json";
import { signDirectoryResponse } from "../core/directory-response.ts";
import { WBA_DIRECTORY_MEDIA_TYPE } from "../resolvers/documents.ts";
import type { FetchLike } from "../resolvers/fetch.ts";
import { decodeBase64Url } from "../src/base64url.ts";
import { refusalReason } from "../src/refusal.ts";
import { thumbprint } from "../src/thumbprint.ts";
import { WellKnownManifestVersion } from "../src/wire.ts";
import expectedFailures from "./expected-failures.json";
import { toPlaintextLoopback } from "./loopback-harness.ts";

// Well-known paths the origin serves. The WBA directory path is the fixed Web
// Bot Auth path; the JWKS key doc and the endpoint manifest sit on distinct
// paths so the key face (fixed URL) and endpoint face (host-keyed fora.json)
// never collide.
export const WBA_DIR_PATH = "/.well-known/http-message-signatures-directory";
export const REVOCATION_PATH = "/.well-known/fora-key-revocations.json";
export const MANIFEST_PATH = "/.well-known/fora.json";
export const JWKS_PATH = "/keys.json";

/** A real Ed25519 key: raw 32-byte public key, its base64url `x`, its RFC 7638
 * thumbprint (the WBA keyid), and the private key a served directory is signed with.
 * Produced through the SDK's own thumbprint primitive so lookups match the port
 * byte-for-byte. */
export interface TestKey {
	rawPub: Uint8Array;
	x: string;
	tp: string;
	privKey: CryptoKey;
}

// Every key the harness minted, by its base64url public half, so a served directory is
// signed by the keys it lists.
const registered = new Map<string, TestKey>();

async function register(privKey: CryptoKey, x: string): Promise<TestKey> {
	const raw = decodeBase64Url(x);
	if (!raw) throw new Error("harness: could not decode JWK x");
	const key = { rawPub: raw, x, tp: await thumbprint(raw), privKey };
	registered.set(x, key);
	return key;
}

/** Mint a fresh Ed25519 key, derive its SDK thumbprint, and register it. */
export async function makeKey(): Promise<TestKey> {
	const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
	const jwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
	return register(kp.privateKey, jwk.x ?? "");
}

/** Register the key a 32-byte Ed25519 seed derives, for a directory another oracle
 * minted from a fixed seed. */
export async function registerSeed(seed: Uint8Array): Promise<TestKey> {
	const prefix = Uint8Array.from([
		0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
	]);
	const der = new Uint8Array(prefix.length + seed.length);
	der.set(prefix, 0);
	der.set(seed, prefix.length);
	const priv = await crypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, true, ["sign"]);
	const jwk = await crypto.subtle.exportKey("jwk", priv);
	return register(priv, jwk.x ?? "");
}

// The response-signature window: wide enough to contain every injected test clock.
const RESPONSE_CREATED = 1;
const RESPONSE_EXPIRES = 2 ** 40;

/** The headers a key directory response carries: the profile's media type and a
 * response signature by each listed key the harness registered (all of them, or only
 * those whose `x` is in `signedBy`), for `authority`. The signatures' window is the wide
 * default unless `window` gives one: a test of the clock a read judges them at signs for
 * a narrow one (unix seconds). */
export async function signedDirectoryHeaders(
	authority: string,
	body: string,
	signedBy?: readonly string[],
	window: { created: number; expires: number } = { created: RESPONSE_CREATED, expires: RESPONSE_EXPIRES },
): Promise<Record<string, string>> {
	const headers: Record<string, string> = { "content-type": WBA_DIRECTORY_MEDIA_TYPE };
	let listed: string[] = [];
	try {
		const doc = JSON.parse(body) as { keys?: Array<{ x?: string }> };
		listed = (doc.keys ?? []).map((k) => k.x ?? "");
	} catch {
		return headers;
	}
	const signers = listed
		.filter((x) => signedBy === undefined || signedBy.includes(x))
		.map((x) => registered.get(x))
		.filter((k): k is TestKey => k !== undefined)
		.map((k) => ({ privKey: k.privKey, keyid: k.tp }));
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

/** One JWK member of a WBA directory, snake_case exactly as the Go oracle emits
 * it via protojson (UseProtoNames). */
export function wbaJwk(x: string, notBefore: string, notAfter: string): Record<string, unknown> {
	return {
		kty: "OKP",
		crv: "Ed25519",
		use: "sig",
		alg: "EdDSA",
		x,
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
	return { kid, kty: "OKP", crv: "Ed25519", x };
}

/** Serialize a WellKnownManifest projection ({ver, role, endpoint}); omit
 * endpoint to model a valid-but-inert manifest, and pass `ver: null` to omit the
 * version member and model a manifest with no version at all. */
export function manifestJson(endpoint?: string, ver: string | null = WellKnownManifestVersion): string {
	const doc: Record<string, unknown> = { role: "ROLE_EXCHANGE" };
	if (ver !== null) doc.ver = ver;
	if (endpoint !== undefined) doc.endpoint = endpoint;
	return JSON.stringify(doc);
}

// Time constants shared by the suites. The anchor sits well inside the validity
// windows the active-key builders emit.
export const HOUR_MS = 3_600_000;
export const ANCHOR_MS = Date.UTC(2026, 4, 1, 12, 0, 0); // 2026-05-01T12:00:00Z

/** RFC3339-Z rendering of an epoch-ms instant. */
export function iso(ms: number): string {
	return new Date(ms).toISOString();
}

/** The unguarded transport the integration suites inject to reach the in-process
 * 127.0.0.1 origin. The SDK's DEFAULT transport is now SSRF-guarded (it refuses
 * loopback / private targets — see resolvers/ssrf.ts), which is exactly the
 * pre-auth SSRF lever these faces close. A test origin is loopback, so — like
 * the Go oracle's tests, which inject an httptest client — the suites inject
 * this bare global-fetch transport as the escape hatch, keeping the guard on the
 * production default while still exercising the resolver logic against a real
 * server. It is a REAL fetch, never a mock; only the clock/poll seams are stubbed. */
export const loopbackFetch = (url: string): Promise<{ status: number; text(): Promise<string> }> =>
	fetch(url) as unknown as Promise<{ status: number; text(): Promise<string> }>;

/** A real fetch for the WBA key resolver, which always requests a directory over
 * https: a bare host is prefixed with https:// and there is no option to fetch an https
 * origin any other way. The in-process origins listen in plaintext, so this routes an
 * https request for a 127.0.0.1 origin to that origin's plaintext listener, leaving the
 * host (and so the response signatures' @authority) unchanged. Every other URL is
 * fetched as given. A redirect: "manual" request is passed on, so the global fetch
 * answers a 3xx itself. Only the test dials plaintext; the resolver never builds an
 * http URL for an https reference. */
export const httpsToLoopback: FetchLike = (url, init) =>
	fetch(toPlaintextLoopback(url), init?.redirect === "manual" ? { redirect: "manual" } : {});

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
export function directory(keys: Record<string, unknown>[]): WBAFile {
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

/** Reports whether `err` is the address check's refusal, by the token in its cause chain:
 * every leg keeps it, the delivery leg too, which redacts the rest of its cause. */
export function refusedForAddress(err: unknown): boolean {
	return refusalReason(err) === "address_refused";
}

/** A refused row of the shared address corpus (ssrf-address-vectors.json, which the Go
 * oracle emits). */
export interface ReservedRow {
	name: string;
	addr: string;
	/** The outcome the row records. */
	outcome: string;
	/** The outcome this port's expected-failure file (expected-failures.json) lists for the
	 * row, or undefined when the port meets the row. */
	expected: string | undefined;
}

/** The outcome the expected-failure file lists for each address-corpus row it names. */
const EXPECTED_ADDRESS_OUTCOMES = new Map(
	expectedFailures.entries.filter((e) => e.row.startsWith("ssrf-address#")).map((e) => [e.row, e.outcome]),
);

/** Every refused row of the shared address corpus. */
export const RESERVED_ROWS: readonly ReservedRow[] = addressVectorsFile.vectors
	.filter((v) => v.outcome !== "accepted")
	.map((v) => ({ ...v, expected: EXPECTED_ADDRESS_OUTCOMES.get(`ssrf-address#${v.name}`) }));

/** `err` in the one outcome format of a corpus row (ADR-002): "accepted" when its cause
 * chain carries no refusal token, or "refused:<token>" with the token refusalReason reads. */
export function outcomeOf(err: unknown): string {
	const reason = refusalReason(err);
	return reason === "" ? "accepted" : `refused:${reason}`;
}

/** Assert that `outcome` refused the reserved `row` with the outcome its row records, or
 * the one the expected-failure file lists for it, by the token it carries. The file lists
 * the zoned literals, which the WHATWG URL parser refuses, so a URL or a redirect's
 * Location that carries one is refused as malformed and the address check never sees the
 * zone. */
export function expectReservedRefusal(row: ReservedRow, outcome: unknown): void {
	expect(outcomeOf(outcome), row.name).toBe(row.expected ?? row.outcome);
}

/** `addr` as the host of a URL: an IPv6 literal is bracketed, and a zone in it is written
 * the RFC 6874 way, its "%" escaped as "%25". */
export function urlHost(addr: string): string {
	return addr.includes(":") ? `[${addr.replaceAll("%", "%25")}]` : addr;
}

/** The relative Location of the hop at `path` in a redirect chain where /n redirects to
 * /(n-1), or undefined at /0, the end of the chain. */
export function countdownLocation(path: string): string | undefined {
	const n = Number.parseInt(path.slice(1), 10) || 0;
	return n > 0 ? `/${n - 1}` : undefined;
}
