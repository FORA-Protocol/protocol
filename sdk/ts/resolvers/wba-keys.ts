// Choosing the key a Web Bot Auth directory lists for a signature (see wba.ts).

import { parseWire } from "../../../gen/ts/wire/base.ts";
import { JsonWebKeySchema } from "../../../gen/ts/wire/schemas.ts";
import { decodeBase64UrlStrict } from "../src/base64url.ts";
import { ED25519_PUBLIC_KEY_BYTES, isLowOrderEd25519Key } from "../src/ed25519-key.ts";
import { thumbprint } from "../src/thumbprint.ts";
import type { WBAFile } from "./documents-types.ts";
import { DirectoryUnavailable } from "./errors.ts";

type WBAJwk = NonNullable<WBAFile["keys"]>[number];

/** The key in `file` whose RFC 7638 thumbprint equals `keyID` (locally computed),
 * or `undefined`. Keys with an undecodable `x` are skipped. */
export async function keyByThumbprint(file: WBAFile, keyID: string): Promise<WBAJwk | undefined> {
	for (const key of file.keys ?? []) {
		const pub = wbaPublicKey(key);
		if (!pub) continue;
		if ((await thumbprint(pub)) === keyID) return key;
	}
	return undefined;
}

/** Decode `key`'s Ed25519 public key, or `undefined` on any field/length fault or a key
 * that `thumbprint` refuses, one that is an encoding of a point of low order
 * (`low_order_key`), so no key resolver matches it and no active-key selector returns it. */
export function wbaPublicKey(key: WBAJwk): Uint8Array<ArrayBuffer> | undefined {
	// kty/crv are matched CASE-INSENSITIVELY — a deliberate lenient SDK convention
	// (RFC 7517/8037 specify the exact-case "OKP" / "Ed25519"); the three SDKs accept
	// any case identically so a case-varying directory resolves the SAME key.
	if (key.kty.toUpperCase() !== "OKP" || key.crv.toLowerCase() !== "ed25519") return undefined;
	// JWK OKP `x` is UNPADDED base64url (RFC 8037); reject padding / the standard
	// alphabet so this matches Go's base64.RawURLEncoding and the tri-language
	// selector picks the SAME key on a malformed-`x` directory.
	const raw = decodeBase64UrlStrict(key.x);
	if (!raw || raw.length !== ED25519_PUBLIC_KEY_BYTES || isLowOrderEd25519Key(raw)) return undefined;
	return raw;
}

/** One key of a JWK Set as JsonWebKeySchema decodes it, the type wbaPublicKey is checked
 * to accept. */
export type DecodedJwk = ReturnType<typeof JsonWebKeySchema.parse>;

/** One key of a JWK Set as served, parsed as a JsonWebKey through the wire-policy seam
 * (unknown members ignored) and decoded through wbaPublicKey, or `undefined` when either
 * refuses it. Every reader that takes a set's keys one at a time decodes each through it,
 * so one key that does not parse, such as one whose `x` is not a string, or that the
 * decoder refuses is that key's failure and not the set's. */
export function decodeJwk(entry: unknown): { key: DecodedJwk; pub: Uint8Array<ArrayBuffer> } | undefined {
	let parsed: ReturnType<typeof parseWire<DecodedJwk>>;
	try {
		parsed = parseWire<DecodedJwk>(JsonWebKeySchema, entry);
	} catch {
		// The wire policy throws on a lowerCamelCase member name: that key's failure too.
		return undefined;
	}
	if (!parsed.success) return undefined;
	const pub = wbaPublicKey(parsed.data);
	return pub ? { key: parsed.data, pub } : undefined;
}

/** Decode `key`'s public key; throws only for a key that already matched by
 * thumbprint (so the decode is known-good). */
export function publicKeyOf(key: WBAJwk): Uint8Array {
	const raw = wbaPublicKey(key);
	if (!raw) throw new DirectoryUnavailable("wba jwk decode");
	return raw;
}

/** First window-active, well-formed Ed25519 key (raw 32 bytes) from `directory`,
 * or `null`. Selects an identity's signing key BY DOCUMENT ORDER when its thumbprint
 * is not known ahead of time — complementing WBAKeyResolver, which matches a KNOWN
 * thumbprint. Iterates the directory's keys in document order and returns the FIRST
 * key that passes ALL of: window-active ([not_before, not_after) half-open covers
 * `now` (epoch-ms), both bounds RFC 3339-parseable — a missing/unparseable bound
 * makes the key inactive); `kty === "OKP"` and `crv === "Ed25519"` matched
 * CASE-INSENSITIVELY (a deliberate lenient SDK convention: RFC 7517/8037 specify the
 * exact-case "OKP" / "Ed25519", but all three SDKs accept any case IDENTICALLY so a
 * case-varying directory resolves the SAME key everywhere); and a present `x` that
 * base64url-decodes to exactly 32 bytes and does not encode a point of low order
 * (`wbaPublicKey`). Any key failing any check is skipped and iteration continues.
 *
 * The result is the first window-active key in document order — this SDK's
 * deterministic tie-break, NOT a normative "current" key: the protocol permits
 * several simultaneously-active keys during overlap rotation and defines no "first".
 *
 * `maxScan` is an OPTIONAL document-order bound. `undefined` (the default) scans the
 * WHOLE directory — unbounded, so a valid key at any position is reachable; a silent
 * cap would make a high-position key indistinguishable from "no active key" (a
 * DoS-by-directory-padding footgun). A defined bound caps the scan at
 * `Math.max(0, maxScan)` keys (0 or negative scans none); when a positive bound is
 * exhausted while more keys remain, the exhaustion is logged. Returns `null` when no
 * examined key qualifies (or `directory` is null/undefined). Byte-parity with the
 * Go `ActiveEd25519Key` / Python `active_ed25519_key` oracles.
 *
 * REVOCATION: this selector screens ONLY validity windows and key well-formedness —
 * it does NOT consult any revocation channel. A key that was emergency-revoked but
 * is still window-active in a (possibly CDN-cached) directory WILL be selected. A
 * caller on a VERIFICATION path MUST NOT trust the result until it has screened the
 * selected key's RFC 7638 thumbprint against the revocation list of the directory it
 * came from (`WBAKeyResolver.revoked` with that directory, or a snapshot of that
 * list); otherwise adopting this selector defeats emergency revocation. Prefer {@link activeEd25519KeyScreened},
 * which folds that screen into selection. This bare form is for non-verification
 * callers only. */
export function activeEd25519Key(directory: WBAFile, now: number, maxScan?: number): Uint8Array | null {
	return selectActiveEd25519Key(directory, now, maxScan)?.key ?? null;
}

/** Like {@link activeEd25519Key}, but ALSO returns the selected key's expiry.
 * Runs the IDENTICAL document-order selection and returns `{ key, notAfter }` for
 * the FIRST qualifying key — the raw 32 bytes plus the SAME `not_after` the window
 * check parsed, as epoch-ms (the module's time convention). A downstream caller
 * (e.g. an offer-key cache) clamps its cache TTL to `min(now + ttl, notAfter)` so
 * a cached key never outlives its validity window. `notAfter` is guaranteed
 * finite — selection required it (a key with a missing/unparseable bound is
 * inactive and skipped). Returns `null` when no examined key qualifies.
 * Byte-parity with the Go `ActiveEd25519KeyWithExpiry` / Python
 * `active_ed25519_key_with_expiry` oracles.
 *
 * REVOCATION: like {@link activeEd25519Key}, this bare form does NOT consult
 * revocation — it can return a window-active-but-revoked key. A VERIFICATION path
 * MUST screen the result, or use the revocation-aware
 * {@link activeEd25519KeyWithExpiryScreened} instead. */
export function activeEd25519KeyWithExpiry(
	directory: WBAFile,
	now: number,
	maxScan?: number,
): { key: Uint8Array; notAfter: number } | null {
	return selectActiveEd25519Key(directory, now, maxScan);
}

/** {@link activeEd25519Key} made REVOCATION-AWARE. Runs the same document-order
 * window + well-formedness selection but ALSO skips any key whose RFC 7638
 * thumbprint `revoked` reports true, so a window-active-but-revoked key is never
 * returned. It is the selector a VERIFICATION path adopts — folding the revoked-set
 * screen the bare {@link activeEd25519Key} leaves to the caller into selection
 * itself, so an emergency-revoked key still listed in a CDN-cached directory is
 * passed over for the next active, non-revoked key. `revoked` is REQUIRED: pass a
 * predicate over the revocation list of the directory being selected from (e.g.
 * `(tp) => wba.revoked(tp, directory)`) or, for a caller with no revocation channel,
 * an explicit `() => false` to make the waiver visible. It is ASYNC because screening computes each candidate's RFC 7638
 * thumbprint (the SAME `crypto.subtle` primitive `WBAKeyResolver.resolve` keys on).
 * Returns `null` when no examined, non-revoked key qualifies. */
export async function activeEd25519KeyScreened(
	directory: WBAFile,
	now: number,
	revoked: (thumbprint: string) => boolean,
	maxScan?: number,
): Promise<Uint8Array | null> {
	return (await selectActiveEd25519KeyScreened(directory, now, revoked, maxScan))?.key ?? null;
}

/** {@link activeEd25519KeyWithExpiry} made REVOCATION-AWARE (see
 * {@link activeEd25519KeyScreened}): the same selection, plus a skip of any key whose
 * RFC 7638 thumbprint `revoked` reports true, returned with the selected key's
 * `notAfter` for cache-TTL clamping. `revoked` is REQUIRED; ASYNC for the same
 * thumbprint reason. Returns `null` when no examined, non-revoked key qualifies. */
export async function activeEd25519KeyWithExpiryScreened(
	directory: WBAFile,
	now: number,
	revoked: (thumbprint: string) => boolean,
	maxScan?: number,
): Promise<{ key: Uint8Array; notAfter: number } | null> {
	return selectActiveEd25519KeyScreened(directory, now, revoked, maxScan);
}

/** Shared REVOCATION-AWARE selector behind the two screened faces: the FIRST
 * window-active, well-formed, non-revoked Ed25519 key in document order (cap
 * `maxScan`), as `{ key, notAfter }`, or `null`. Mirrors {@link selectActiveEd25519Key}
 * with the added thumbprint-revocation skip; async because the thumbprint is. */
async function selectActiveEd25519KeyScreened(
	directory: WBAFile,
	now: number,
	revoked: (thumbprint: string) => boolean,
	maxScan?: number,
): Promise<{ key: Uint8Array; notAfter: number } | null> {
	const { scanned, keys } = scanWindow(directory, maxScan);
	for (const candidate of activeKeys(scanned, now)) {
		// Revocation screen: skip a window-active key whose thumbprint is revoked, so an
		// emergency-revoked key still listed in a CDN-cached directory is never selected.
		if (revoked(await thumbprint(candidate.key))) continue;
		return candidate;
	}
	logScanExhaustion(maxScan, keys.length);
	return null;
}

/** Shared selector behind the two active-key faces: the FIRST window-active,
 * well-formed Ed25519 key in document order (UNBOUNDED by default; `maxScan`
 * optionally caps it), as `{ key, notAfter }` (notAfter epoch-ms), or `null`.
 * `activeEd25519Key` drops the expiry; `activeEd25519KeyWithExpiry` returns it.
 * `notAfter` reuses the SAME `Date.parse` {@link keyActiveAt} used, so the two faces
 * never disagree on the selected key. */
function selectActiveEd25519Key(
	directory: WBAFile,
	now: number,
	maxScan?: number,
): { key: Uint8Array; notAfter: number } | null {
	const { scanned, keys } = scanWindow(directory, maxScan);
	const first = activeKeys(scanned, now).next();
	if (!first.done) return first.value;
	logScanExhaustion(maxScan, keys.length);
	return null;
}

/** The window-active, well-formed Ed25519 keys of `scanned`, in document order, each with its
 * `notAfter`; lazy, so a selector that stops at the first never reads the rest. */
function* activeKeys(scanned: WBAJwk[], now: number): Generator<{ key: Uint8Array; notAfter: number }> {
	for (const key of scanned) {
		if (!keyActiveAt(key, now)) continue;
		const raw = wbaPublicKey(key);
		if (!raw) continue;
		// not_after is guaranteed finite: keyActiveAt above rejects any key whose
		// window bounds do not parse, so the selected key always has one.
		const notAfter = parseRfc3339Ms(key.not_after);
		if (Number.isNaN(notAfter)) continue; // unreachable: keyActiveAt required a parseable bound
		yield { key: raw, notAfter };
	}
}

/** Resolve the document-order scan window shared by both selectors. A null/undefined
 * `directory` is guarded (empty scan, never a throw), matching Go's nil guard.
 * `maxScan` undefined scans EVERY key (unbounded); a defined bound caps the scan at
 * `Math.max(0, maxScan)` keys — 0 or negative scans none, matching Go's clamp-to-zero
 * and Python's `keys[: max(0, n)]`. Returns the full key list too so the caller can
 * detect bounded exhaustion. */
function scanWindow(directory: WBAFile, maxScan?: number): { scanned: WBAJwk[]; keys: WBAJwk[] } {
	const keys = directory?.keys ?? [];
	const scanned = maxScan === undefined ? keys : keys.slice(0, Math.max(0, maxScan));
	return { scanned, keys };
}

/** Bounded-scan exhaustion signal: a positive explicit bound was exhausted while the
 * directory held MORE keys than the bound, so a valid key beyond the cap is
 * unreachable. Warn rather than let a bounded miss masquerade as a genuine "no active
 * key" — the DoS-by-padding footgun the unbounded default avoids. */
function logScanExhaustion(maxScan: number | undefined, totalKeys: number): void {
	if (maxScan !== undefined && maxScan > 0 && maxScan < totalKeys) {
		console.warn(
			`active-key scan hit explicit max_scan bound without selecting a key; a valid key beyond the cap is unreachable (max_scan=${maxScan}, total_keys=${totalKeys})`,
		);
	}
}

/** Parse an RFC 3339 instant to epoch-ms, REQUIRING an explicit UTC offset
 * (`Z`/`z` or `±HH:MM`). An offset-less string — which bare `Date.parse` would
 * silently interpret in the host's LOCAL zone — returns `NaN`, so the key is
 * treated as inactive. This keeps parity with Go's time.Parse(time.RFC3339) and
 * Python's offset-required `_parse_rfc3339`, both of which reject an offset-less
 * bound rather than guessing a zone. */
function parseRfc3339Ms(value: string | undefined): number {
	if (!value) return Number.NaN;
	// RFC 3339 mandates a time-offset after the time component: 'Z'/'z' or ±HH:MM.
	if (!/([Zz]|[+-]\d{2}:\d{2})$/.test(value)) return Number.NaN;
	return Date.parse(value);
}

/** Whether `now` (epoch-ms) is inside `key`'s [not_before, not_after) half-open
 * window. A missing/unparseable/offset-less bound makes the key inactive —
 * validity must be explicit. */
export function keyActiveAt(key: WBAJwk, now: number): boolean {
	const notBefore = parseRfc3339Ms(key.not_before);
	const notAfter = parseRfc3339Ms(key.not_after);
	if (Number.isNaN(notBefore) || Number.isNaN(notAfter)) return false;
	return now >= notBefore && now < notAfter;
}
