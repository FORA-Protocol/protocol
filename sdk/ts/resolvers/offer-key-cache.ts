// CachedOfferKeyResolver — the domain-keyed offer-signing-key cache that
// consolidates the Broker's offer-key resolver and an agent-side MCP adapter's
// offer-key cache into the SDK. It resolves an exchange DOMAIN
// (Offer.exchange) to that exchange's active Ed25519 offer-signing key, caching
// per domain with a TTL whose expiry is CLAMPED to the key's not_after, folding
// revocation screening into selection, and coalescing concurrent resolves for a
// domain into a single directory fetch. It IMPLEMENTS core/verifier.ts
// OfferKeyResolver (resolve(exchange) → Promise<key | undefined>), so
// createVerifier({ resolve }) injects it directly.
//
// It ASSEMBLES existing SDK primitives rather than reinventing them:
//   - activeEd25519KeyWithExpiryScreened (wba-keys.ts) — the revocation-aware
//     document-order active-key selector with the not_after to clamp against.
//   - the host-keyed TTL-cache + per-host single-flight shape mirrored from
//     EndpointResolverImpl (wellknown.ts).
//   - the SSRF-guarded fetch seam (http.ts), which the Node entry defaults the transport to.
//
// It reads the directory ITSELF, with the checks a directory has: https, no redirect, the
// directory media type, and only the keys that signed the response. A caller supplies the
// transport (`fetch`), never the read, so no directory a party did not publish reaches the
// selector. It screens each exchange's keys against that exchange's own revocation list, and
// fails closed (RevocationUnevaluated) when an anchored list cannot be read; the list is
// read on every directory read, which the TTL (at most five minutes) bounds. Failures
// surface as the resolvers' typed errors (DirectoryUnavailable, RevocationUnevaluated), which
// core/verifier.ts turns into the rejection of that one offer; a directory with no active,
// non-revoked key resolves to undefined. Mirrors Go's CachedOfferKeyResolver.

import type { OfferKeyResolver } from "../core/verifier.ts";
import { parseDirectoryRef } from "./directory-ref.ts";
import { fetchWBAFile, WBA_DIRECTORY_PATH } from "./documents.ts";
import { DirectoryUnavailable } from "./errors.ts";
import type { FetchLike } from "./fetch.ts";
import { activeEd25519KeyWithExpiryScreened } from "./wba-keys.ts";
import { RevocationBook } from "./wba-revocation.ts";

/** The per-domain cache TTL (5 min), matching the Go/Python resolver, and the longest an
 * option can ask for: the TTL bounds how stale a key's revocation answer can be. */
const DEFAULT_TTL_MS = 300_000;

/** The most domains the revocation book holds at once. The domain is off Offer.exchange, so
 * which entries appear is driven by incoming offers: an open-ended key space. */
const MAX_BOOKED_DIRECTORIES = 256;

/** Wires a {@link createCachedOfferKeyResolver}. `fetch` is REQUIRED. */
export interface CachedOfferKeyResolverOptions {
	/** The transport the directory and its revocation list are read through. REQUIRED. The
	 * Node entry defaults it to the SSRF-guarded transport; an edge runtime supplies its own,
	 * used as given and the caller's responsibility for the address check. Every check of the
	 * documents runs all the same. */
	fetch: FetchLike;
	/** Tightens how long a key, and the revocation answer it was selected under, is reused,
	 * in ms. Undefined, a value that is not positive and a value above 5 minutes all mean 5
	 * minutes. The stored entry's expiry is clamped to min(now+ttlMs, not_after). */
	ttlMs?: number;
	/** The cache-freshness + selection clock; undefined → Date.now. Tests inject. */
	now?: () => number;
}

/** The public face: the OfferKeyResolver core.Verifier resolves offer keys through. */
export type CachedOfferKeyResolver = OfferKeyResolver;

interface OfferKeyEntry {
	key: Uint8Array<ArrayBuffer>;
	exp: number;
}

/**
 * clampOfferKeyExpiry bounds a cache entry's expiry to the key's validity window:
 * the entry expires at min(nowMs+ttlMs, notAfterMs), so a key is never served past
 * its not_after even within the TTL. A pure helper (all epoch-ms) so the
 * tri-language clamp corpus replays the SAME arithmetic the resolver runs, not a
 * re-inlined copy that could silently drift.
 */
export function clampOfferKeyExpiry(nowMs: number, ttlMs: number, notAfterMs: number): number {
	return Math.min(nowMs + ttlMs, notAfterMs);
}

class CachedOfferKeyResolverImpl implements OfferKeyResolver {
	private readonly fetchFn: FetchLike;
	private readonly ttlMs: number;
	private readonly now: () => number;
	private readonly book: RevocationBook;
	private readonly cache = new Map<string, OfferKeyEntry>();
	private readonly flight = new Map<string, Promise<Uint8Array<ArrayBuffer> | undefined>>();

	constructor(opts: CachedOfferKeyResolverOptions) {
		// A missing transport is a programmer error, surfaced at CONSTRUCTION — never a
		// per-resolve failure.
		if (typeof opts.fetch !== "function") {
			throw new TypeError("CachedOfferKeyResolver requires a fetch transport");
		}
		this.fetchFn = opts.fetch;
		this.ttlMs = opts.ttlMs !== undefined && opts.ttlMs > 0 ? Math.min(opts.ttlMs, DEFAULT_TTL_MS) : DEFAULT_TTL_MS;
		this.now = opts.now ?? Date.now;
		this.book = new RevocationBook(opts.fetch, this.now, MAX_BOOKED_DIRECTORIES);
	}

	async resolve(exchange: string): Promise<Uint8Array<ArrayBuffer> | undefined> {
		const hit = this.cached(exchange);
		if (hit !== undefined) return hit;
		let flight = this.flight.get(exchange);
		if (!flight) {
			flight = this.fetchAndSelect(exchange);
			this.flight.set(exchange, flight);
		}
		try {
			return await flight;
		} finally {
			this.flight.delete(exchange);
		}
	}

	private cached(exchange: string): Uint8Array<ArrayBuffer> | undefined {
		const entry = this.cache.get(exchange);
		// Miss at or past the (clamped) expiry — hit strictly before it, so a key whose
		// clamped entry expires exactly at not_after is refetched at not_after (and then
		// fails closed, since it is no longer window-active). Matches the Go read check.
		if (!entry || this.now() >= entry.exp) return undefined;
		return entry.key;
	}

	private async fetchAndSelect(exchange: string): Promise<Uint8Array<ArrayBuffer> | undefined> {
		const hit = this.cached(exchange);
		if (hit !== undefined) return hit; // filled while we queued behind the flight
		const nowMs = this.now();
		const read = parseDirectoryRef(exchange);
		if (!read.ok) throw new DirectoryUnavailable(`offer directory ${exchange}`, { cause: read.refusal });
		const { base, host } = read.ref;
		const dir = await fetchWBAFile(this.fetchFn, base + WBA_DIRECTORY_PATH, { now: nowMs });
		await this.book.refresh(base, host, dir);
		this.book.admit(base, host, dir);
		// The selector screens by thumbprint alone; the host names whose list answers, so
		// the predicate never consults another party's list.
		const selected = await activeEd25519KeyWithExpiryScreened(dir, nowMs, (thumbprint) =>
			this.book.isRevoked(host, thumbprint),
		);
		if (selected === null) return undefined; // no active, non-revoked key
		// The decoded key bytes are ArrayBuffer-backed at runtime; the selector widens
		// them to ArrayBufferLike, so pin the generic (base64url.ts convention) to
		// satisfy OfferKeyResolver's Uint8Array<ArrayBuffer> contract under tsc --strict.
		const key = selected.key as Uint8Array<ArrayBuffer>;
		this.cache.set(exchange, { key, exp: clampOfferKeyExpiry(nowMs, this.ttlMs, selected.notAfter) });
		return key;
	}
}

/**
 * createCachedOfferKeyResolver builds a domain-keyed offer-key cache implementing
 * OfferKeyResolver. Throws TypeError when opts.fetch is missing; every other failure
 * surfaces at resolve() time as the resolvers' typed errors.
 */
export function createCachedOfferKeyResolver(opts: CachedOfferKeyResolverOptions): CachedOfferKeyResolver {
	return new CachedOfferKeyResolverImpl(opts);
}
