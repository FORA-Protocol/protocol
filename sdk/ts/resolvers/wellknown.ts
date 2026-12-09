// The two well-known fetching faces: WellKnownKeyResolver (one fixed JWKS URL,
// kid-keyed) and WellKnownEndpointResolver (host-keyed fora.json → endpoint).
// Both port the Go oracle's lazy-fetch + TTL-cache + single-flight coalescing and
// its fail-closed taxonomy: a fetch/decode failure throws DirectoryUnavailable;
// an unknown kid is `undefined`; a manifest whose `ver` is not a recognised major
// (or is absent) throws ManifestVersionRefused before anything else is read — on
// the endpoint face only, the key face reads a JWKS document that carries no
// manifest version; a manifest with no endpoint throws NoEndpoint.

import { endpointRefusal } from "../src/endpoint-rule.ts";
import { invalidHost } from "../src/host-ref.ts";
import { isBareDomain } from "../src/hosts.ts";
import { manifestVersionRefusal } from "../src/wire.ts";
import { DEFAULT_KEY_TTL_MS, positiveOr } from "./cache-ttl.ts";
import { fetchManifest, manifestURL } from "./documents.ts";
import { DirectoryUnavailable, EndpointRefused, ManifestVersionRefused, NoEndpoint } from "./errors.ts";
import { type FetchLike, fetchStrict } from "./fetch.ts";
import { ed25519KeysFromJwks } from "./jwks.ts";
import { SingleFlight } from "./single-flight.ts";

/** Options for the well-known fetching resolvers. `now` is epoch-ms; tests inject
 * it for deterministic TTL expiry. `fetch` is required here. The Node entry's
 * factories default it by the URL's provenance: the key resolver's fixed,
 * operator-chosen JWKS URL to the configured-origin transport (configuredOriginFetch), the endpoint
 * resolver's request-derived host to the SSRF-guarded createGuardedFetch(). A `fetch`
 * supplied here is used as given; both reads still require https on every hop and cap
 * the redirects. */
export interface WellKnownOptions {
	ttlMs?: number;
	now?: () => number;
	fetch: FetchLike;
	/** Trust allowlist: a keyid (key resolver) or host (endpoint resolver) the
	 * allowlist rejects never reaches the network. */
	allow?: (id: string) => boolean;
}

/** Options for the endpoint resolver. The manifest is always read over https. */
export type EndpointOptions = WellKnownOptions;

/** The well-known JWKS key face. */
export interface WellKnownKeyResolver {
	resolve(keyid: string): Promise<Uint8Array | undefined>;
}

/** The host-keyed endpoint face. */
export interface WellKnownEndpointResolver {
	resolveEndpoint(host: string): Promise<string>;
}

/** Lazily fetch the JWKS at `url`, cache resolved keys with a TTL. */
export function createWellKnownKeyResolver(url: string, opts: WellKnownOptions): WellKnownKeyResolver {
	return new KeyResolverImpl(url, opts);
}

/** Host-keyed resolver of an Exchange domain → its self-advertised endpoint. */
export function createWellKnownEndpointResolver(opts: EndpointOptions): WellKnownEndpointResolver {
	return new EndpointResolverImpl(opts);
}

/** What both faces read of their options: the transport, the cache TTL, the clock and the allowlist. */
abstract class WellKnownResolver {
	protected readonly fetchFn: FetchLike;
	protected readonly ttlMs: number;
	protected readonly now: () => number;
	protected readonly allow: ((id: string) => boolean) | undefined;

	constructor(opts: WellKnownOptions) {
		this.fetchFn = opts.fetch;
		this.ttlMs = positiveOr(opts.ttlMs, DEFAULT_KEY_TTL_MS);
		this.now = opts.now ?? Date.now;
		this.allow = opts.allow;
	}
}

class KeyResolverImpl extends WellKnownResolver implements WellKnownKeyResolver {
	private cache = new Map<string, Uint8Array>();
	private cacheExp = 0;
	private readonly refreshing = new SingleFlight<string, void>();

	constructor(
		private readonly url: string,
		opts: WellKnownOptions,
	) {
		super(opts);
	}

	async resolve(keyid: string): Promise<Uint8Array | undefined> {
		if (this.allow && !this.allow(keyid)) return undefined;
		const hit = this.cachedKey(keyid);
		if (hit) return hit;
		await this.refresh();
		return this.cachedKey(keyid);
	}

	private cachedKey(keyid: string): Uint8Array | undefined {
		if (this.now() > this.cacheExp) return undefined;
		return this.cache.get(keyid);
	}

	private async refresh(): Promise<void> {
		if (this.now() <= this.cacheExp) return; // another refresh won the race
		await this.refreshing.run("", () => this.doRefresh());
	}

	private async doRefresh(): Promise<void> {
		const body = await fetchStrict(this.fetchFn, this.url);
		let parsed: unknown;
		try {
			parsed = JSON.parse(body);
		} catch (err) {
			throw new DirectoryUnavailable(`jwks decode ${this.url}`, { cause: err });
		}
		this.cache = ed25519KeysFromJwks(parsed);
		this.cacheExp = this.now() + this.ttlMs;
	}
}

interface EndpointEntry {
	endpoint: string;
	exp: number;
}

class EndpointResolverImpl extends WellKnownResolver implements WellKnownEndpointResolver {
	private readonly cache = new Map<string, EndpointEntry>();
	private readonly flight = new SingleFlight<string, string>();

	async resolveEndpoint(host: string): Promise<string> {
		// Checked BEFORE the allow overlay and before the cache. The fetch URL is
		// built by concatenation, so a value carrying a path or a query would choose
		// WHAT gets fetched rather than merely where from — and the raw string is the
		// cache key, so admitting one would also put it in a shared map.
		//
		// The rule is the wire's host rule, isBareDomain, the one Go's ParseHost applies:
		// a trailing root dot, an underscore and a bracketed IPv6 literal are hosts a URL
		// can hold, and none of them is a host as the wire carries one.
		//
		// A fault in the CALLER's value, not a verdict on the Exchange's answer, so it is
		// the invalid_host refusal, the one a reference that cannot be read at all throws
		// too. EndpointRefused stays what it says: the manifest was read and its answer is
		// unusable.
		//
		// Built by the shared constructor rather than by hand, because it redacts: a value
		// that carries a credential, user:pass@exchange.example, is refused here, and a
		// message written out here would name the credential.
		if (!isBareDomain(host)) {
			throw invalidHost(host, "not a bare domain");
		}
		if (this.allow && !this.allow(host)) throw new NoEndpoint(`host ${host} not allowed`);
		const hit = this.cached(host);
		if (hit !== undefined) return hit;
		return this.flight.run(host, () => this.fetchEndpoint(host));
	}

	private cached(host: string): string | undefined {
		const entry = this.cache.get(host);
		if (!entry || this.now() > entry.exp) return undefined;
		return entry.endpoint;
	}

	private async fetchEndpoint(host: string): Promise<string> {
		const hit = this.cached(host);
		if (hit !== undefined) return hit; // filled while we queued behind the flight lock
		// The manifest is read where every reader of it reads it, leniently: an unknown
		// member is a newer minor version, not a reason to stop routing.
		const { doc } = await fetchManifest(this.fetchFn, manifestURL(host));
		// The document version gate runs before the endpoint is so much as looked
		// at, and never caches: the next resolve fetches again.
		const versionRefusal = manifestVersionRefusal((doc as { ver?: unknown } | null)?.ver);
		if (versionRefusal !== undefined) {
			throw new ManifestVersionRefused(versionRefusal.message, { cause: versionRefusal });
		}
		const endpoint = (doc as { endpoint?: unknown }).endpoint;
		if (typeof endpoint !== "string" || endpoint === "") {
			throw new NoEndpoint(`host=${host}`);
		}
		// Vetted BEFORE it is cached, so a refused endpoint is not held for the TTL
		// and then served to every later caller out of memory.
		const refusal = endpointRefusal(host, endpoint);
		if (refusal !== undefined) {
			throw new EndpointRefused(refusal.message, { cause: refusal });
		}
		this.cache.set(host, { endpoint, exp: this.now() + this.ttlMs });
		return endpoint;
	}
}
