// The Node entry's resolver factories and document readers: the edge-safe ones, each with
// the transport defaulted the way it always has been. The edge-safe modules take `fetch`
// as a required option and import nothing Node-only; this module is the one place a
// default transport is chosen, so the Node-only undici client stays out of the edge
// entry's import graph.
//
// Which default a resolver takes follows its URL's PROVENANCE (see configuredOriginFetch in
// http.ts): a fixed, operator-chosen address takes the plain transport, a host another
// party named takes a guarded one.
//
// Every options type here also takes `ca` (TrustOptions): the roots the DEFAULT transport
// trusts in place of Node's store. Only the roots reach the transport (trustOf), never the
// rest of a face's options. An injected `fetch` is the caller's own and is used as given,
// so `ca` does not reach it.

import type {
	ReadDocumentOptions as BaseReadDocumentOptions,
	Document,
	KeyRevocationList,
	License,
	LicenseDocument,
	WBAFile,
	WellKnownManifest,
} from "./documents.ts";
import * as documents from "./documents.ts";
import type { FetchLike } from "./fetch.ts";
import { configuredOriginFetch, createGuardedFetch, guardedFetchFor } from "./http.ts";
import type {
	CachedOfferKeyResolverOptions as BaseCachedOfferKeyResolverOptions,
	CachedOfferKeyResolver,
} from "./offer-key-cache.ts";
import * as offerKeyCache from "./offer-key-cache.ts";
import type {
	WellKnownRequirementsOptions as BaseWellKnownRequirementsOptions,
	WellKnownRequirementsReader,
} from "./registration-requirements.ts";
import * as requirements from "./registration-requirements.ts";
import { type TrustOptions, trustOf } from "./trust.ts";
import type { WBAKeyResolverOptions as BaseWBAKeyResolverOptions, WBAKeyResolver } from "./wba.ts";
import * as wba from "./wba.ts";
import type {
	EndpointOptions as BaseEndpointOptions,
	WellKnownOptions as BaseWellKnownOptions,
	WellKnownEndpointResolver,
	WellKnownKeyResolver,
} from "./wellknown.ts";
import * as wellknown from "./wellknown.ts";

/** How a document reader dials. `fetch` defaults to createGuardedFetch(), built for the
 * call over the roots `ca` names. A `fetch` the caller supplies is used as given and is
 * the caller's responsibility (AGENTS.md, "SDK code"); whatever it is, the read requires
 * https on the first URL and on every redirect, follows at most five and none that
 * carries credentials, caps the body, keeps one deadline, and reads a key directory with
 * no redirect (fetchDocument). */
export type ReadDocumentOptions = Omit<BaseReadDocumentOptions, "fetch"> & {
	fetch?: FetchLike;
} & TrustOptions;

/** Options for the WBA resolver. `fetch` defaults to the SSRF-guarded transport: the
 * directory host comes from the request-supplied Signature-Agent and is fetched pre-auth
 * (matches the Go oracle). A `fetch` the caller supplies is used as given and is the
 * caller's responsibility (AGENTS.md, "SDK code"); the directory is still read over https
 * with no redirect, and the revocation list over https on every hop. */
export type WBAKeyResolverOptions = Omit<BaseWBAKeyResolverOptions, "fetch"> & {
	fetch?: FetchLike;
} & TrustOptions;

/** Options for the well-known key resolver. `fetch` defaults to the configured-origin
 * transport (configuredOriginFetch); the endpoint resolver's defaults to a guarded one (EndpointOptions). A
 * `fetch` the caller supplies is used as given and is the caller's responsibility
 * (AGENTS.md, "SDK code"); the JWKS read still requires https on every hop and caps the
 * redirects. */
export type WellKnownOptions = Omit<BaseWellKnownOptions, "fetch"> & {
	fetch?: FetchLike;
} & TrustOptions;

/** Options for the endpoint resolver. `fetch` defaults to the SSRF-guarded
 * createGuardedFetch(), built once per resolver. A `fetch` the caller supplies is used as
 * given and is the caller's responsibility (AGENTS.md, "SDK code"); the manifest read
 * still requires https on every hop and caps the redirects. */
export type EndpointOptions = Omit<BaseEndpointOptions, "fetch"> & {
	fetch?: FetchLike;
} & TrustOptions;

/** Options for the registration-requirements reader. `fetch` defaults to the SSRF-guarded
 * createGuardedFetch(), built once per reader. A `fetch` the caller supplies is used as
 * given and is the caller's responsibility (AGENTS.md, "SDK code"); the reader's manifest
 * read keeps https on every hop and its redirect cap. */
export type WellKnownRequirementsOptions = Omit<BaseWellKnownRequirementsOptions, "fetch"> & {
	fetch?: FetchLike;
} & TrustOptions;

/** Options for the offer-key cache. `fetch` defaults to the SSRF-guarded
 * createGuardedFetch(), built once per resolver. A `fetch` the caller supplies is used as
 * given and is the caller's responsibility for the transport (AGENTS.md, "SDK code"); every
 * check of the directory and its revocation list runs all the same: the directory is read
 * over https with no redirect, and the list over https on every hop. */
export type CachedOfferKeyResolverOptions = Omit<BaseCachedOfferKeyResolverOptions, "fetch"> & {
	fetch?: FetchLike;
} & TrustOptions;

/** `opts` with its transport defaulted: an injected `fetch` is used as given, and otherwise
 * `build` makes this face's default over the roots `opts` names (trustOf). */
function withDefaultFetch<O extends TrustOptions & { fetch?: FetchLike }>(
	opts: O,
	build: (trust: TrustOptions) => FetchLike,
): O & { fetch: FetchLike } {
	return { ...opts, fetch: opts.fetch ?? build(trustOf(opts)) };
}

/** documents.readManifest, the transport defaulted to createGuardedFetch(). */
export function readManifest(domain: string, opts: ReadDocumentOptions = {}): Promise<Document<WellKnownManifest>> {
	return documents.readManifest(domain, withDefaultFetch(opts, createGuardedFetch));
}

/** documents.readWBADirectory, the transport defaulted to createGuardedFetch(). */
export function readWBADirectory(urlOrDomain: string, opts: ReadDocumentOptions = {}): Promise<Document<WBAFile>> {
	return documents.readWBADirectory(urlOrDomain, withDefaultFetch(opts, createGuardedFetch));
}

/** documents.readRevocationList, the transport defaulted to createGuardedFetch(). */
export function readRevocationList(url: string, opts: ReadDocumentOptions = {}): Promise<Document<KeyRevocationList>> {
	return documents.readRevocationList(url, withDefaultFetch(opts, createGuardedFetch));
}

/** documents.readLicenseDocument, the transport defaulted to createGuardedFetch(). */
export function readLicenseDocument(license: License, opts: ReadDocumentOptions = {}): Promise<LicenseDocument> {
	return documents.readLicenseDocument(license, withDefaultFetch(opts, createGuardedFetch));
}

/** wba.createWBAKeyResolver, the transport defaulted to the SSRF-guarded one. */
export function createWBAKeyResolver(opts: WBAKeyResolverOptions = {}): WBAKeyResolver {
	return wba.createWBAKeyResolver(withDefaultFetch(opts, guardedFetchFor));
}

/** wellknown.createWellKnownKeyResolver, the transport defaulted to one that dials the
 * configured URL's origin with no address guard (the JWKS URL is fixed and operator-chosen)
 * and a redirect to another host or port through the guard. */
export function createWellKnownKeyResolver(url: string, opts: WellKnownOptions = {}): WellKnownKeyResolver {
	return wellknown.createWellKnownKeyResolver(
		url,
		withDefaultFetch(opts, (trust) => configuredOriginFetch(url, trust)),
	);
}

/** wellknown.createWellKnownEndpointResolver, the transport defaulted to
 * createGuardedFetch(). Its host is an Offer.exchange domain, so another party chose the
 * address and the provenance rule says guarded, as Go's NewWellKnownEndpointResolver does.
 * An injected `fetch` is used as given. */
export function createWellKnownEndpointResolver(opts: EndpointOptions = {}): WellKnownEndpointResolver {
	// Built ONCE per resolver, never per resolve: createGuardedFetch constructs a
	// dispatcher, so a per-resolve default would trade an unguarded dial for a socket
	// leak.
	return wellknown.createWellKnownEndpointResolver(withDefaultFetch(opts, createGuardedFetch));
}

/** requirements.createWellKnownRequirementsReader, the transport defaulted to
 * createGuardedFetch(). */
export function createWellKnownRequirementsReader(
	opts: WellKnownRequirementsOptions = {},
): WellKnownRequirementsReader {
	// Built ONCE per reader, never per read: createGuardedFetch constructs a
	// dispatcher, so a per-read default would trade an unguarded dial for a socket
	// leak.
	return requirements.createWellKnownRequirementsReader(withDefaultFetch(opts, createGuardedFetch));
}

/** offerKeyCache.createCachedOfferKeyResolver, the transport defaulted to
 * createGuardedFetch(): the exchange domain is signature-covered but attacker-influenceable,
 * and the read runs before the offer signature is checked. */
export function createCachedOfferKeyResolver(opts: CachedOfferKeyResolverOptions = {}): CachedOfferKeyResolver {
	return offerKeyCache.createCachedOfferKeyResolver(withDefaultFetch(opts, createGuardedFetch));
}
