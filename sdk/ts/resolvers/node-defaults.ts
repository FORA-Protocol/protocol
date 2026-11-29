// The Node entry's resolver factories and document readers: the edge-safe ones, each with
// the transport defaulted the way it always has been. The edge-safe modules take `fetch`
// as a required option and import nothing Node-only; this module is the one place a
// default transport is chosen, so the Node-only undici client stays out of the edge
// entry's import graph.
//
// Which default a resolver takes follows its URL's PROVENANCE (see defaultFetch in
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
import { defaultFetchFor, guardedFetchFor, guardedFetchFromEnv } from "./http.ts";
import type {
	WBAOfferDirectoryFetchOptions as BaseWBAOfferDirectoryFetchOptions,
	OfferDirectoryFetch,
} from "./offer-key-cache.ts";
import * as offerKeyCache from "./offer-key-cache.ts";
import type {
	WellKnownRequirementsOptions as BaseWellKnownRequirementsOptions,
	WellKnownRequirementsReader,
} from "./registration-requirements.ts";
import * as requirements from "./registration-requirements.ts";
import { type TrustRoots, trustOf } from "./trust.ts";
import type { WBAKeyResolverOptions as BaseWBAKeyResolverOptions, WBAKeyResolver } from "./wba.ts";
import * as wba from "./wba.ts";
import type {
	EndpointOptions as BaseEndpointOptions,
	WellKnownOptions as BaseWellKnownOptions,
	WellKnownEndpointResolver,
	WellKnownKeyResolver,
} from "./wellknown.ts";
import * as wellknown from "./wellknown.ts";

/** How a document reader dials. `fetch` defaults to guardedFetchFromEnv(), built for
 * the call over the roots `ca` names. */
export type ReadDocumentOptions = Omit<BaseReadDocumentOptions, "fetch"> & {
	fetch?: FetchLike;
	ca?: TrustRoots;
};

/** Options for the WBA resolver. `fetch` defaults to the SSRF-guarded transport: the
 * directory host comes from the request-supplied Signature-Agent and is fetched
 * pre-auth (matches the Go oracle). */
export type WBAKeyResolverOptions = Omit<BaseWBAKeyResolverOptions, "fetch"> & {
	fetch?: FetchLike;
	ca?: TrustRoots;
};

/** Options for the well-known key resolver. `fetch` defaults to the plain transport
 * (defaultFetch); the endpoint resolver's defaults to a guarded one (EndpointOptions). */
export type WellKnownOptions = Omit<BaseWellKnownOptions, "fetch"> & {
	fetch?: FetchLike;
	ca?: TrustRoots;
};

/** Options for the endpoint resolver. `fetch` defaults to the SSRF-guarded
 * guardedFetchFromEnv(), built once per resolver. */
export type EndpointOptions = Omit<BaseEndpointOptions, "fetch"> & {
	fetch?: FetchLike;
	ca?: TrustRoots;
};

/** Options for the registration-requirements reader. `fetch` defaults to the
 * SSRF-guarded guardedFetchFromEnv(), built once per reader. */
export type WellKnownRequirementsOptions = Omit<BaseWellKnownRequirementsOptions, "fetch"> & {
	fetch?: FetchLike;
	ca?: TrustRoots;
};

/** Options for createWBAOfferDirectoryFetch. `fetch` defaults to the SSRF-guarded
 * guardedFetchFromEnv(), built once per fetcher. */
export type WBAOfferDirectoryFetchOptions = Omit<BaseWBAOfferDirectoryFetchOptions, "fetch"> & {
	fetch?: FetchLike;
	ca?: TrustRoots;
};

/** documents.readManifest, the transport defaulted to guardedFetchFromEnv(). */
export function readManifest(domain: string, opts: ReadDocumentOptions = {}): Promise<Document<WellKnownManifest>> {
	return documents.readManifest(domain, { ...opts, fetch: opts.fetch ?? guardedFetchFromEnv(trustOf(opts)) });
}

/** documents.readWBADirectory, the transport defaulted to guardedFetchFromEnv(). */
export function readWBADirectory(urlOrDomain: string, opts: ReadDocumentOptions = {}): Promise<Document<WBAFile>> {
	return documents.readWBADirectory(urlOrDomain, { ...opts, fetch: opts.fetch ?? guardedFetchFromEnv(trustOf(opts)) });
}

/** documents.readRevocationList, the transport defaulted to guardedFetchFromEnv(). */
export function readRevocationList(url: string, opts: ReadDocumentOptions = {}): Promise<Document<KeyRevocationList>> {
	return documents.readRevocationList(url, { ...opts, fetch: opts.fetch ?? guardedFetchFromEnv(trustOf(opts)) });
}

/** documents.readLicenseDocument, the transport defaulted to guardedFetchFromEnv(). */
export function readLicenseDocument(license: License, opts: ReadDocumentOptions = {}): Promise<LicenseDocument> {
	return documents.readLicenseDocument(license, { ...opts, fetch: opts.fetch ?? guardedFetchFromEnv(trustOf(opts)) });
}

/** wba.createWBAKeyResolver, the transport defaulted to the SSRF-guarded one. */
export function createWBAKeyResolver(opts: WBAKeyResolverOptions = {}): WBAKeyResolver {
	return wba.createWBAKeyResolver({ ...opts, fetch: opts.fetch ?? guardedFetchFor(trustOf(opts)) });
}

/** wellknown.createWellKnownKeyResolver, the transport defaulted to the plain one: the
 * JWKS URL is fixed and operator-chosen. */
export function createWellKnownKeyResolver(url: string, opts: WellKnownOptions = {}): WellKnownKeyResolver {
	return wellknown.createWellKnownKeyResolver(url, { ...opts, fetch: opts.fetch ?? defaultFetchFor(trustOf(opts)) });
}

/** wellknown.createWellKnownEndpointResolver, the transport defaulted to
 * guardedFetchFromEnv(). Its host is an Offer.exchange domain, so another party chose the
 * address and the provenance rule says guarded, as Go's NewWellKnownEndpointResolver does.
 * An injected `fetch` is used as given. */
export function createWellKnownEndpointResolver(opts: EndpointOptions = {}): WellKnownEndpointResolver {
	// Built ONCE per resolver, never per resolve: guardedFetchFromEnv constructs a
	// dispatcher, so a per-resolve default would trade an unguarded dial for a socket
	// leak.
	return wellknown.createWellKnownEndpointResolver({
		...opts,
		fetch: opts.fetch ?? guardedFetchFromEnv(trustOf(opts)),
	});
}

/** requirements.createWellKnownRequirementsReader, the transport defaulted to
 * guardedFetchFromEnv(). */
export function createWellKnownRequirementsReader(
	opts: WellKnownRequirementsOptions = {},
): WellKnownRequirementsReader {
	// Built ONCE per reader, never per read: guardedFetchFromEnv constructs a
	// dispatcher, so a per-read default would trade an unguarded dial for a socket
	// leak.
	return requirements.createWellKnownRequirementsReader({
		...opts,
		fetch: opts.fetch ?? guardedFetchFromEnv(trustOf(opts)),
	});
}

/** offerKeyCache.createWBAOfferDirectoryFetch, the transport defaulted to
 * guardedFetchFromEnv(). */
export function createWBAOfferDirectoryFetch(opts: WBAOfferDirectoryFetchOptions = {}): OfferDirectoryFetch {
	return offerKeyCache.createWBAOfferDirectoryFetch({
		...opts,
		fetch: opts.fetch ?? guardedFetchFromEnv(trustOf(opts)),
	});
}
