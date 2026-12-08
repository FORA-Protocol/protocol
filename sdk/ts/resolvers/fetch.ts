// The transport contract the fetching resolvers share, and the reads built on it: the
// injected FetchLike, the response shape it answers with, and the one GET every document
// read goes through. Edge-safe: nothing here imports a Node module or touches a Node
// global, so the edge entry (resolvers/edge.ts) and a Workers, Fastly or Deno runtime can
// use it with any fetch-compatible callable. The Node-only transports that default it, the
// undici client with the dial-time SSRF guard, live in resolvers/http.ts.
//
// The read owns its own bounds, whatever transport is injected, as Go's and Python's
// readers do: a body cap, one deadline for the whole read, the redirect cap and the scheme
// of every hop. What the transport owns is the address: which hosts it will dial at all
// (the SSRF guard and DNS pinning the Node default carries) and TLS. An edge runtime that
// injects its own fetch keeps that part, and gets the rest from here.
//
// None of it needs AbortController, which Fastly Compute's runtime does not have: the
// deadline is a timer the read races, and a signal reaches the transport only where the
// runtime can make one.

import { isRedirectClass } from "../src/http-status.ts";
import { RefusalError } from "../src/refusal.ts";
import { DirectoryUnavailable, DocumentNotFound, RedirectRefused } from "./errors.ts";
import {
	answerOf,
	discardBody,
	type FetchResponse,
	type ReadDeadline,
	readCapped,
	startDeadline,
} from "./fetch-read.ts";
import { type RedirectStep, redirectStep, redirectTarget } from "./redirect.ts";
import { malformedURLRefusal, schemeGuardAllows, schemeRefusal } from "./ssrf.ts";

export type { FetchBodyReader, FetchResponse } from "./fetch-read.ts";
export { DOCUMENT_READ_TIMEOUT_MS, MAX_DOC_BYTES } from "./fetch-read.ts";

// Lenient UTF-8, as Node's Buffer#toString decodes: an invalid sequence becomes U+FFFD
// and a leading byte-order mark is kept, so a body that starts with one still fails
// JSON.parse rather than being silently accepted.
const LENIENT_UTF8 = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });

/** decodeUtf8 decodes `bytes` as lenient UTF-8, byte-order mark kept. */
export function decodeUtf8(bytes: Uint8Array): string {
	return LENIENT_UTF8.decode(bytes);
}

/** What a read asks of the transport beyond the URL: a WHATWG RequestInit subset.
 * Every document read passes `redirect: "manual"` — the read follows a redirect itself,
 * vetting each hop, and a key directory is never fetched through one — and, where the
 * runtime has AbortController, a `signal` the read aborts at its deadline. Fastly Compute
 * has none, so there the transport is never told to stop, and the read ends at its
 * deadline all the same. The shipped transports honour both members, and the global
 * fetch reads the same ones. */
export interface FetchInit {
	redirect?: "follow" | "manual";
	signal?: AbortSignal;
}

/** An injected HTTP GET. The edge entry (@fora-protocol/sdk/resolvers/edge) has no
 * default and every reader there takes one; the Node entry
 * (@fora-protocol/sdk/resolvers) defaults to its SSRF-guarded undici transport. A
 * FetchLike that ignores `init` still cannot widen what a read accepts: the read fetches
 * only https URLs, the first and every redirect it follows itself, refuses a response
 * marked `redirected`, bounds the body itself, and gives up at its deadline whether or
 * not the transport stops, or was handed a signal at all. */
export type FetchLike = (url: string, init?: FetchInit) => Promise<FetchResponse>;

/** One document as it was served: its bytes, the media type it was labelled with, and
 * its response headers. */
export interface Fetched {
	/** The URL the read was asked for, whatever redirects it followed. */
	url: string;
	body: Uint8Array;
	/** The Content-Type essence (type/subtype), lowercased, parameters stripped;
	 * undefined when the response carried none. */
	mediaType: string | undefined;
	/** A response header's value, or null when absent. A key directory's response
	 * signatures are read through it. */
	header?: (name: string) => string | null;
}

/** The type/subtype of a Content-Type value, lowercased, parameters dropped. */
export function mediaTypeEssence(header: string | null | undefined): string | undefined {
	if (header === null || header === undefined) return undefined;
	const essence = (header.split(";", 1)[0] ?? "").trim().toLowerCase();
	return essence === "" ? undefined : essence;
}

/** The failure of a read whose redirect step `step` refused: DirectoryUnavailable, naming
 * the read and the reason, caused by the refusal, whichever read took the step. */
function refusedStep(step: Extract<RedirectStep, { kind: "refuse" }>, url: string): DirectoryUnavailable {
	return new DirectoryUnavailable(`${step.reason} for ${url}`, { cause: step.refusal });
}

/** The failure of an answer the read does not take: a 3xx on a key-directory read
 * (`noRedirect`), which is RedirectRefused unless its Location does not parse, or an answer
 * the transport reached by following a redirect it was asked not to follow. */
function unfollowedRedirect(resp: FetchResponse, current: URL, url: string, noRedirect: boolean): Error {
	if (!noRedirect) return new DirectoryUnavailable(`the transport followed a redirect it was asked not to: ${url}`);
	const target = redirectTarget(current, resp.status, resp.headers?.get("location"));
	if (target.kind === "refuse") return refusedStep(target, url);
	return new RedirectRefused(`a key directory is never fetched through a redirect: ${url}`);
}

/** GET `url` and return the body, its media type and its headers. A transport failure
 * or a non-200 status throws DirectoryUnavailable (fail-closed halt) — the taxonomy a
 * composite relies on to distinguish an outage from an unknown key — and a 404 throws its
 * subclass DocumentNotFound, so a caller can tell an absent document from an
 * unreachable one. A blocked SSRF target and a body past the cap are transport failures
 * and surface the same way (never a valid empty doc). So does any other failure of the
 * read, its setup included: every error is a DirectoryUnavailable whose cause is the
 * error that ended the read. The one GET every document read shares, and the place its
 * bounds are enforced, whatever transport `fetchFn` is:
 *
 *  - the body is read up to MAX_DOC_BYTES and refused past it, never truncated;
 *  - the whole read, every hop and the body included, ends at DOCUMENT_READ_TIMEOUT_MS,
 *    on a runtime with AbortController or without one;
 *  - only https URLs are fetched, the first one included;
 *  - a redirect is followed by the read itself, never by the transport, through
 *    redirectStep (redirect.ts), the step the Node transports' own follower takes too: at most
 *    MAX_REDIRECTS hops, a relative Location resolved against the current URL, and a
 *    hop refused when it leaves https (a step down to plaintext http included) or
 *    carries credentials;
 *  - `noRedirect` is set for a key directory, which is never fetched through a redirect:
 *    its address is the origin its signer committed to, and a redirect would hand key
 *    lookup to another one, so any 3xx fails the read as RedirectRefused, a subclass of
 *    DirectoryUnavailable that names the read and never the Location, except a redirect
 *    whose Location does not parse, which fails as malformed_url (redirectTarget), as
 *    every read reports it.
 *
 * A response the transport marks `redirected` is refused either way, as RedirectRefused on
 * a key-directory read: the read asked it not to follow, so the hops it took were never
 * vetted here. */
export async function fetchDocument(
	fetchFn: FetchLike,
	url: string,
	opts: { noRedirect?: boolean } = {},
): Promise<Fetched> {
	let deadline: ReadDeadline | undefined;
	try {
		deadline = startDeadline(url);
		let target = url;
		let current = documentURL(url);
		let followed = 0;
		for (;;) {
			const resp = await deadline.before(answerOf(fetchFn(target, readInit(deadline.signal)), deadline.onExpiry));
			refuseUnfollowable(resp, current, url, opts.noRedirect === true);
			const step = redirectStep(current, resp.status, resp.headers?.get("location"), followed);
			if (step.kind === "refuse") {
				discardBody(resp);
				throw refusedStep(step, url);
			}
			if (step.kind === "follow") {
				discardBody(resp);
				followed += 1;
				current = step.next;
				target = current.href;
				continue;
			}
			refuseStatus(resp, url);
			const body = await deadline.before(readCapped(resp, url, deadline.onExpiry));
			const headers = resp.headers;
			return {
				url,
				body,
				mediaType: mediaTypeEssence(headers?.get("content-type")),
				header: (name) => headers?.get(name) ?? null,
			};
		}
	} catch (err) {
		// The deadline and every bound refuse with a DirectoryUnavailable of their own; any
		// other failure, the transport's included, becomes the cause of one.
		if (err instanceof DirectoryUnavailable) throw err;
		throw new DirectoryUnavailable(`fetch ${url}`, { cause: err });
	} finally {
		deadline?.clear();
	}
}

/** Refuses a response the read must not follow: one the transport followed although it was asked
 * not to, and any 3xx on a read that follows none. */
function refuseUnfollowable(resp: FetchResponse, current: URL, url: string, noRedirect: boolean): void {
	const isRedirect = isRedirectClass(resp.status);
	if (resp.redirected !== true && !(isRedirect && noRedirect)) return;
	discardBody(resp);
	throw unfollowedRedirect(resp, current, url, noRedirect);
}

/** Refuses a response whose status is not 200, as an absent document on a 404 and an unavailable one
 * on any other. */
function refuseStatus(resp: FetchResponse, url: string): void {
	if (resp.status === 200) return;
	discardBody(resp);
	if (resp.status === 404) throw new DocumentNotFound(`status ${resp.status} for ${url}`);
	throw new DirectoryUnavailable(`status ${resp.status} for ${url}`, {
		cause: new RefusalError("document_unavailable", `status ${resp.status}`),
	});
}

/** The init every hop of a read hands its transport: follow no redirect, and carry the
 * read's signal where it has one. Where it has none the member is left out, not set to
 * undefined, so a transport that spreads init into the runtime's own fetch hands that fetch
 * no signal either. A fresh object per hop, so a transport that changes the init it was
 * handed changes nothing the next hop asks. */
function readInit(signal: AbortSignal | undefined): FetchInit {
	return signal === undefined ? { redirect: "manual" } : { redirect: "manual", signal };
}

/** The URL a read starts at: absolute, and https. Any other scheme, plaintext http included, names no
 * document this SDK fetches, whatever the injected transport would do with it, and is
 * refused with the scheme refusal (scheme_refused), as the same scheme in a redirect's
 * Location is; a URL that does not parse is refused with malformed_url. */
function documentURL(url: string): URL {
	let parsed: URL;
	try {
		parsed = new URL(url);
	} catch (err) {
		throw new DirectoryUnavailable(`not an absolute URL: ${url}`, { cause: malformedURLRefusal(String(err)) });
	}
	const scheme = parsed.protocol.replace(/:$/, "");
	if (!schemeGuardAllows(scheme)) {
		throw new DirectoryUnavailable(`a ${parsed.protocol} URL is not fetched: ${url}`, { cause: schemeRefusal(scheme) });
	}
	return parsed;
}

/** GET `url` and return the body text: fetchDocument without the media type, for a
 * reader that has no use for it. */
export async function fetchStrict(fetchFn: FetchLike, url: string): Promise<string> {
	return decodeUtf8((await fetchDocument(fetchFn, url)).body);
}

/** Best-effort GET: the body text on 200, or `undefined` on any failure. It is
 * fetchDocument's read, with the same cap, deadline and redirect rules, so a
 * best-effort caller is never the unbounded path. */
export async function fetchSoft(fetchFn: FetchLike, url: string): Promise<string | undefined> {
	try {
		return decodeUtf8((await fetchDocument(fetchFn, url)).body);
	} catch {
		return undefined;
	}
}
