// The content leg: fetching the bytes a signed delivery URL names, presenting the agent
// key that URL is bound to. TS port of sdk/go/resolvers/contentfetch.go.
//
// It lives in this tier because it DIALS, and a retrieval endpoint is chosen by a party
// on the network rather than by configuration — the exact threat shape the guard exists
// to contain. The transport-neutral tiers above stay free of any dialing surface.

import { type Dispatcher, request as undiciRequest } from "undici";
import type { Window } from "../core/window.ts";
import { mediaTypeEssence } from "../resolvers/fetch.ts";
import { dialAgent } from "../resolvers/http.ts";
import { sharedUnlessRoots, type TrustOptions } from "../resolvers/trust.ts";
import { isRedirectClass, isSuccessClass } from "../src/http-status.ts";
import { vetDialable } from "./content-dial.ts";
import { mintProof, proofHeaders } from "./content-proof.ts";
import { edgeRefusal } from "./edge-refusal.ts";
import { ForaCallError } from "./errors.ts";
import { dialFailure } from "./redaction.ts";
import { readBoundedBytes, reclaim } from "./send.ts";
import { answerHeaders, refuseUnrequestedEncoding } from "./transport.ts";

/**
 * DEFAULT_CONTENT_TIMEOUT_MS bounds one content fetch. An agent is blocked on the call
 * that triggered it, so a fetch that has not answered by now is more useful as a reported
 * failure than as a hang.
 */
export const DEFAULT_CONTENT_TIMEOUT_MS = 30_000;

/**
 * DEFAULT_MAX_CONTENT_BYTES caps one fetched body at 8 MiB. A memory bound on the
 * fetching process, not a judgement about how large licensed content may be: the body is
 * buffered whole and held for the life of the call, and a batch fetches one per item.
 */
export const DEFAULT_MAX_CONTENT_BYTES = 8 << 20;

/** What a body with no usable Content-Type is labelled. Guessing from the bytes would be
 * worse: the caller is told what the publisher said, and "unknown" is a true answer where
 * a sniffed guess might not be. */
const DEFAULT_CONTENT_MIME_TYPE = "application/octet-stream";

/** type "/" subtype over RFC 9110's token characters, lowercased. */
const MEDIA_TYPE_SHAPE = /^[!#$%&'*+.^_`|~0-9a-z-]+\/[!#$%&'*+.^_`|~0-9a-z-]+$/;

/** One fetched resource. */
export interface Content {
	/** The signed delivery URL that was fetched, echoed back so a caller correlating a
	 * batch does not have to keep its own map. */
	url: string;
	/** The media type the edge served, parameters stripped. */
	mimeType: string;
	/** The fetched bytes. */
	body: Uint8Array;
}

/** What the content leg needs to mint one proof and dial once. */
export interface ContentFetchOptions {
	/** The agent keypair the delivery URL is bound to. Both halves are required and
	 * neither can be derived from the other: the private half signs, the public half is
	 * presented alongside. */
	keyPair: CryptoKeyPair;
	/** The agent's key directory, the one that publishes the key the URL is bound to: its
	 * well-known URL, or the bare https origin, which is completed to that URL. The proof
	 * carries the URL as its Signature-Agent member, so a generic Web Bot Auth verifier can
	 * resolve the key there. */
	signatureAgent: string;
	/** The freshness window stamped on the proof. Short on purpose, and deliberately NOT
	 * the signed URL's own expiry, which can be hours: the proof covers only the method
	 * and the URL, so for as long as the window is open anyone who observes the request
	 * can repeat it. */
	window?: Window;
	timeoutMs?: number;
	maxBytes?: number;
	requestId?: () => string;
	/** The dialing seam, guarded by default. A dispatcher the caller supplies (the client's
	 * `contentDispatcher`) is used as given and is the caller's responsibility, and the
	 * https check runs before it (AGENTS.md, "SDK code"). The request still asks for no
	 * redirect, and a refused body's socket is released. */
	dispatcher?: Dispatcher;
}

// The delivery leg's dispatcher, built here and nowhere else, over the client's roots. It
// always composes the address guard: a delivery URL names a host chosen by another party.
// A caller's own dispatcher replaces it and is used as given. An Agent holds a connection
// pool, so one per fetch would discard every kept-alive connection and re-dial for each
// item of a batch; a client that names no roots shares one, and a client that names roots
// holds its own. The https check in vetDialable runs above whichever dials.
const deliveryDispatcher = sharedUnlessRoots((trust) => dialAgent("guarded", trust));

/** One client's delivery fetch. */
export type ContentFetch = (signedURL: string, opts: ContentFetchOptions) => Promise<Content>;

/** createContentFetch returns the delivery fetch of a client that trusts `trust`'s roots,
 * dialing through the guarded dispatcher built for them. A `ca` that names no certificate
 * is refused here, with a TypeError. */
export function createContentFetch(trust: TrustOptions): ContentFetch {
	const dispatcher = deliveryDispatcher(trust);
	return (signedURL, opts) => deliver(signedURL, opts, opts.dispatcher ?? dispatcher());
}

/**
 * deliver retrieves the content at signedURL through `dispatcher`, presenting the proof of
 * possession minted for it.
 *
 * Redirects are REFUSED. Following one would either replay a proof bound to the old URL,
 * which the edge's own check rejects, or hand a fresh proof of possession of the agent's
 * key to whatever host the first hop named.
 *
 * The URL is taken as given. Verifying it is the delivery edge's job: the edge checks the
 * URL signature and, where it can, the agent binding against the proof presented here.
 */
async function deliver(signedURL: string, opts: ContentFetchOptions, dispatcher: Dispatcher): Promise<Content> {
	const op = "fetch content";
	const maxBytes = opts.maxBytes ?? DEFAULT_MAX_CONTENT_BYTES;
	const controller = new AbortController();
	// The deadline covers proof minting, not just the round trip: minting may call out to
	// a custody backend bounded only by that backend's own client, and a timeout covering
	// the round trip alone would leave "bounds one content fetch" untrue against a
	// degraded custody service. A batch pays that cost once per item.
	const timer = setTimeout(() => controller.abort(), opts.timeoutMs ?? DEFAULT_CONTENT_TIMEOUT_MS);
	try {
		vetDialable(op, signedURL);
		const headers = proofHeaders(await mintProof(op, signedURL, opts), opts.requestId);
		const response = await undiciRequest(signedURL, {
			method: "GET",
			headers,
			signal: controller.signal,
			maxRedirections: 0,
			// createContentFetch's, the address pin over the roots, unless opts named one.
			dispatcher,
		}).catch((cause: unknown) => {
			throw dialFailure(op, cause);
		});

		try {
			// Before either branch reads a byte, refusal included: its 4 KiB bound is the
			// tightest here, so it is the one an unnegotiated coding overshoots furthest.
			refuseUnrequestedEncoding(op, response.statusCode, response.headers);

			// A 3xx reached this client only because the dial refused to follow it, so it
			// is a server that did not answer rather than one that declined — the class
			// every failure taxonomy here already documents for a redirect. Checked BEFORE
			// the refusal reader, which would otherwise promote a token out of the redirect
			// body: a 302 carrying {"reason":"moved"} surfaced as though the edge had named
			// a typed refusal.
			if (isRedirectClass(response.statusCode)) {
				throw new ForaCallError({
					kind: "unreachable",
					op,
					status: response.statusCode,
					headers: answerHeaders(response.headers),
					cause: new Error("peer answered with a redirect, which this client does not follow"),
				});
			}
			if (!isSuccessClass(response.statusCode)) {
				throw await edgeRefusal(op, response.statusCode, response.body, answerHeaders(response.headers));
			}
			const body = await readBoundedBytes(response.body, maxBytes, op);
			return {
				url: signedURL,
				mimeType: mimeTypeOf(headerValue(response.headers, "content-type")),
				body,
			};
		} catch (failure) {
			// The answer arrived, and then went wrong: the deadline fired mid-body, or the
			// connection reset under the read. Both raise the dialing library's own error
			// out of the loop, and this leg had no catch of its own — so a caller branching
			// on the contract this package states, that every verb raises ForaCallError and
			// nothing else, silently dropped it. Measured before this: a mid-body deadline
			// surfaced as a bare DOMException. The RPC legs route the identical case through
			// their own classifier; this is that, plus the redaction only this leg needs,
			// because a delivery URL carries a live credential in its query.
			throw failure instanceof ForaCallError ? failure : dialFailure(op, failure);
		} finally {
			// Every exit, not every throw — including a future one that returns early.
			reclaim(response.body);
		}
	} finally {
		clearTimeout(timer);
	}
}

/**
 * mimeTypeOf reduces a Content-Type to its media type, dropping parameters such as
 * charset. The charset belongs to whoever decodes the bytes; the content carries the
 * media type alone.
 *
 * The parameters are DISCARDED WITHOUT BEING PARSED, and the media type's shape is checked
 * rather than delegated to a parser, because the three SDKs must answer one thing for one
 * header. Go's stdlib parser reports a malformed PARAMETER as an error beside a perfectly
 * good media type — honouring that answers "unknown" for `text/plain; ;`, discarding the one
 * thing the field carries because of the part this is defined to ignore — and it accepts a
 * bare token with no slash, which is not a media type at all. The rule is stated instead:
 * the text before the first `;`, trimmed and lowercased, must be token "/" token over RFC
 * 9110's token characters.
 */
export function mimeTypeOf(header: string | undefined): string {
	if (header === undefined || header === "") return DEFAULT_CONTENT_MIME_TYPE;
	const mediaType = mediaTypeEssence(header) ?? "";
	return MEDIA_TYPE_SHAPE.test(mediaType) ? mediaType : DEFAULT_CONTENT_MIME_TYPE;
}

function headerValue(headers: Record<string, string | string[] | undefined>, name: string): string | undefined {
	const value = headers[name];
	if (Array.isArray(value)) return value[0];
	return value;
}
