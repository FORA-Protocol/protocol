// The content leg: fetching the bytes a signed delivery URL names, presenting the agent
// key that URL is bound to. TS port of sdk/go/resolvers/contentfetch.go.
//
// It lives in this tier because it DIALS, and a retrieval endpoint is chosen by a party
// on the network rather than by configuration — the exact threat shape the guard exists
// to contain. The transport-neutral tiers above stay free of any dialing surface.

import { type Dispatcher, request as undiciRequest } from "undici";

import { signInbound } from "../core/sign.ts";
import { newNonce } from "../core/signing-transport.ts";
import type { Window } from "../core/window.ts";
import { dialAgent, requireScheme } from "../resolvers/http.ts";
import { sharedUnlessRoots, type TrustOptions } from "../resolvers/trust.ts";
import { escapePair } from "../src/host-ref.ts";
import { AGENT_KEY_HEADER } from "../src/pop.ts";
import { RefusalError, refusalReason } from "../src/refusal.ts";
import { RequestIDHeader, SignatureAgentHeader } from "../src/wire.ts";
import { edgeRefusal } from "./edge-refusal.ts";
import { ForaCallError } from "./errors.ts";
import { concat, reclaim } from "./send.ts";
import { answerHeaders, IDENTITY_ENCODING, refuseUnrequestedEncoding } from "./transport.ts";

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

/** The range a TCP port has. A delivery URL naming one outside it names nothing
 * reachable, whatever a URL parser makes of the value. */
const MIN_PORT = 1;
const MAX_PORT = 65535;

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
	/** The https origin of the agent's key directory, the one that publishes the key the
	 * URL is bound to. The proof carries it as its Signature-Agent member, so a generic
	 * Web Bot Auth verifier can resolve the key there. */
	signatureAgent: string;
	/** The freshness window stamped on the proof. Short on purpose, and deliberately NOT
	 * the signed URL's own expiry, which can be hours: the proof covers only the method
	 * and the URL, so for as long as the window is open anyone who observes the request
	 * can repeat it. */
	window?: Window;
	timeoutMs?: number;
	maxBytes?: number;
	requestId?: () => string;
	/** The dialing seam, guarded by default. An edge runtime with no undici injects its
	 * own; the same obligations come with it — no redirects, the address pin, and a body
	 * whose socket is released even when this leg refuses without reading it. */
	dispatcher?: Dispatcher;
}

// The delivery leg's dispatcher, built here and nowhere else, over the client's roots. It
// always composes the address guard: a delivery URL names a host chosen by another party.
// An Agent holds a connection pool, so one per fetch would discard every kept-alive
// connection and re-dial for each item of a batch; a client that names no roots shares
// one, and a client that names roots holds its own. The https check in vetDialable runs
// above whichever dials.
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

/** The delivery fetch of a client that names no roots: see deliver. */
export const fetchContent: ContentFetch = createContentFetch({});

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
			if (response.statusCode >= 300 && response.statusCode < 400) {
				throw new ForaCallError({
					kind: "unreachable",
					op,
					status: response.statusCode,
					headers: answerHeaders(response.headers),
					cause: new Error("peer answered with a redirect, which this client does not follow"),
				});
			}
			if (response.statusCode < 200 || response.statusCode >= 300) {
				throw await edgeRefusal(op, response.statusCode, response.body, answerHeaders(response.headers));
			}
			const body = await readBody(op, response.body, maxBytes);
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

/** The headers one delivery GET carries: the proof, the identity coding, and the
 * correlation id when the client mints one. */
function proofHeaders(proof: Proof, requestId: (() => string) | undefined): Record<string, string> {
	const headers: Record<string, string> = {
		[AGENT_KEY_HEADER]: proof.agentKey,
		[SignatureAgentHeader.toLowerCase()]: proof.signatureAgent,
		"signature-input": proof.signatureInput,
		signature: proof.signature,
		...IDENTITY_ENCODING,
	};
	// Stamped BESIDE the proof rather than covered by it: the correlation id identifies the
	// request in two sets of logs, it authorises nothing. It matters on THIS leg in
	// particular — the RPC legs correlate through the transport, which a plain GET never
	// traverses, so without it the delivery fetch is the one leg carrying no id and an edge
	// that mints its own logs a refusal under a value nothing else knows.
	if (requestId !== undefined) headers[RequestIDHeader] = requestId();
	return headers;
}

/**
 * vetDialable refuses a delivery URL this SDK will not dial, before anything is spent on
 * it — which is what makes mintProof's "after the URL has been accepted as dialable" true.
 *
 * THE VALUE'S OWN FAULTS ARE MALFORMED; the dial's refusals are unreachable. That split is
 * the rule all three languages state, and it is stated rather than delegated to whichever
 * URL parser the language ships — the three parsers disagree about what "unparseable" even
 * means, and a class that changes with the parser is not a contract. Measured before this:
 * every refusal here answered unreachable, so a URL that can never parse sat in the
 * retryable class, and it wore the address guard's own reason while doing it.
 *
 * A value fault is: the URL does not parse, it names no scheme or no host, it names a port
 * outside the range a port has, it carries a malformed percent-escape where a parse would
 * unescape one, or it does not re-serialize to itself (mintProof's check, which runs next).
 * Each will refuse identically forever, so a caller must fix the value.
 *
 * The dial's are the rest. The dispatcher's guard is the CONNECTOR: it decides what a
 * hostname may resolve to and never sees a scheme, because by then the URL is already a
 * host and a port. A delivery URL names a host another party chose, carries a live
 * credential in its query and presents a proof of possession of the agent's key in a
 * header, so plaintext here hands both to anyone on the path. Reported as unreachable,
 * matching Go: there the same refusal comes out of the transport, where Fetch reads it as
 * a dial that did not happen.
 *
 * The URL is never echoed, on either side: it carries a live credential in its query.
 */
function vetDialable(op: string, signedURL: string): void {
	let parsed: URL;
	try {
		// WHATWG `new URL` with no base rejects a value naming no scheme, and one naming no
		// host, in the same throw — which is the rule's first two clauses together rather
		// than a parser quirk being inherited.
		parsed = new URL(signedURL);
	} catch {
		throw malformedURL(op, "url is unparseable, or names no scheme or no host");
	}
	// A port outside the range a port has. WHATWG rejects a non-numeric one and one past
	// 65535, and admits 0 — which is a port nothing listens on. Checked rather than left to
	// the parse, because the rule is the rule and not whatever each language's parser
	// happens to refuse; Go and Python check the same range over their own parsers.
	if (parsed.port !== "") {
		const port = Number(parsed.port);
		if (!Number.isInteger(port) || port < MIN_PORT || port > MAX_PORT) {
			throw malformedURL(op, `url names a port outside ${MIN_PORT}-${MAX_PORT}`);
		}
	}
	// Read PER COMPONENT, the way the host rule already reads it: a malformed escape is
	// refused in a path and in a fragment, and admitted in a query, which a parse does not
	// unescape — and a delivery URL's query is exactly where a credential lives. The
	// predicate is the host rule's own, imported rather than restated.
	if (escapePair.test(parsed.pathname) || escapePair.test(parsed.hash)) {
		throw malformedURL(op, "url carries a malformed percent-escape");
	}
	try {
		requireScheme(signedURL);
	} catch (cause) {
		throw dialFailure(op, cause);
	}
}

// malformedURL names a fault in the VALUE without naming the value: a delivery URL's query
// is a live credential, and this reaches a log.
function malformedURL(op: string, what: string): ForaCallError {
	return new ForaCallError({
		kind: "malformed",
		op,
		cause: new Error(`${what} (value withheld: it carries a live credential)`),
	});
}

/** The four proof header values one bound fetch presents. */
interface Proof {
	agentKey: string;
	signatureAgent: string;
	signatureInput: string;
	signature: string;
}

// mintProof signs a GET of the target through the shipped Web Bot Auth
// proof-of-possession signer, with a fresh 64-byte nonce. It reuses core/sign.ts rather
// than restating the covered-component set, so the bytes stay identical to what the
// edge's verifier reconstructs.
//
// The proof is minted AFTER the URL has been accepted as dialable and BEFORE anything is
// sent, so a URL that cannot be used never costs a signing operation.
async function mintProof(op: string, signedURL: string, opts: ContentFetchOptions): Promise<Proof> {
	let request: Request;
	try {
		request = await signInbound(opts.keyPair, signedURL, {
			signatureAgent: opts.signatureAgent,
			nonce: newNonce(),
			...(opts.window !== undefined ? { window: opts.window } : {}),
		});
	} catch (cause) {
		// The given URL is deliberately NOT echoed: this error reaches a log, and a
		// delivery URL carries a live credential in its query.
		throw new ForaCallError({ kind: "not_signable", op, cause: redact(cause) });
	}
	// The proof covers @target-uri as the VERBATIM string, while the request line carries
	// whatever the URL re-serializes to. The signed-URL contract treats scheme/host/path
	// as opaque bytes, so an Exchange can legitimately mint a URL those two disagree on —
	// a raw space in the path is the reachable case. The signature then cannot verify and
	// the edge reports only an undifferentiated 403, so refusing here names the cause.
	if (request.url !== signedURL) {
		throw new ForaCallError({
			kind: "malformed",
			op,
			cause: new Error(
				"url is not round-trip stable: it re-serializes to a different value (value withheld: it carries a live credential)",
			),
		});
	}
	return {
		agentKey: request.headers.get(AGENT_KEY_HEADER) ?? "",
		signatureAgent: request.headers.get(SignatureAgentHeader) ?? "",
		signatureInput: request.headers.get("signature-input") ?? "",
		signature: request.headers.get("signature") ?? "",
	};
}

// readBody consumes the content under the configured cap, one byte past it so an
// oversized body is DETECTED rather than silently truncated. Truncated content that looks
// whole is worse than a refusal: the caller has paid for it and has no way to tell.
async function readBody(op: string, body: AsyncIterable<Uint8Array>, maxBytes: number): Promise<Uint8Array> {
	const chunks: Uint8Array[] = [];
	let total = 0;
	for await (const chunk of body) {
		total += chunk.length;
		if (total > maxBytes) {
			throw new ForaCallError({
				kind: "too_large",
				op,
				cause: new Error(`body exceeds the ${maxBytes} byte cap`),
			});
		}
		chunks.push(chunk);
	}
	return concat(chunks, total);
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
	const mediaType = header.split(";", 1)[0]?.trim().toLowerCase() ?? "";
	return MEDIA_TYPE_SHAPE.test(mediaType) ? mediaType : DEFAULT_CONTENT_MIME_TYPE;
}

function headerValue(headers: Record<string, string | string[] | undefined>, name: string): string | undefined {
	const value = headers[name];
	if (Array.isArray(value)) return value[0];
	return value;
}

// redact strips a credential out of a failure that names the URL it was dialing. For a
// delivery fetch that query IS the credential, and on a refused redirect it is the
// credential of a URL the FIRST HOP chose, so a message carrying it leaks even when this
// module's own wording is already redacted.
//
// It returns a fresh Error rather than wrapping, which is the point: attaching the original
// as a `cause` would put the URL straight back into anything that walks the chain. So the
// CLASS has to be read off the original before it is discarded — see dialFailure. The one
// thing carried over is the SDK's own refusal token (refusalReason): a guard refusal keeps
// it as a fresh RefusalError with the same redacted message, so a caller still reads
// scheme_refused or address_refused from the failure.
function redact(cause: unknown): Error {
	const message = (cause instanceof Error ? cause.message : String(cause)).replace(
		/\bhttps?:\/\/\S+/gi,
		"<url redacted>",
	);
	const reason = refusalReason(cause);
	return reason === "" ? new Error(message) : new Error(message, { cause: new RefusalError(reason, message) });
}

// dialFailure is what a refusal of the DIAL answers, redacted.
//
// It carries NO reason. `reason` holds the peer's own refusal token, and a dial that was
// refused reached no peer — there is nothing for it to carry. This leg used to mint
// "ssrf_guard" here, which put the SDK's own verdict in a field documented across all
// three languages as the peer's; `not_canonical_wire_naming` says outright that it is the
// one place that happens. The shared corpus records `unreachable` for these rows, which is
// what Go and Python already answered.
//
// What that costs is worth naming: an address-pin refusal is a verdict about where this URL
// points and will refuse identically forever, while a momentary blip will not, and after
// this the two are indistinguishable to a caller. None of the three SDKs distinguishes
// them, so the answer is now the same everywhere rather than better in one — telling them
// apart is a change to the shared taxonomy, not to this function.
function dialFailure(op: string, cause: unknown): ForaCallError {
	return new ForaCallError({
		// A guard refusal is unreachable rather than not_sent, matching what Go answers for
		// the same condition: there it surfaces through the RoundTripper, so the client
		// reads it as a dial that did not happen. Both mean nothing was sent.
		kind: "unreachable",
		op,
		cause: redact(cause),
	});
}
