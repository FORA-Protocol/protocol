// The Connect-unary JSON transport: POST /fora.v1.<Service>/<Method>, JSON body.
//
// Every FORA RPC is unary, so this is the whole protocol rather than a subset of it.
// Full Connect framing exists for streaming, which FORA has none of and would never use,
// and it would drag in a protobuf binary codec this SDK deliberately does not have — the
// Zod/Pydantic decision makes these clients JSON-only by design, not by omission.
//
// What this module owns: the URL, the header set, composing the signing face over the
// body bytes, the response-size bound, the deadline, refusing redirects, and turning a
// non-2xx into the client's typed failure. What it does NOT own: message shapes. Bodies
// are produced and parsed by the generated Zod schemas, which is the same path the
// canonical proto-JSON round-trip gate already proves loss-free against Go protojson.

import { signOutbound } from "../core/signing-transport.ts";
import { WebBotAuthError } from "../core/wba.ts";
import type { Window } from "../core/window.ts";
import { requireScheme } from "../resolvers/http.ts";
import { ConnectProtocolVersion, ConnectProtocolVersionHeader, ContentTypeJSON, RequestIDHeader } from "../src/wire.ts";
import { ForaCallError, malformed } from "./errors.ts";
import { RawBody, rawBytes } from "./raw.ts";
import { decodeResponse, IDENTITY_ENCODING } from "./transport-answer.ts";

export { answerHeaders, decodeResponse, IDENTITY_ENCODING, refuseUnrequestedEncoding } from "./transport-answer.ts";
export type { Validation } from "./transport-validate.ts";
export { NOT_CANONICAL_WIRE_NAMING, parseMessage, validateRequest } from "./transport-validate.ts";

/**
 * The pre-signing hook: receives every RPC request just before it is signed, as a Fetch
 * API `Request`, and returns the request to sign and send instead.
 *
 * For a test that must send a deliberately altered message through the SDK's own signer
 * and decoder: the returned request's body bytes and headers are what get signed and
 * sent, and the reply is decoded as usual. The method and URL must not change (the address
 * checks already ran against the planned URL), and a header the signer emits must not be
 * set; either refuses the call as `malformed` with nothing sent. A `host` or
 * `content-length` on the returned request is dropped, so a patched body never travels
 * with a stale length.
 */
export type BeforeSign = (request: Request) => Request | Promise<Request>;

/**
 * DEFAULT_MAX_RPC_READ_BYTES caps the response body a single FORA call will read.
 *
 * A FORA response for a realistic batch is small; the bound is what stops a peer —
 * including one an offer named — spending the caller's memory on its behalf. Mirrors the
 * Go client's DefaultMaxRPCReadBytes.
 */
export const DEFAULT_MAX_RPC_READ_BYTES = 1 << 20; // 1 MiB

/**
 * DEFAULT_CALL_TIMEOUT_MS bounds one call. A FORA RPC is interactive — something is
 * waiting on the other end — so a request that has not answered by now is more useful as
 * an error than as a hang. Mirrors the Go client's DefaultCallTimeout.
 */
export const DEFAULT_CALL_TIMEOUT_MS = 30_000;

/** One outbound unary request, after the SDK has assembled and signed it. */
export interface UnaryRequest {
	url: string;
	headers: Record<string, string>;
	body: Uint8Array<ArrayBuffer>;
	/** Aborts the send when the call's deadline elapses. */
	signal: AbortSignal;
	/** The body bound the send must not read past. */
	maxBytes: number;
	/** The verb, so a failure raised inside the send names the call rather than the
	 * mechanism — Go and Python both report it. */
	op: string;
}

/** What a send returns. The body is already read, bounded, as text. */
export interface UnaryResponse {
	status: number;
	body: string;
	/** The answer's header fields. A refusal carries them (`ForaCallError.headers`); a send
	 * that leaves them out yields a refusal carrying none. */
	headers?: Headers;
}

/**
 * The seam the transport dials through. Injected, so an edge runtime supplies its own and
 * a test drives the whole client without a socket.
 *
 * An implementation MUST honour `signal`: the tier above sets the call deadline on it and
 * has no other way to stop a send that never returns. The shipped send passes it to undici.
 *
 * What an implementation is NOT responsible for is the scheme: `unaryCall` refuses a URL it
 * will not dial before this is ever called, so a send cannot admit one by omission. What it
 * DOES take on by replacing the shipped send is the dial-time address pin — the check that
 * a hostname resolves somewhere public — which the default composes and an injected send
 * must compose for itself if it needs one.
 *
 * An implementation MUST NOT follow redirects. Following one would re-sign the caller's
 * request for a target the peer chose, after the endpoint check had already passed — a
 * 3xx is an answer to be reported, never a hop to take. It MUST also refuse to read past
 * `maxBytes`, and signal that by throwing a ForaCallError of kind `too_large`.
 */
export type UnarySend = (req: UnaryRequest) => Promise<UnaryResponse>;

/** Where a call is addressed: the origin, the fully-qualified service, and the method. */
export interface UnaryTarget {
	baseURL: string;
	service: string;
	method: string;
}

/** The identity a signed call carries. Absent means the call goes out unsigned. */
export interface CallSigner {
	privKey: CryptoKey;
	keyid: string;
	/** The key-directory origin this client signs as ("https://agent.example"), written
	 * as every signature's Signature-Agent member. Required to sign: a call signed with
	 * none, or with a value that is not an https origin, is refused locally as
	 * `malformed` before anything is sent. */
	signatureAgent?: string;
	/** The RFC 9421 freshness window. Defaults to the signing transport's own. */
	window?: Window;
}

/** Everything one unary call needs beyond its message. */
export interface UnaryCallOptions {
	target: UnaryTarget;
	op: string;
	/** The request message, already validated by its generated schema, or a RawBody whose
	 * bytes are sent as given. */
	message: unknown;
	send: UnarySend;
	/** Whether this leg dials a host another party named — an offer-derived Exchange. The
	 * scheme is gated here rather than inside the send, so replacing the send cannot
	 * remove it. */
	guarded?: boolean;
	signer?: CallSigner;
	requestId?: () => string;
	beforeSign?: BeforeSign;
	maxBytes?: number;
	timeoutMs?: number;
	/** Check an error answer's envelope and ErrorDetails strictly (ClientOptions.strict).
	 * A success answer's strict check runs in the tier above, against its message. */
	strict?: boolean;
}

/**
 * rpcURL joins an origin to the Connect unary path. The trailing slash is trimmed so a
 * base URL written either way addresses the same method — a doubled slash is a different
 * path to some servers and a 404 from them.
 */
export function rpcURL(target: UnaryTarget): string {
	// Joined through URL, not concatenated: a base carrying a query or a fragment would
	// otherwise swallow the RPC path — "https://x.test?a=1" + "/fora.v1.…" leaves the path
	// inside the query string, and the call reaches the origin's root.
	const base = target.baseURL.replace(/\/+$/, "");
	const path = `/${target.service}/${target.method}`;
	try {
		const url = new URL(base);
		url.pathname = `${url.pathname.replace(/\/+$/, "")}${path}`;
		url.search = "";
		url.hash = "";
		return url.toString();
	} catch {
		// Not a URL this runtime can parse. Left to the send to refuse, which names the
		// value; failing here would report it as something the caller could fix by
		// changing the RPC instead of the address.
		return `${base}${path}`;
	}
}

/**
 * unaryCall sends one FORA RPC and returns the peer's answer as parsed JSON.
 *
 * The body is serialized ONCE and the same bytes are signed and sent: RFC 9530
 * Content-Digest covers the exact octets, so re-serializing between signing and sending
 * would produce a digest for a body the peer never received.
 */
export async function unaryCall(opts: UnaryCallOptions): Promise<unknown> {
	const url = rpcURL(opts.target);
	// The scheme, before anything is built for this call. It sits ABOVE the send because
	// `send` is an injectable option: a caller that supplies one replaces the dial, and a
	// gate living inside the default send would leave with it. Go states the same rule the
	// other way round — a caller hands over what sits UNDER the guard, never what replaces
	// it — and the delivery leg already gates here rather than at its dispatcher.
	//
	// Converted HERE rather than left to the catch below, because it runs before the try:
	// refusing early is the point — a URL this client will not dial should cost no body
	// encoding, no timer and no signature. requireScheme raises the resolvers' own
	// SsrfBlockedError, which is deliberate, and this tier is what gives it a class. Every
	// verb throws ForaCallError and nothing else; an untyped throw here is one a caller
	// branching on that contract drops silently.
	if (opts.guarded === true) {
		try {
			requireScheme(url);
		} catch (cause) {
			// Unreachable, matching what the delivery leg answers for the identical refusal
			// and what Go answers when the same check fires inside its RoundTripper.
			throw new ForaCallError({ kind: "unreachable", op: opts.op, cause });
		}
	}
	let body = opts.message instanceof RawBody ? rawBytes(opts.message) : encodeBody(opts.op, opts.message);
	let headers: Record<string, string> = {
		"content-type": ContentTypeJSON,
		[ConnectProtocolVersionHeader]: ConnectProtocolVersion,
		...IDENTITY_ENCODING,
	};
	// Stamped BEFORE the signature so the covered headers are written last and nothing
	// here can be mistaken for part of the proof. The correlation id is not covered and is
	// not meant to be: it identifies the request in two sets of logs, it authorises
	// nothing.
	if (opts.requestId !== undefined) headers[RequestIDHeader] = opts.requestId();

	// The deadline COVERS the signature rather than starting after it. Signing may reach a
	// custody backend, and a timer started afterwards would give the send a fresh full
	// budget on top of whatever signing already spent — so "bounds one call" would mean
	// something different depending on how slow custody was. It does not INTERRUPT signing:
	// WebCrypto takes no signal, so what this bounds is the total, which is the property Go
	// gets from passing one context through both. The content leg covers proof minting the
	// same way, and Go pins that with a test of its own.
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), opts.timeoutMs ?? DEFAULT_CALL_TIMEOUT_MS);
	let response: UnaryResponse;
	try {
		if (opts.beforeSign !== undefined) {
			({ body, headers } = await applyBeforeSign(opts.op, url, body, headers, opts.beforeSign));
		}
		if (opts.signer !== undefined) {
			const signed = await signCall(opts.op, url, body, opts.signer);
			if (opts.beforeSign !== undefined) refuseSignerHeaders(opts.op, headers, signed);
			Object.assign(headers, signed);
		}
		response = await opts.send({
			url,
			headers,
			body,
			signal: controller.signal,
			maxBytes: opts.maxBytes ?? DEFAULT_MAX_RPC_READ_BYTES,
			op: opts.op,
		});
	} catch (cause) {
		throw asCallError(opts.op, cause);
	} finally {
		clearTimeout(timer);
	}
	return decodeResponse(opts.op, response, opts.strict === true);
}

// Headers the runtime computes from the request itself. A hook's request carries them,
// and a patched body would otherwise travel with a stale length.
const TRANSPORT_HEADERS = new Set(["host", "content-length"]);

// applyBeforeSign hands the request to the caller's hook and returns the body and headers
// it chose. The Request exists only for this call; the method and URL stay the ones the
// client planned, because the address checks and the routing were decided on them.
async function applyBeforeSign(
	op: string,
	url: string,
	body: Uint8Array<ArrayBuffer>,
	headers: Record<string, string>,
	hook: BeforeSign,
): Promise<{ body: Uint8Array<ArrayBuffer>; headers: Record<string, string> }> {
	let returned: unknown;
	let patched: Uint8Array<ArrayBuffer>;
	try {
		returned = await hook(new Request(url, { method: "POST", headers, body }));
		if (!(returned instanceof Request)) {
			throw malformed(op, new Error("beforeSign must return a Request"));
		}
		// Read inside the guard: a body that cannot be read is a hook failure, refused like
		// the others rather than escaping as the runtime's own error.
		patched = new Uint8Array(await returned.arrayBuffer()) as Uint8Array<ArrayBuffer>;
	} catch (cause) {
		if (cause instanceof ForaCallError) throw cause;
		throw malformed(op, cause);
	}
	if (returned.method !== "POST" || returned.url !== new Request(url).url) {
		throw malformed(op, new Error("beforeSign must not change the request method or URL"));
	}
	const kept: Record<string, string> = {};
	returned.headers.forEach((value, name) => {
		if (!TRANSPORT_HEADERS.has(name.toLowerCase())) kept[name] = value;
	});
	return { body: patched, headers: kept };
}

// refuseSignerHeaders refuses a hook that set a header the signer owns. Derived from what
// the signer emitted, not listed, so the refused set cannot drift from the signer.
function refuseSignerHeaders(op: string, headers: Record<string, string>, signed: Record<string, string>): void {
	const owned = new Set(Object.keys(signed).map((name) => name.toLowerCase()));
	const clash = Object.keys(headers)
		.filter((name) => owned.has(name.toLowerCase()))
		.sort();
	if (clash.length > 0) {
		throw malformed(op, new Error(`beforeSign set headers the signer owns: ${clash.join(", ")}`));
	}
}

// encodeBody renders the message as the canonical proto-JSON bytes that get both signed
// and sent. The message is already a parsed generated-schema value, so JSON.stringify is
// the emission — no field names or enum spellings are decided here.
function encodeBody(op: string, message: unknown): Uint8Array<ArrayBuffer> {
	let text: string;
	try {
		text = JSON.stringify(message ?? {});
	} catch (cause) {
		throw malformed(op, cause);
	}
	return new TextEncoder().encode(text) as Uint8Array<ArrayBuffer>;
}

// signCall produces the RFC 9421 headers for this request. A request the profile will
// not sign — no Signature-Agent origin, one that is not an https origin, a window longer
// than the profile allows — is `malformed`, refused before anything is sent, as Go
// classifies the same signing refusal. Any other failure is a custody failure and is
// `not_signable`, matching what the content leg answers for the same missing holder: a
// caller branching on the kind sees one condition under one class, whichever verb met it
// first.
async function signCall(
	op: string,
	url: string,
	body: Uint8Array<ArrayBuffer>,
	signer: CallSigner,
): Promise<Record<string, string>> {
	try {
		const signed = await signOutbound({
			privKey: signer.privKey,
			keyid: signer.keyid,
			method: "POST",
			url,
			body,
			authorization: "",
			signatureAgent: signer.signatureAgent ?? "",
			...(signer.window !== undefined ? { window: signer.window } : {}),
		});
		return signed.headers;
	} catch (cause) {
		if (cause instanceof WebBotAuthError) throw malformed(op, cause);
		throw new ForaCallError({ kind: "not_signable", op, cause });
	}
}

// asCallError classifies a failure the send raised. A ForaCallError from the send (the
// size cap, most often) is already classified and passes through; anything else is a peer
// that did not answer.
function asCallError(op: string, cause: unknown): ForaCallError {
	if (cause instanceof ForaCallError) return cause;
	return new ForaCallError({ kind: "unreachable", op, cause });
}
