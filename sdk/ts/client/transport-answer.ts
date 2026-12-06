// Reading a unary answer: the content-coding refusal, the header map, the Connect envelope and the JSON body.

import { undiciHeaderFields } from "../resolvers/http.ts";
import { errorDetailFrom } from "../src/errordetail.ts";
import { MAX_BODY_DEPTH, rawNestingDepth } from "../src/jsondepth.ts";
import { connectCodeFromStatus, ForaCallError, kindOfConnectCode } from "./errors.ts";
import { checkStrictEnvelope } from "./strict-envelope.ts";
import type { UnaryResponse } from "./transport.ts";

/**
 * IDENTITY_ENCODING asks the peer for no content coding.
 *
 * Sending nothing is not the same thing: per RFC 9110 §12.5.3 an absent Accept-Encoding
 * means ANY coding is acceptable, and undici does not decode one — so a gzipped answer
 * would arrive as raw octets, fail to parse, and be reported as the peer's fault for
 * something the peer was entitled to do.
 */
export const IDENTITY_ENCODING = { "accept-encoding": "identity" } as const;

/**
 * refuseUnrequestedEncoding refuses a response carrying a content coding we did not ask for.
 *
 * Every leg negotiates identity, so a coding here is the peer answering that negotiation
 * and then ignoring it. It is refused BEFORE the body is read, which is the only bound
 * that holds at any chunk size — a decoder expands a whole raw read at once, so a running
 * total over decoded chunks can be overshot by however much one chunk inflates to. The
 * same check, for the same reason, is what bounds the Python client.
 *
 * `identity` itself is not a coding, and neither is an absent header.
 */
export function refuseUnrequestedEncoding(
	op: string,
	status: number,
	headers: Record<string, string | string[] | undefined>,
): void {
	const raw = headers["content-encoding"];
	const coding = (Array.isArray(raw) ? raw.join(",") : (raw ?? "")).trim().toLowerCase();
	if (coding === "" || coding === "identity") return;
	throw new ForaCallError({
		kind: "malformed",
		op,
		status,
		headers: answerHeaders(headers),
		cause: new Error(
			`peer answered with content-encoding "${coding}" after being asked for identity; ` +
				"a coding this client did not negotiate cannot be read under a bound",
		),
	});
}

/**
 * answerHeaders turns undici's raw response headers into the Fetch `Headers` a failure
 * carries. A field whose value `Headers` cannot hold — undici decodes values as UTF-8, and
 * `Headers` refuses a character above U+00FF — is left out rather than thrown on, because
 * building the description of a failure must never become a second failure.
 */
export function answerHeaders(record: Record<string, string | string[] | undefined>): Headers {
	const out = new Headers();
	for (const [name, value] of undiciHeaderFields(record)) {
		try {
			out.append(name, value);
		} catch {
			// A value outside the ByteString range: left out, as documented above.
		}
	}
	return out;
}

/**
 * decodeResponse turns one answer into a parsed message, or throws the typed failure.
 *
 * A non-2xx is the Connect error envelope: `{code, message, details}`. The typed reason
 * rides in `details`, which errorDetailFrom reads — the binary `value` first, and the
 * lowerCamelCase `debug` projection connect-go emits beside it only when `value` is
 * absent. The envelope's Connect code lands on the failure's `code`.
 *
 * With `strict`, an error answer's envelope and every ErrorDetail in it are checked
 * first (see checkStrictEnvelope), and a refusal is `malformed` keeping the code the
 * lenient read reports. An empty body is not an envelope — the lenient read takes it as
 * one naming no code — so it is classified by its status in either mode, like a body
 * that is not JSON.
 */
export function decodeResponse(op: string, response: UnaryResponse, strict = false): unknown {
	// A 3xx before anything is read out of the body. Every leg refuses to follow a
	// redirect, so one reaching here is a server that did not answer rather than one that
	// declined — and there is nothing in a redirect body to interpret. Unconditional on
	// purpose: a 302 carrying a Connect envelope would otherwise be read as the peer's own
	// verdict, and connect-go has no answer to mirror here because its transport follows
	// redirects and never surfaces one.
	if (response.status >= 300 && response.status < 400) {
		throw new ForaCallError({
			kind: "unreachable",
			op,
			status: response.status,
			headers: response.headers,
			// The Connect code the Go client reports for the same answer.
			reason: "unavailable",
			cause: new Error("peer answered with a redirect, which this client does not follow"),
		});
	}
	const payload = parseJSON(op, response);
	if (response.status < 200 || response.status >= 300) {
		const error = connectEnvelopeError(op, response.status, payload, response.headers);
		if (strict && response.body.trim() !== "") {
			checkStrictEnvelope(op, response.status, payload, error.code, response.headers);
		}
		throw error;
	}
	return payload;
}

function parseJSON(op: string, response: UnaryResponse): unknown {
	// Depth BEFORE the parse, and the bound is a CONTRACT rather than a property of this
	// runtime. V8's JSON parser is iterative, so nothing here overflows a stack the way
	// Python's reader does — but "how deep may a document this client did not write be" has
	// to be one answer for both JSON clients, or a peer's answer is readable in one and
	// refused in the other, and nothing says which is right. Go is not bounded here and
	// deliberately so; docs/design-history.md records the difference.
	//
	// The scan is lexical and shared with the registration-schema compiler, which reaches
	// for it against a runtime that does overflow. Counting needs no recursion.
	if (rawNestingDepth(response.body) > MAX_BODY_DEPTH) {
		throw new ForaCallError({
			kind: "malformed",
			op,
			status: response.status,
			headers: response.headers,
			cause: new Error(`answer nests deeper than ${MAX_BODY_DEPTH} containers`),
		});
	}
	try {
		return JSON.parse(response.body === "" ? "{}" : response.body);
	} catch (cause) {
		// A non-2xx body that is not JSON did not come from the service: it is a gateway, a
		// proxy or a load balancer answering for it. The STATUS is then the only thing that
		// classifies it, which is what connect-go does with the same answer — and calling a
		// momentary 502 malformed would put a retryable outage in the "this peer is broken"
		// class. A 2xx that is not JSON is a different thing: the service claimed to answer
		// and did not, which IS malformed.
		if (response.status < 200 || response.status >= 300) {
			const code = connectCodeFromStatus(response.status);
			throw new ForaCallError({
				kind: kindOfConnectCode(code),
				op,
				status: response.status,
				headers: response.headers,
				reason: code,
				code,
				cause,
			});
		}
		throw new ForaCallError({
			kind: "malformed",
			op,
			status: response.status,
			headers: response.headers,
			// The Connect code the Go client reports for a 2xx answer it cannot read.
			reason: "unknown",
			cause,
		});
	}
}

function connectEnvelopeError(
	op: string,
	status: number,
	payload: unknown,
	headers: Headers | undefined,
): ForaCallError {
	const envelope = isRecord(payload) ? payload : {};
	// An envelope carrying no code is not a verdict the peer reached, so the STATUS decides
	// the class — which is what connect-go does with the same answer. Reporting a draining
	// gateway's 503 as a refusal tells a caller not to retry a usage report that would
	// succeed a moment later.
	const named = typeof envelope.code === "string" ? envelope.code : "";
	const code = named === "" ? connectCodeFromStatus(status) : named;
	const detail = errorDetailFrom(envelope);
	return new ForaCallError({
		kind: kindOfConnectCode(code),
		op,
		status,
		// The peer's own token, which is the Connect code here. A caller that wants more
		// than the class reads the typed detail.
		reason: code,
		...(detail !== null ? { detail } : {}),
		// The one site that fills peerMessage, because this is the one site holding a
		// detail the PEER emitted. Every other CallError leaves it empty — including
		// the content leg, whose detail this SDK writes itself.
		...(detail?.message !== undefined && detail.message !== "" ? { peerMessage: detail.message } : {}),
		cause: typeof envelope.message === "string" ? envelope.message : undefined,
		code,
		headers,
	});
}

function isRecord(v: unknown): v is Record<string, unknown> {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}
