// The Node-only HTTP transports the fetching resolvers default to. Transport-neutral
// per the SDK dependency policy (the resolvers accept an injected fetch-compatible
// callable, whose contract is in fetch.ts) but the DEFAULT transport runs on a
// maintained HTTP client (undici) instead of a hand-rolled node:http request. undici
// owns the response state machine — status, 1xx, decompression — so this module owns
// only the SSRF guard (an injectable connection-level connector), the redirect policy
// and the bounded body read. It imports undici and node:dns, so only the Node entry
// (resolvers/index.ts) and the client reach it; the edge entry (resolvers/edge.ts) never
// does. Integration tests / on-prem deployments that must reach a private or plaintext
// origin inject their own FetchLike; nothing relaxes the guarded transports themselves.
//
// A document read asks these transports not to follow redirects and follows them itself
// (resolvers/fetch.ts), so the reader vets every hop's scheme and counts the chain
// whatever transport it was given. followRedirects below follows them for a caller that
// uses one of these transports directly, through the read's own redirect step
// (redirect.ts), one request per hop.

import { lookup as dnsLookup } from "node:dns/promises";

import { Agent, buildConnector, type Dispatcher, request as undiciRequest } from "undici";

import { type FetchLike, type FetchResponse, MAX_DOC_BYTES } from "./fetch.ts";
import { redirectStep } from "./redirect.ts";
import { allowedScheme, blockedAddress, SsrfBlockedError, schemeGuardAllows, schemeRefusal } from "./ssrf.ts";
import { sharedUnlessRoots, type TrustOptions, tlsSettings } from "./trust.ts";

// The transport contract and the document GET are edge-safe and live in fetch.ts, and
// SsrfBlockedError in ssrf.ts, where the edge-safe faces build the scheme refusal; they
// are re-exported here so every import of them through this module keeps working.
export {
	type Fetched,
	type FetchInit,
	type FetchLike,
	type FetchResponse,
	fetchDocument,
	fetchSoft,
	fetchStrict,
	mediaTypeEssence,
} from "./fetch.ts";
export { SsrfBlockedError } from "./ssrf.ts";

/** Bounds one call of the default transports, guarded and plain, every redirect hop it
 * follows and every body it reads included, so a slow origin cannot pin a Resolve call or
 * the poller (Go: defaultWBAHTTPTimeout, an http.Client.Timeout, which covers the
 * redirects and the body the same way). A document read follows its redirects itself,
 * one call per hop, and also carries its own whole-read deadline (fetch.ts), which
 * arrives as the caller's signal. */
const DEFAULT_HTTP_TIMEOUT_MS = 10_000;

/** The signal one call runs under: the per-call timeout, and the caller's signal when
 * it passed one, whichever fires first. */
function requestSignal(caller: AbortSignal | undefined): AbortSignal {
	const timeout = AbortSignal.timeout(DEFAULT_HTTP_TIMEOUT_MS);
	return caller === undefined ? timeout : AbortSignal.any([caller, timeout]);
}

/** The GENERIC dial-refusal the guard raises for EVERY refuse reason — an
 * unresolvable host, an empty resolution, or a resolved-reserved address all yield
 * the SAME message. It names only the caller-supplied host (already known to the
 * caller), never the resolved IP, and does not distinguish an NXDOMAIN from a
 * resolved-private answer, so it cannot serve as a pre-auth DNS oracle against
 * internal networks. Identical wording across the three SDKs. */
function ssrfRefusal(host: string): SsrfBlockedError {
	return new SsrfBlockedError(`SSRF guard: refusing to dial ${host}`);
}

/** An SSRF-guarded undici connector, injectable into any undici Dispatcher.
 *
 * DX: `new Agent({ connect: ssrfGuard() })`. The guard runs at the CONNECTION
 * (dial) seam — the only place the DNS-REBINDING window is actually closed: it
 * resolves the host, checks EVERY resolved address against blockedAddress, and
 * pins the dial to a checked IP literal (undici does not re-resolve it), while
 * the TLS `servername` keeps the original hostname so cert/SNI validation is
 * unaffected. Because followRedirects dials every followed redirect as its own
 * request through the same connector, each redirect hop is re-vetted too (consistent
 * with the Go and Python guards), and the scheme check runs on each hop as well. */
export function ssrfGuard(): buildConnector.connector;
/** ssrfGuard, its pinned TLS dial trusting `trust.ca` in place of Node's default roots. */
export function ssrfGuard(trust: TrustOptions): buildConnector.connector;
export function ssrfGuard(trust: TrustOptions = {}): buildConnector.connector {
	const base = buildConnector(tlsSettings(trust));
	return (opts, cb) => {
		const originalHostname = opts.hostname;
		dnsLookup(originalHostname, { all: true })
			.then((records) => {
				// Fail closed on an empty resolution OR any reserved address in the set (the
				// multi-address any-reserved rule: a MIXED public/reserved answer is refused
				// outright, so a rebinding/round-robin trick cannot land a later connect on
				// the reserved member). Every refuse path raises the SAME generic error.
				if (records.length === 0 || records.some(({ address }) => blockedAddress(address))) {
					cb(ssrfRefusal(originalHostname), null);
					return;
				}
				// Every address passed; pin to the first (all public) checked IP literal
				// — no re-resolution at connect — and keep servername = original host.
				base(
					{
						...opts,
						hostname: records[0]?.address ?? originalHostname,
						servername: opts.servername || originalHostname,
					},
					cb,
				);
			})
			.catch(() => {
				cb(ssrfRefusal(originalHostname), null);
			});
	};
}

/** How a leg's Agent treats the address guard: "guarded" composes it, and "plain" dials
 * with no address guard. Nothing the SDK reads, the environment included, turns the
 * guard off on a guarded leg. */
export type DialMode = "plain" | "guarded";

/**
 * dialAgent is the undici Agent every leg this SDK builds dials through, so the address
 * guard and the trust roots are decided in one place.
 *
 * A guarded leg composes the SSRF connector over `trust`'s roots; a plain leg connects
 * with `trust`'s roots alone. The Agent follows no redirect. An undici Agent takes no
 * proxy from the environment (only undici's EnvHttpProxyAgent reads HTTP_PROXY and its
 * siblings), so no leg built here is tunnelled through one.
 */
export function dialAgent(mode: DialMode, trust: TrustOptions = {}): Agent {
	return new Agent({ connect: mode === "guarded" ? ssrfGuard(trust) : tlsSettings(trust) });
}

/** A FetchLike over `base`, which follows no redirect, gating every hop's scheme with
 * `allowScheme`. A call that asks for `redirect: "manual"` is one hop, and its 3xx is the
 * answer; any other call follows its redirects (followRedirects), each hop a fresh
 * request through the same scheme check and the same connector. One deadline covers the
 * whole call: it starts here, above the hops, and every hop and body runs under it. */
function transport(base: Agent, allowScheme: (scheme: string) => boolean): FetchLike {
	return (url, init) => {
		const signal = requestSignal(init?.signal);
		const hop = (target: string) => requestBounded(target, base, allowScheme, signal);
		return init?.redirect === "manual" ? hop(url) : followRedirects(hop, url);
	};
}

/** Reads a response body, bounded to MAX_DOC_BYTES. Iterates the body stream
 * (async-iterable in Node) so a hostile origin cannot force an unbounded read, and
 * REFUSES a body past the cap rather than truncating it: a truncated document that
 * happens to decode is worse than a refusal, and a truncated license document would
 * be reported as a digest mismatch it is not. The refusal is thrown inside the
 * FetchLike, so fetchStrict reports it as DirectoryUnavailable and fetchSoft as
 * undefined, like every other failed read. */
async function readBounded(body: AsyncIterable<Uint8Array> | null): Promise<Uint8Array> {
	if (body === null) return new Uint8Array();
	const chunks: Uint8Array[] = [];
	let total = 0;
	for await (const chunk of body) {
		total += chunk.length;
		if (total > MAX_DOC_BYTES) {
			throw new Error(`document exceeds the ${MAX_DOC_BYTES} byte cap`);
		}
		chunks.push(chunk);
	}
	return new Uint8Array(Buffer.concat(chunks.map((c) => Buffer.from(c))));
}

/** The FetchResponse a bounded read answers with: the bytes as read, their UTF-8
 * text, and the response's headers. */
function boundedResponse(status: number, body: Uint8Array, header: (name: string) => string | null): FetchResponse {
	return {
		status,
		text: () => Promise.resolve(Buffer.from(body).toString("utf8")),
		arrayBuffer: () =>
			Promise.resolve(body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength) as ArrayBuffer),
		headers: { get: header },
	};
}

/** GET `url` through `dispatcher` (an Agent from dialAgent, which follows no
 * redirect), under `signal`, gating the scheme with `allowScheme` and bounding the body to
 * MAX_DOC_BYTES. undici owns status/1xx/decompress, and followRedirects owns the
 * redirect chain, so this owns only the scheme gate and the body cap. A blocked target
 * surfaces as the precise SsrfBlockedError (the connector rejects directly or via
 * `err.cause`); non-guard errors propagate. The one request path every transport here
 * shares, so their wiring cannot drift. */
async function requestBounded(
	url: string,
	dispatcher: Dispatcher,
	allowScheme: (scheme: string) => boolean,
	signal: AbortSignal,
): Promise<FetchResponse> {
	let parsed: URL;
	try {
		parsed = new URL(url);
	} catch (err) {
		throw new SsrfBlockedError(`SSRF guard: unparseable url ${url}: ${String(err)}`);
	}
	// Gate the scheme BEFORE any dial. URL.protocol carries a trailing colon ("https:").
	const scheme = parsed.protocol.replace(/:$/, "");
	if (!allowScheme(scheme)) {
		throw schemeRefusal(scheme);
	}
	let resp: Awaited<ReturnType<typeof undiciRequest>>;
	try {
		resp = await undiciRequest(url, { dispatcher, signal });
	} catch (err) {
		if (err instanceof SsrfBlockedError) throw err;
		const cause = (err as { cause?: unknown }).cause;
		if (cause instanceof SsrfBlockedError) throw cause;
		throw err;
	}
	const body = await readBounded(resp.body as AsyncIterable<Uint8Array> | null);
	const fields = undiciHeaderFields(resp.headers);
	return boundedResponse(resp.statusCode, body, (name) => fields.get(name.toLowerCase()) ?? null);
}

/**
 * undiciHeaderFields reads undici's raw response headers as one value per field: the name
 * lowercased, as undici already gives it, and a field sent on several lines joined with
 * ", ", which is how a Fetch Headers object and the other two SDKs read it. An absent value
 * is skipped. The one reading of undici's shape, shared by this tier and the client's.
 */
export function undiciHeaderFields(record: Record<string, string | string[] | undefined>): Map<string, string> {
	const fields = new Map<string, string>();
	for (const [name, value] of Object.entries(record)) {
		if (value === undefined) continue;
		fields.set(name.toLowerCase(), Array.isArray(value) ? value.join(", ") : value);
	}
	return fields;
}

// ---------------------------------------------------------------------------
// The ONE guarded fetch factory.
// ---------------------------------------------------------------------------

/**
 * requireScheme refuses a URL this SDK will not dial, BEFORE any dial happens.
 *
 * The connector returned by ssrfGuard is an ADDRESS pin — it decides what a hostname is
 * allowed to resolve to, and it never sees the scheme, because by then the URL has already
 * been reduced to a host and a port. So a dispatcher built from it alone will happily carry
 * an RFC 9421 signature, or a proof of possession, over plaintext http. The scheme is a
 * separate decision and needs a separate gate: Go states it in schemeGuardRoundTripper and
 * Python in _SchemeGuardTransport, both wrapping the transport so it applies to whatever
 * base a caller injected. This is the same gate for the callers that dial undici directly.
 *
 * Raising SsrfBlockedError rather than a typed client failure is deliberate: the client
 * tier already classifies an unrecognised dial failure the way Go classifies this one,
 * which reaches it through the RoundTripper for the same reason.
 */
export function requireScheme(url: string): void {
	let parsed: URL;
	try {
		parsed = new URL(url);
	} catch (err) {
		throw new SsrfBlockedError(`SSRF guard: unparseable url: ${String(err)}`);
	}
	// URL.protocol carries a trailing colon ("https:").
	const scheme = parsed.protocol.replace(/:$/, "");
	if (!schemeGuardAllows(scheme)) {
		throw schemeRefusal(scheme);
	}
}

/**
 * followRedirects GETs `url` through `hop`, which follows nothing, and follows the
 * answer's redirects with the document read's own step (redirectStep, redirect.ts): the
 * same statuses, the same Location rules and the same MAX_REDIRECTS cap. Each hop is its
 * own request through `hop`, so the scheme check and the address pin run on every hop. A
 * redirect the step refuses, the one past the cap included, raises SsrfBlockedError
 * naming the reason and the URL the call was asked for, and is never dialled; one refused
 * for its scheme raises the scheme refusal, whose cause carries the scheme_refused token.
 */
async function followRedirects(hop: (url: string) => Promise<FetchResponse>, url: string): Promise<FetchResponse> {
	let target = url;
	for (let followed = 0; ; followed++) {
		const resp = await hop(target);
		// hop parsed `target` before it dialled, so it parses here.
		const step = redirectStep(new URL(target), resp.status, resp.headers?.get("location"), followed);
		if (step.kind === "answer") return resp;
		if (step.kind === "refuse") {
			throw step.scheme === undefined
				? new SsrfBlockedError(`SSRF guard: refusing ${step.reason} for ${url}`)
				: schemeRefusal(step.scheme);
		}
		target = step.next.href;
	}
}

/** The ONE public guarded fetch factory — every consumer's fetch for any
 * third-party-influenceable request. Its policy has no switch: every dial is
 * address-checked and pinned by the SSRF connector, and the scheme must be https.
 * Nothing it reads, the environment included, relaxes either check; a deployment or
 * a test that must reach a private or plaintext peer injects its own fetch. The
 * per-factory undici Agent ignores HTTP(S)_PROXY env, so a proxied CONNECT cannot
 * tunnel a private target past the dial guard, and every request carries the same
 * timeout, one for the whole call, every redirect hop included. Returns a FetchLike
 * closing over one dispatcher, which follows nothing: the redirect policy, the
 * MAX_REDIRECTS cap included, is the document read's own step (redirect.ts), followed one
 * layer up, so every followed hop is a fresh request through the same scheme check and
 * the same connector. */
export function createGuardedFetch(): FetchLike;
/** createGuardedFetch, its pinned TLS dial trusting `trust.ca` in place of Node's
 * default roots. The roots sit under the address guard and never relax it. */
export function createGuardedFetch(trust: TrustOptions): FetchLike;
export function createGuardedFetch(trust: TrustOptions = {}): FetchLike {
	return transport(dialAgent("guarded", trust), schemeGuardAllows);
}

/** The guarded transport over `trust`'s roots, shared when it names none. */
const sharedGuardedTransport = sharedUnlessRoots((trust) => createGuardedFetch(trust));

/** The SSRF-guarded default transport of the WBA key resolver: one createGuardedFetch()
 * instance shared by the module, so its policy is the factory's and nothing else. The
 * directory host is derived from a caller-supplied Signature-Agent and the fetch runs
 * BEFORE the ed25519 check, so an unguarded default would be a pre-auth SSRF lever. One
 * Agent backs it, shared by every resolver that takes it. */
export const guardedFetch: FetchLike = sharedGuardedTransport({})();

/** guardedFetch's transport with `trust`'s roots: guardedFetch itself when `trust` names
 * none, else a transport of its own, built for the caller and held by it. */
export function guardedFetchFor(trust: TrustOptions): FetchLike {
	return sharedGuardedTransport(trust)();
}

/** The guarded fetch factory under its former name. It reads nothing from the
 * environment and returns createGuardedFetch().
 * @deprecated Use createGuardedFetch. Removed in 2.0. */
export function guardedFetchFromEnv(): FetchLike;
/** guardedFetchFromEnv, every dial trusting `trust.ca` in place of Node's default roots:
 * createGuardedFetch(trust).
 * @deprecated Use createGuardedFetch. Removed in 2.0. */
export function guardedFetchFromEnv(trust: TrustOptions): FetchLike;
export function guardedFetchFromEnv(trust: TrustOptions = {}): FetchLike {
	return createGuardedFetch(trust);
}

/** The unguarded transport over `trust`'s roots, shared when it names none. */
const plainTransport = sharedUnlessRoots((trust) => transport(dialAgent("plain", trust), allowedScheme));

/** Default transport for a resolver whose URL is a FIXED, operator-chosen address
 * (the well-known JWKS): NOT SSRF-guarded. An on-prem JWKS may legitimately be
 * private, and the operator rather than an attacker chose it.
 *
 * Which default a resolver takes follows its URL's PROVENANCE, and that is the
 * whole rule — the Go oracle states it in the options struct these ports mirror.
 * A fixed operator-chosen URL takes this transport. A REQUEST-DERIVED host — the
 * WBA directory named by a Signature-Agent header, an Exchange domain read off an
 * offer or a registration — takes `createGuardedFetch`, because the party
 * choosing the address is not the party running the process.
 *
 * Do not reach for this transport for a new resolver without first asking where
 * its URL comes from.
 *
 * It runs on an undici Agent rather than the global fetch, which a Node release that
 * supports NODE_USE_ENV_PROXY (or --use-env-proxy) routes through the proxy HTTP_PROXY
 * names when that is set; an Agent takes no proxy from the environment. Like the
 * guarded transport, it bounds the body to MAX_DOC_BYTES, follows at most
 * MAX_REDIRECTS redirects and gives up on a request after DEFAULT_HTTP_TIMEOUT_MS
 * (10 seconds), inside the whole read's own deadline. */
export const defaultFetch: FetchLike = plainTransport({})();

/** defaultFetch's transport with `trust`'s roots: defaultFetch itself when `trust` names
 * none, else a transport of its own, built for the caller and held by it. */
export function defaultFetchFor(trust: TrustOptions): FetchLike {
	return plainTransport(trust)();
}
