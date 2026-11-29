// The Node-only HTTP transports the fetching resolvers default to. Transport-neutral
// per the SDK dependency policy (the resolvers accept an injected fetch-compatible
// callable, whose contract is in fetch.ts) but the DEFAULT transport runs on a
// maintained HTTP client (undici) instead of a hand-rolled node:http request. undici
// owns the response state machine — status, redirects, 1xx, decompression — so this
// module owns only the SSRF guard (an injectable connection-level connector) and the
// bounded body read. It imports undici and node:dns, so only the Node entry
// (resolvers/index.ts) and the client reach it; the edge entry (resolvers/edge.ts) never
// does. Integration tests / on-prem deployments that must reach a private origin inject
// their own FetchLike (the escape hatch).
//
// A document read asks these transports not to follow redirects and follows them itself
// (resolvers/fetch.ts), so the reader vets every hop's scheme and counts the chain
// whatever transport it was given. The redirect-cap interceptor below still bounds a
// caller that uses a transport directly.

import { lookup as dnsLookup } from "node:dns/promises";

import { Agent, buildConnector, type Dispatcher, interceptors, request as undiciRequest } from "undici";

import { type FetchLike, type FetchResponse, MAX_DOC_BYTES } from "./fetch.ts";
import { allowedScheme, blockedAddress, MAX_REDIRECTS } from "./ssrf.ts";

// The transport contract and the document GET are edge-safe and live in fetch.ts; they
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

/** Bounds one GET of the guarded default transport so a slow origin cannot pin a
 * Resolve call or the poller (Go: defaultWBAHTTPTimeout). A document read also carries
 * its own whole-read deadline (fetch.ts), which arrives as the caller's signal. */
const DEFAULT_HTTP_TIMEOUT_MS = 10_000;

/** The signal one GET runs under: the per-request timeout, and the caller's signal when
 * it passed one, whichever fires first. */
function requestSignal(caller: AbortSignal | undefined): AbortSignal {
	const timeout = AbortSignal.timeout(DEFAULT_HTTP_TIMEOUT_MS);
	return caller === undefined ? timeout : AbortSignal.any([caller, timeout]);
}

/** An SSRF error surfaced when the guarded transport refuses to dial a target.
 * fetchStrict/fetchSoft see it as an ordinary transport failure (fail-closed
 * DirectoryUnavailable / best-effort undefined), so the guard never resolves a
 * blocked host as a valid — merely empty — directory. */
export class SsrfBlockedError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "SsrfBlockedError";
	}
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

/** The TLS trust of a transport this SDK builds. The roots sit UNDER the SSRF guard: the
 * guard still resolves and checks every address, and the roots only decide which server
 * certificate the pinned dial accepts. */
export interface TrustOptions {
	/** The roots a server certificate must chain to, in place of Node's default store.
	 * Node's `ca` option (tls.createSecureContext) replaces its default roots, the ones
	 * NODE_EXTRA_CA_CERTS adds included, so a certificate chaining only to Node's store
	 * is refused. Absent, Node's default store applies, which the runtime may extend with
	 * NODE_EXTRA_CA_CERTS; the SDK reads no environment variable for it. */
	ca?: TrustRoots;
}

/** One PEM certificate or a list of them, the form Node's `tls.connect` takes. */
export type TrustRoots = string | readonly string[];

/** The TLS settings of a connector built for `trust`: its roots, or none (Node's store). */
function tlsSettings(trust: TrustOptions): buildConnector.BuildOptions {
	const { ca } = trust;
	if (ca === undefined) return {};
	return { ca: typeof ca === "string" ? ca : [...ca] };
}

/** An SSRF-guarded undici connector, injectable into any undici Dispatcher.
 *
 * DX: `new Agent({ connect: ssrfGuard() })`. The guard runs at the CONNECTION
 * (dial) seam — the only place the DNS-REBINDING window is actually closed: it
 * resolves the host, checks EVERY resolved address against blockedAddress, and
 * pins the dial to a checked IP literal (undici does not re-resolve it), while
 * the TLS `servername` keeps the original hostname so cert/SNI validation is
 * unaffected. Because undici re-dials every followed redirect through the same
 * connector, each redirect hop is re-vetted too (consistent with the Go and
 * Python guards); a redirect into a non-http(s) scheme is a WHATWG-fetch network
 * error, so the scheme allowlist is deny-by-default without a redirect handler. */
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

/**
 * dialAgent is the undici Agent every leg this SDK builds dials through, so the address
 * guard and the trust roots are decided in one place.
 *
 * A guarded leg composes the SSRF connector over `trust`'s roots, unless the deployment
 * set SKIP_SSRF; an unguarded leg, or a guarded one under SKIP_SSRF, connects with
 * `trust`'s roots alone. An undici Agent takes no proxy from the environment (only
 * undici's EnvHttpProxyAgent reads HTTP_PROXY and its siblings), so no leg built here is
 * tunnelled through one.
 */
export function dialAgent(guarded: boolean, trust: TrustOptions = {}): Agent {
	return new Agent({ connect: guarded && !skipSSRF() ? ssrfGuard(trust) : tlsSettings(trust) });
}

/** A FetchLike over `base`: a read that refuses redirects dials `base`, which follows
 * none, so the 3xx comes back as the answer; any other read follows redirects up to the
 * shared MAX_REDIRECTS cap, through the same connector, so every hop is dialled the way
 * the first was. */
function transport(base: Agent, allowScheme: (scheme: string) => boolean): FetchLike {
	const following = base.compose(interceptors.redirect({ maxRedirections: MAX_REDIRECTS }));
	return (url, init) => requestBounded(url, init?.redirect === "manual" ? base : following, allowScheme, init?.signal);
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

/** GET `url` through `dispatcher` (an undici Agent carrying the SSRF connector
 * and the redirect-cap interceptor), gating the initial scheme with `allowScheme`
 * and bounding the body to MAX_DOC_BYTES. undici owns status/redirect/1xx/decompress
 * and the interceptor bounds the redirect chain, so this owns only the scheme gate
 * and the body cap. A blocked target surfaces as the precise SsrfBlockedError (the
 * connector rejects directly or via `err.cause`); non-guard errors propagate. The
 * one request path both guarded faces share, so their wiring cannot drift. */
async function requestBounded(
	url: string,
	dispatcher: Dispatcher,
	allowScheme: (scheme: string) => boolean,
	signal: AbortSignal | undefined,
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
		throw new SsrfBlockedError(`SSRF guard: refusing disallowed scheme ${parsed.protocol}`);
	}
	let resp: Awaited<ReturnType<typeof undiciRequest>>;
	try {
		resp = await undiciRequest(url, {
			dispatcher,
			signal: requestSignal(signal),
		});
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

/** The SSRF-guarded default transport. The directory host is derived from a
 * caller-supplied Signature-Agent and the fetch runs BEFORE the ed25519 check,
 * so an unguarded default would be a pre-auth SSRF lever. Runs on undici through
 * the guarded connector (see ssrfGuard): the initial URL's scheme is vetted
 * deny-by-default, every dial (initial + each redirect hop) is address-checked and
 * pinned, the redirect chain is bounded to MAX_REDIRECTS, and undici owns
 * status/redirect/1xx so a non-2xx is an ordinary response, never a crash. One
 * Agent backs it, shared by every resolver that takes it. */
export const guardedFetch: FetchLike = transport(new Agent({ connect: ssrfGuard() }), allowedScheme);

/** guardedFetch's transport with `trust`'s roots: guardedFetch itself when `trust` names
 * none, else a transport of its own, built for the caller and held by it. */
export function guardedFetchFor(trust: TrustOptions): FetchLike {
	if (trust.ca === undefined) return guardedFetch;
	return transport(new Agent({ connect: ssrfGuard(trust) }), allowedScheme);
}

// ---------------------------------------------------------------------------
// The ONE env-driven, best-effort guarded fetch factory.
// ---------------------------------------------------------------------------

/** Read a boolean env flag: true iff the value is "true" (any case) or "1". Every
 * other value (including unset and "0") is false. */
function envFlag(name: string): boolean {
	return ["true", "1"].includes((process.env[name] ?? "").toLowerCase());
}

/** Whether the dial-time address guard is disabled (SKIP_SSRF). Default: off.
 *
 * Exported because the client tier builds its own dispatchers and has to honour the same
 * deployment flag this tier does — Go reads it in NewGuardedTransport and Python in
 * guarded_client, so a TypeScript client that ignored it would be the one place the
 * documented opt-out did nothing. */
export function skipSSRF(): boolean {
	return envFlag("SKIP_SSRF");
}

/** Whether plaintext http is permitted (ALLOW_INSECURE); else https-only. Default: off. */
function allowInsecure(): boolean {
	return envFlag("ALLOW_INSECURE");
}

/** The two-flag scheme decision: https always, http only under ALLOW_INSECURE,
 * everything else denied (a scheme denylist is unwinnable — ftp, telnet, gopher,
 * file, data, …). Case-insensitive. */
export function schemeGuardAllows(scheme: string): boolean {
	const s = scheme.toLowerCase();
	if (s === "https") return true;
	return s === "http" && allowInsecure();
}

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
	if (!schemeGuardAllows(parsed.protocol.replace(/:$/, ""))) {
		throw new SsrfBlockedError(`SSRF guard: refusing disallowed scheme ${parsed.protocol}`);
	}
}

/** The ONE public env-driven best-effort guarded fetch factory — every consumer's
 * fetch for any third-party-influenceable request. Two orthogonal env flags drive
 * it: SKIP_SSRF toggles the dial-time address guard (default: on), ALLOW_INSECURE
 * toggles the scheme guard (default: https-only). There is no deployment-stack
 * allow-list and no config error. Both paths use a per-factory undici Agent, which
 * takes no proxy from the environment, so a proxied CONNECT cannot tunnel a private
 * target past the (guarded) dial guard, and both carry the same request timeout.
 * Returns a FetchLike closing over one dispatcher. */
export function guardedFetchFromEnv(): FetchLike;
/** guardedFetchFromEnv, every dial trusting `trust.ca` in place of Node's default roots,
 * whether or not SKIP_SSRF turned the address guard off. */
export function guardedFetchFromEnv(trust: TrustOptions): FetchLike;
export function guardedFetchFromEnv(trust: TrustOptions = {}): FetchLike {
	return transport(dialAgent(true, trust), schemeGuardAllows);
}

/** Default transport for a resolver whose URL is a FIXED, operator-chosen address
 * (the well-known JWKS): NOT SSRF-guarded. An on-prem JWKS may legitimately be
 * private, and the operator rather than an attacker chose it.
 *
 * Which default a resolver takes follows its URL's PROVENANCE, and that is the
 * whole rule — the Go oracle states it in the options struct these ports mirror.
 * A fixed operator-chosen URL takes this transport. A REQUEST-DERIVED host — the
 * WBA directory named by a Signature-Agent header, an Exchange domain read off an
 * offer or a registration — takes `guardedFetchFromEnv`, because the party
 * choosing the address is not the party running the process.
 *
 * Do not reach for this transport for a new resolver without first asking where
 * its URL comes from.
 *
 * It runs on an undici Agent rather than the global fetch, which a Node release that
 * supports NODE_USE_ENV_PROXY (or --use-env-proxy) routes through the proxy HTTP_PROXY
 * names when that is set; an Agent takes no proxy from the environment. Like the
 * guarded transport, it bounds the body to MAX_DOC_BYTES and follows at most
 * MAX_REDIRECTS redirects. */
export const defaultFetch: FetchLike = transport(dialAgent(false), allowedScheme);

/** defaultFetch's transport with `trust`'s roots: defaultFetch itself when `trust` names
 * none, else a transport of its own, built for the caller and held by it. */
export function defaultFetchFor(trust: TrustOptions): FetchLike {
	if (trust.ca === undefined) return defaultFetch;
	return transport(dialAgent(false, trust), allowedScheme);
}
