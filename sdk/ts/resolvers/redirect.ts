// The one redirect step of the resolvers: which statuses are followed, where a Location
// leads, which hops are refused, and the cap on the chain. The document read (fetch.ts)
// and the follower of the Node transports (http.ts) both take every answer through it,
// and differ only in the error a refusal raises. Edge-safe, like the read.

import { allowedScheme, MAX_REDIRECTS, malformedURLRefusal, redirectChainRefused, schemeRefusal } from "./ssrf.ts";

/** The statuses followed as a redirect: 301, 302, 303, 307 and 308, whose Location names
 * where the resource now is (RFC 9110, section 15.4). A 300's Location is only the
 * server's preferred choice among several, and 304 names no target, so any other 3xx is
 * an answer. Go's net/http and httpx follow the same five, so the three SDKs agree. */
const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);

/** What one answer of a chain comes to: the answer itself, a hop to `next`, or a refusal
 * of the chain. A refusal's `reason` is a phrase the caller completes with the URL it was
 * asked for; `refusal` is the typed refusal that carries its token, so every caller
 * reports the same one: the scheme refusal (schemeRefusal, scheme_refused) for a hop
 * refused for the scheme it names, and the malformed-URL refusal (malformedURLRefusal,
 * malformed_url) for a Location that does not parse. The other refusals carry none. */
export type RedirectStep =
	| { kind: "answer" }
	| { kind: "follow"; next: URL }
	| { kind: "refuse"; reason: string; refusal?: Error };

function refuse(reason: string, refusal?: Error): RedirectStep {
	return refusal === undefined ? { kind: "refuse", reason } : { kind: "refuse", reason, refusal };
}

/**
 * redirectStep decides what an answer with `status` and `location`, from `current`, comes
 * to, when `followed` redirects of its chain were followed before it.
 *
 * A status outside REDIRECT_STATUSES is the answer. A redirect past MAX_REDIRECTS is
 * refused, as is one with no Location or one whose Location does not parse. The Location
 * is resolved against the current URL, as a browser resolves it, and the hop is refused
 * when it leaves http(s), steps down from https to plaintext http (an on-path party could
 * then answer for the origin), or carries credentials, which would send a different
 * request from the one the URL names.
 */
export function redirectStep(
	current: URL,
	status: number,
	location: string | null | undefined,
	followed: number,
): RedirectStep {
	if (!REDIRECT_STATUSES.has(status)) return { kind: "answer" };
	if (redirectChainRefused(followed + 1)) return refuse(`more than ${MAX_REDIRECTS} redirects`);
	if (location === null || location === undefined || location === "") return refuse("a redirect with no Location");
	let next: URL;
	try {
		next = new URL(location, current);
	} catch (err) {
		return refuse("a redirect to an unparseable Location", malformedURLRefusal(String(err)));
	}
	const scheme = next.protocol.replace(/:$/, "");
	if (!allowedScheme(scheme)) return refuse(`a redirect to a ${next.protocol} URL`, schemeRefusal(scheme));
	if (current.protocol === "https:" && next.protocol === "http:") {
		return refuse("a redirect from https to plaintext http", schemeRefusal(scheme));
	}
	if (next.username !== "" || next.password !== "") return refuse("a redirect carrying credentials");
	return { kind: "follow", next };
}
