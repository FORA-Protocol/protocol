// The one redirect step of the resolvers: which statuses are followed, where a Location
// leads, which hops are refused, and the cap on the chain. The document read (fetch.ts)
// and the follower of the Node transports (http.ts) both take every answer through it,
// and differ only in the error a refusal raises. Edge-safe, like the read.

import {
	allowedScheme,
	MAX_REDIRECTS,
	malformedURLRefusal,
	redirectChainRefused,
	redirectRefusal,
	schemeRefusal,
} from "./ssrf.ts";

/** The statuses followed as a redirect: 301, 302, 303, 307 and 308, whose Location names
 * where the resource now is (RFC 9110, section 15.4). A 300's Location is only the
 * server's preferred choice among several, and 304 names no target, so any other 3xx is
 * an answer. Go's net/http and httpx follow the same five, so the three SDKs agree. */
const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);

/** What one answer of a chain comes to: the answer itself, a hop to `next`, or a refusal
 * of the chain. A refusal's `reason` is a phrase the caller completes with the URL it was
 * asked for; `refusal` is the typed refusal that carries its token, so every caller
 * reports the same one: the malformed-URL refusal (malformedURLRefusal, malformed_url)
 * for a Location that does not parse, the redirect refusal (redirectRefusal,
 * redirect_refused) for the hop past the cap and one carrying credentials, and the scheme
 * refusal (schemeRefusal, scheme_refused) for a hop refused for the scheme it names. */
export type RedirectStep =
	| { kind: "answer" }
	| { kind: "follow"; next: URL }
	| { kind: "refuse"; reason: string; refusal: Error };

/** The refusal of a hop the redirect rule refuses, for `reason`, token redirect_refused. */
function refuseHop(reason: string): RedirectStep {
	return { kind: "refuse", reason, refusal: redirectRefusal(reason) };
}

/**
 * redirectTarget is where an answer with `status` and `location` leads from `current`: the
 * answer itself for a status outside REDIRECT_STATUSES or a redirect with no Location, the
 * malformed-URL refusal for a Location that does not parse, and otherwise the hop to the
 * Location resolved against `current`, before any rule of the chain is applied. A read that
 * follows no redirect takes its answer through it too, so a Location that does not parse is
 * malformed_url on every read, as in Go and Python, whose clients parse it first.
 */
export function redirectTarget(current: URL, status: number, location: string | null | undefined): RedirectStep {
	if (!REDIRECT_STATUSES.has(status)) return { kind: "answer" };
	if (location === null || location === undefined || location === "") return { kind: "answer" };
	try {
		return { kind: "follow", next: new URL(location, current) };
	} catch (err) {
		const reason = "a redirect to an unparseable Location";
		return { kind: "refuse", reason, refusal: malformedURLRefusal(String(err)) };
	}
}

/**
 * redirectStep decides what an answer with `status` and `location`, from `current`, comes
 * to, when `followed` redirects of its chain were followed before it.
 *
 * A status outside REDIRECT_STATUSES is the answer, and so is a redirect with no
 * Location, which names no target, as Go's net/http and the Python SDK's clients answer it. A Location that
 * does not parse is refused. A redirect past MAX_REDIRECTS is refused. The Location is
 * resolved against the current URL, as a browser resolves it, and the hop is refused
 * when it carries credentials, which would send a different request from the one the URL
 * names, when it leaves http(s), or when it steps down from https to plaintext http (an
 * on-path party could then answer for the origin). Go's guarded clients check in this order
 * too. The protocol says what is checked, not in what order, so a redirect that breaks two
 * rules may be refused for either: the Python clients check the Location before httpx
 * counts the hop against the cap.
 */
export function redirectStep(
	current: URL,
	status: number,
	location: string | null | undefined,
	followed: number,
): RedirectStep {
	const target = redirectTarget(current, status, location);
	if (target.kind !== "follow") return target;
	const next = target.next;
	if (redirectChainRefused(followed + 1)) return refuseHop(`more than ${MAX_REDIRECTS} redirects`);
	if (next.username !== "" || next.password !== "") return refuseHop("a redirect carrying credentials");
	const scheme = next.protocol.replace(/:$/, "");
	if (!allowedScheme(scheme)) {
		return { kind: "refuse", reason: `a redirect to a ${next.protocol} URL`, refusal: schemeRefusal(scheme) };
	}
	if (current.protocol === "https:" && next.protocol === "http:") {
		return { kind: "refuse", reason: "a redirect from https to plaintext http", refusal: schemeRefusal(scheme) };
	}
	return { kind: "follow", next };
}
