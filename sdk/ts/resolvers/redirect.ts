// The redirect policy of a document read: which statuses it follows, and where a
// Location leads or why the hop is refused. Edge-safe, like the read in fetch.ts that
// follows it.

import { DirectoryUnavailable } from "./errors.ts";
import { allowedScheme } from "./ssrf.ts";

/** The statuses a read follows as a redirect: those whose Location names where the
 * document now is. Any other 3xx is an unavailable document. */
export const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);

/** Where a redirect from `current` leads, or a refusal. The Location is resolved
 * against the current URL, as a browser resolves it, and the hop is refused when it
 * leaves http(s), steps down from https to plaintext http — an on-path party could then
 * answer for the origin — or carries credentials, which would send a different request
 * from the one the URL names. */
export function redirectTarget(current: URL, location: string | null, url: string): URL {
	if (location === null || location === "") {
		throw new DirectoryUnavailable(`a redirect with no Location for ${url}`);
	}
	let next: URL;
	try {
		next = new URL(location, current);
	} catch {
		throw new DirectoryUnavailable(`a redirect to an unparseable Location for ${url}`);
	}
	if (!allowedScheme(next.protocol.replace(/:$/, ""))) {
		throw new DirectoryUnavailable(`a redirect to a ${next.protocol} URL for ${url}`);
	}
	if (current.protocol === "https:" && next.protocol === "http:") {
		throw new DirectoryUnavailable(`a redirect from https to plaintext http for ${url}`);
	}
	if (next.username !== "" || next.password !== "") {
		throw new DirectoryUnavailable(`a redirect carrying credentials for ${url}`);
	}
	return next;
}
