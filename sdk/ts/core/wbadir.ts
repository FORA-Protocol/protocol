// The pure half of the Web Bot Auth key-directory rules: the well-known path a key directory is
// served at, and the check that a value is the ASCII serialization of an https origin. Port of the
// pure parts of sdk/go/internal/wbadir. The signers, the verifiers and the Broker purchase check reach
// the check through core/wba.ts, and the resolvers take the path from here, so the SDK states each
// once.
//
// Nothing here throws or names the profile's error type: a check returns why a value is refused, and
// core/wba.ts turns that into the typed refusal, so this module imports nothing from it. Not an entry
// point of the package.

import { HTTPS_DEFAULT_PORT, MAX_PORT, MIN_PORT } from "../src/ports.ts";

/** The well-known path a Web Bot Auth key directory is served at (RFC 8615, registered by the Web
 * Bot Auth draft). resolvers/documents.ts exports it as WBA_DIRECTORY_PATH. */
export const KEY_DIRECTORY_PATH = "/.well-known/http-message-signatures-directory";

/**
 * originRefusal returns why `s` is not the ASCII serialization of an https origin, or undefined when
 * it is one: "https://" followed by a lowercase host (an IP literal allowed, an IPv6 one in brackets)
 * and, only when it is not 443, ":port". The reason is phrased to follow the quoted value in a
 * message; core/wba.ts checkHttpsOrigin states the rule for callers.
 */
export function originRefusal(s: string): string | undefined {
	if (!s.startsWith("https://")) return "does not start with https://";
	const rest = s.slice("https://".length);
	if (rest === "" || /[/?#@\\%]/.test(rest)) return "carries more than a host and port";
	if (Array.from(rest, (ch) => ch.charCodeAt(0)).some(isNonOriginByte)) return "is not a lowercase ASCII origin";
	const split = splitHostPort(rest);
	if (split === undefined || split.host === "") return "is not a host[:port]";
	const { host, port } = split;
	if (host.includes(":") ? !isIPv6(host) : !isOriginHostName(host)) return "is not a host[:port]";
	return port === undefined ? undefined : portRefusal(port);
}

// isNonOriginByte reports whether a UTF-16 unit cannot appear in a lowercase ASCII origin: non-ASCII,
// a control or space, or an uppercase letter.
function isNonOriginByte(c: number): boolean {
	return c >= 0x80 || c < 0x21 || (c >= 0x41 && c <= 0x5a);
}

// portRefusal is why `port` cannot appear in an origin, or undefined when it can.
function portRefusal(port: string): string | undefined {
	const n = Number(port);
	if (!/^[0-9]+$/.test(port) || n < MIN_PORT || n > MAX_PORT || port[0] === "0") return "carries an invalid port";
	return n === HTTPS_DEFAULT_PORT ? "spells out the default port" : undefined;
}

// splitHostPort separates host from port the way a URL authority does: a bracketed IPv6
// literal, or a host with at most one colon. port is "" for a trailing colon and
// undefined when there is no colon at all.
function splitHostPort(rest: string): { host: string; port: string | undefined } | undefined {
	if (rest.startsWith("[")) {
		const close = rest.indexOf("]");
		if (close < 0) return undefined;
		const after = rest.slice(close + 1);
		if (after !== "" && !after.startsWith(":")) return undefined;
		return { host: rest.slice(1, close), port: after === "" ? undefined : after.slice(1) };
	}
	const colon = rest.indexOf(":");
	if (colon < 0) return { host: rest, port: undefined };
	if (rest.indexOf(":", colon + 1) >= 0) return undefined;
	return { host: rest.slice(0, colon), port: rest.slice(colon + 1) };
}

// isOriginHostName reports whether name is a lowercase registered name or IPv4 literal:
// letters, digits, '-', '.' and '_' only, with no empty label.
function isOriginHostName(name: string): boolean {
	if (name === "" || name.startsWith(".") || name.includes("..")) return false;
	return /^[a-z0-9._-]+$/.test(name);
}

// isIPv6 reports whether s is an IPv6 address in text form: eight 16-bit hex groups, or
// fewer around a single "::", the last two optionally written as a dotted IPv4 address.
function isIPv6(s: string): boolean {
	const halves = s.split("::");
	if (halves.length > 2) return false;
	const groups = (part: string): string[] => (part === "" ? [] : part.split(":"));
	const head = groups(halves[0] ?? "");
	const tail = halves.length === 2 ? groups(halves[1] ?? "") : [];
	const all = [...head, ...tail];
	let count = 0;
	for (let i = 0; i < all.length; i += 1) {
		const g = all[i] as string;
		if (i === all.length - 1 && g.includes(".")) {
			if (!isIPv4(g)) return false;
			count += 2;
		} else if (/^[0-9a-f]{1,4}$/.test(g)) {
			count += 1;
		} else {
			return false;
		}
	}
	return halves.length === 2 ? count < 8 : count === 8;
}

function isIPv4(s: string): boolean {
	const parts = s.split(".");
	return parts.length === 4 && parts.every((p) => /^[0-9]{1,3}$/.test(p) && Number(p) <= 255);
}
