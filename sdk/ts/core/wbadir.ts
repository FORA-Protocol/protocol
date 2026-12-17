// The pure half of the Web Bot Auth key-directory rules, as Go's internal/wbadir holds them: the
// well-known path a key directory is served at and its URL, the check that a value is the ASCII
// serialization of an https origin, the reader of a Signature-Agent value, and the reason tokens of
// the Signature-Agent member rules. The signers, the verifiers and the Broker purchase check all read
// a value through readKeyDirectory, and the resolvers take the path from here, so the SDK states
// each once.
//
// Nothing here throws or names the profile's error type: a check returns why a value is refused,
// and core/wba.ts turns that into the typed refusal, so this module imports nothing from it. Not an
// entry point of the package; the public names it holds are re-exported by the entry points that use
// them.

import { redactUserinfo } from "../src/host-ref.ts";
import { HTTPS_DEFAULT_PORT, MAX_PORT, MIN_PORT } from "../src/ports.ts";

/** The well-known path a Web Bot Auth key directory is served at (RFC 8615, registered by the Web
 * Bot Auth draft). resolvers/documents.ts exports it as WBA_DIRECTORY_PATH. */
export const KEY_DIRECTORY_PATH = "/.well-known/http-message-signatures-directory";

/** keyDirectoryUrl is the URL of the key directory served from `origin`, a scheme and authority with
 * no trailing slash: the URL a signer names, a verifier reports as keyDirectory, and a resolver
 * fetches (Go wbadir.URL). */
export function keyDirectoryUrl(origin: string): string {
	return origin + KEY_DIRECTORY_PATH;
}

/**
 * SignatureAgentRefusal is the reason token of a refused Signature-Agent member, from the shared
 * vocabulary (sdk/parity/reasons.json): "signature_agent_form", a form the profile refuses;
 * "signature_agent_ignored", a member that carries parameters, which WG-01 §5.2.1 has a verifier
 * ignore; "signature_agent_not_origin", a value whose scheme and authority are not an https origin;
 * and "signature_agent_not_key_directory", an https origin followed by anything but the well-known
 * path. The Go SDK reports the same tokens through helpers.RefusalReason, the Python SDK through
 * refusal_reason. A verifier answers every one of them coarsely, so the token is for the
 * verifier's own log.
 */
export type SignatureAgentRefusal =
	| "signature_agent_form"
	| "signature_agent_ignored"
	| "signature_agent_not_origin"
	| "signature_agent_not_key_directory";

// The member rules, keyed by token. The Record type makes the compiler hold this object to the
// union above, key for key, so the two cannot drift apart.
const MEMBER_RULES: Readonly<Record<SignatureAgentRefusal, true>> = {
	signature_agent_form: true,
	signature_agent_ignored: true,
	signature_agent_not_origin: true,
	signature_agent_not_key_directory: true,
};

/** memberRule reports whether `reason` is a refusal of the Signature-Agent member a signature
 * covers (Go wbadir.MemberRule): the one statement of which refusals those are. */
export function memberRule(reason: string): reason is SignatureAgentRefusal {
	return Object.hasOwn(MEMBER_RULES, reason);
}

/** refusalMessage is the message of a refused Signature-Agent value: the value, its userinfo
 * redacted because a Signature-Agent can carry a credential and the message reaches logs, then
 * `why`. */
export function refusalMessage(value: string, why: string): string {
	return `Signature-Agent ${JSON.stringify(redactUserinfo(value))} ${why}`;
}

/** What readKeyDirectory reads from a Signature-Agent value: the https origin of the key directory it
 * names, or the token and message of its refusal. */
export type KeyDirectoryRead =
	| { ok: true; origin: string }
	| { ok: false; reason: "signature_agent_not_origin" | "signature_agent_not_key_directory"; message: string };

/**
 * readKeyDirectory reads a Signature-Agent value as the key directory it names (Go
 * wbadir.ReadKeyDirectory). Two values name one: the well-known URL
 * https://<origin>/.well-known/http-message-signatures-directory, the form WG-01 signers send, and
 * the bare origin https://<origin>, which FORA completes to that URL (part of FORA's listed
 * Signature-Agent departure; the identity is the host in both readings). <origin> is what
 * originRefusal accepts. Another scheme, or an authority that is not such an origin, is
 * "signature_agent_not_origin"; an https origin followed by another path, a query or a fragment is
 * "signature_agent_not_key_directory". The path is compared byte for byte, with no normalization.
 */
export function readKeyDirectory(value: string): KeyDirectoryRead {
	if (!value.startsWith("https://")) {
		return {
			ok: false,
			reason: "signature_agent_not_origin",
			message: refusalMessage(value, "does not start with https://"),
		};
	}
	const rest = value.slice("https://".length);
	const cut = rest.search(/[/?#]/);
	const end = cut < 0 ? rest.length : cut;
	const origin = value.slice(0, "https://".length + end);
	const notOrigin = originRefusal(origin);
	if (notOrigin !== undefined) {
		return { ok: false, reason: "signature_agent_not_origin", message: refusalMessage(origin, notOrigin) };
	}
	const tail = rest.slice(end);
	if (tail === "" || tail === KEY_DIRECTORY_PATH) return { ok: true, origin };
	const why = tail.includes("#")
		? "carries a fragment"
		: tail.includes("?")
			? "carries a query"
			: `names a path other than ${KEY_DIRECTORY_PATH}`;
	return { ok: false, reason: "signature_agent_not_key_directory", message: refusalMessage(value, why) };
}

/**
 * originRefusal returns why `s` is not the ASCII serialization of an https origin, or undefined when
 * it is one: "https://" followed by a lowercase host (an IP literal allowed, an IPv6 one in brackets)
 * and, only when it is not 443, ":port". A host that ends in a dot is refused: "agent.example." and
 * "agent.example" name one host, and WG-01 §5.5 compares identifiers after the RFC 3986
 * normalization, which keeps the dot, so accepting it would give one key directory a second
 * identity. The reason is phrased to follow the quoted value in a message (refusalMessage);
 * core/wba.ts checkHttpsOrigin states the rule for callers.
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
// letters, digits, '-', '.' and '_' only, with no empty label and no trailing dot.
function isOriginHostName(name: string): boolean {
	if (name === "" || name.startsWith(".") || name.endsWith(".") || name.includes("..")) return false;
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
