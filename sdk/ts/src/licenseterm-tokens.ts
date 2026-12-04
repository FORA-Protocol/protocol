// Restriction tokens: their canonical form, whether the registry knows them, and the findings about them (see licenseterm.ts).

import * as functiontokens from "../../../gen/ts/vocab/functiontokens.ts";
import * as geographytokens from "../../../gen/ts/vocab/geographytokens.ts";
import * as usertypes from "../../../gen/ts/vocab/usertypes.ts";
import {
	RULE_RESTRICTION_CANONICAL_DISJOINT,
	RULE_RESTRICTION_TOKEN_REGISTERED,
	type RuleViolation,
	type RuleWarning,
} from "./licenseterm-base.ts";
import { asArr, type Obj, str } from "./loose-object.ts";

const KIND_FUNCTION = "RESTRICTION_KIND_FUNCTION";

const KIND_GEOGRAPHY = "RESTRICTION_KIND_GEOGRAPHY";

const KIND_USER_TYPE = "RESTRICTION_KIND_USER_TYPE";

// The enum's zero, as the oracle spells it when a restriction carries no kind.
const KIND_UNSPECIFIED = "RESTRICTION_KIND_UNSPECIFIED";

function isJSONWhitespace(c: string): boolean {
	return c === " " || c === "\t" || c === "\n" || c === "\r";
}

// The four RFC 8259 whitespace characters and nothing else, so a token padded
// with a non-breaking space stays padded, in every language.
function trimJSONWhitespace(s: string): string {
	let start = 0;
	let end = s.length;
	while (start < end && isJSONWhitespace(s.charAt(start))) start++;
	while (end > start && isJSONWhitespace(s.charAt(end - 1))) end--;
	return s.slice(start, end);
}

// ASCII letters only — no flag on the class, so no Unicode case folding.
function asciiLower(s: string): string {
	return s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
}

function asciiUpper(s: string): string {
	return s.replace(/[a-z]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 32));
}

export function hasCanonicalRule(kind: string): boolean {
	return kind === KIND_FUNCTION || kind === KIND_USER_TYPE || kind === KIND_GEOGRAPHY;
}

function isNamespacedToken(token: string): boolean {
	return token.includes(":");
}

// Two uppercase ASCII letters — the structural shape of an ISO 3166-1 alpha-2
// code, which the geography registry deliberately does not enumerate.
function isISOAlpha2(token: string): boolean {
	if (token.length !== 2) return false;
	const a = token.charCodeAt(0);
	const b = token.charCodeAt(1);
	return a >= 65 && a <= 90 && b >= 65 && b <= 90;
}

/**
 * canonicalRestrictionToken returns the canonical form of a restriction token
 * on an axis (`kind` is the RestrictionKind enum NAME): RFC 8259 whitespace
 * trimmed, ASCII case folded (lower for FUNCTION and USER_TYPE, upper for
 * GEOGRAPHY) and, where the axis authors aliases, the alias resolved to its
 * registered token. OTHER and any unknown axis are returned unchanged.
 * Applying it twice is a fixed point.
 */
export function canonicalRestrictionToken(kind: string, token: string): string {
	switch (kind) {
		case KIND_FUNCTION:
			return functiontokens.canonical(asciiLower(trimJSONWhitespace(token)));
		case KIND_USER_TYPE:
			return usertypes.canonical(asciiLower(trimJSONWhitespace(token)));
		case KIND_GEOGRAPHY:
			return geographytokens.canonical(asciiUpper(trimJSONWhitespace(token)));
		default:
			return token;
	}
}

/**
 * knownRestrictionToken reports whether an already-canonical token is
 * registered on its axis. GEOGRAPHY admits the registered specials and any
 * two-uppercase-letter ISO 3166-1 alpha-2 code; OTHER and unknown axes never.
 */
export function knownRestrictionToken(kind: string, token: string): boolean {
	switch (kind) {
		case KIND_FUNCTION:
			return functiontokens.isRegistered(token);
		case KIND_USER_TYPE:
			return usertypes.isRegistered(token);
		case KIND_GEOGRAPHY:
			return geographytokens.isRegistered(token) || isISOAlpha2(token);
		default:
			return false;
	}
}

export function canonicalizeTokens(kind: string, tokens: unknown): unknown {
	if (!Array.isArray(tokens)) return tokens;
	return tokens.map((t) => (typeof t === "string" ? canonicalRestrictionToken(kind, t) : t));
}

export function bareUnregistered(token: string, registered: (s: string) => boolean): boolean {
	if (token === "" || isNamespacedToken(token)) return false;
	return !registered(token);
}

export function restrictionTokenWarning(kind: string, tok: string, path: string): RuleWarning | undefined {
	if (tok === "" || isNamespacedToken(tok) || knownRestrictionToken(kind, tok)) return undefined;
	return {
		rule: RULE_RESTRICTION_TOKEN_REGISTERED,
		path,
		token: tok,
		// An absent kind is the enum's zero, and the oracle names it: Go formats the
		// enum, which spells the unset value rather than leaving a gap. These strings
		// are the exact bytes an Exchange puts in warnings[], so a doubled space here
		// is a real difference in what a publisher is told, not a rendering detail.
		message: `unregistered ${kind || KIND_UNSPECIFIED} restriction token "${tok}" (term accepted)`,
	};
}

/**
 * canonicalDisjointViolation returns the violation for the first permitted token
 * of r whose canonical form is also the canonical form of one of its prohibited
 * tokens, or undefined when the two lists name no token in common. It
 * canonicalises what it compares rather than trusting the term to have been
 * normalised, and it runs on every axis — where the fold is a no-op the check is
 * plain equality, which is what a server that never asked for the wire tier
 * needs. The finding names the canonical token, not the spellings that produced
 * it, so the message does not depend on whether the caller folded first.
 *
 * An element that is not a string is SKIPPED rather than coerced. Coercing it to ""
 * would report two ill-typed elements as a collision on the empty token, which names
 * the wrong fault; the wire tier already refuses a non-string where the schema says
 * string, the same division this file applies to an empty or namespaced token. Two
 * genuinely empty strings still collide, which is what the Go oracle answers.
 */
export function canonicalDisjointViolation(i: number, r: Obj): RuleViolation | undefined {
	const permitted = asArr(r.permitted);
	const prohibited = asArr(r.prohibited);
	if (permitted.length === 0 || prohibited.length === 0) return undefined;
	const kind = str(r.kind);
	const banned = new Set(
		prohibited.filter((t) => typeof t === "string").map((t) => canonicalRestrictionToken(kind, t)),
	);
	for (let j = 0; j < permitted.length; j++) {
		const tok = permitted[j];
		if (typeof tok !== "string") continue;
		const canon = canonicalRestrictionToken(kind, tok);
		if (!banned.has(canon)) continue;
		return {
			rule: RULE_RESTRICTION_CANONICAL_DISJOINT,
			path: `restrictions[${i}].permitted[${j}]`,
			token: canon,
			message: `restriction token "${canon}" is both permitted and prohibited after canonicalisation`,
		};
	}
	return undefined;
}
