// License-term canonicalisation and the ingest-tier checks — TS port of the
// sdk/go oracle (helpers/licenseterm.go), pinned to the shared
// licenseterm-vectors.json.
//
// A pushed entry passes two tiers at the Exchange. The wire tier is the
// generated field-level schema plus the cross-field (message-CEL) rules,
// applied to the entry as received. The ingest tier runs over the CANONICALISED
// terms: restriction tokens are folded and alias-resolved to their registered
// form, then a bare Pricing.unit or Quota.metric that is not a registered token
// is rejected, as is a restriction whose permitted and prohibited lists name one
// token once folded, while an unregistered restriction token and an
// OBLIGATION_KIND_OTHER obligation without detail are accepted with a warning
// that reaches PushResourcesResponse.warnings. The Exchange's own run is the
// deciding one; a client-side verdict is advice about what that run will say.
//
// Folding is ASCII-only and only RFC 8259 whitespace is trimmed — a platform
// Unicode fold turns U+212A KELVIN SIGN into "k" and a homograph into a
// registered token. Messages are the exact strings the Go oracle emits, which
// are the strings an Exchange puts on the wire.

import * as pricingunits from "../../../gen/ts/vocab/pricingunits.ts";
import * as quotametrics from "../../../gen/ts/vocab/quotametrics.ts";
import { JSON_NAME_ALIAS_ERROR, underWirePolicy, WireNamingError } from "../../../gen/ts/wire/base.ts";
import { ResourceEntrySchema } from "../../../gen/ts/wire/schemas.ts";
import { crossFieldRuleIds } from "./crossfield.ts";
import {
	type EntryVerdict,
	RULE_OBLIGATION_OTHER_REQUIRES_DETAIL,
	RULE_PRICING_UNIT_REGISTERED,
	RULE_QUOTA_METRIC_REGISTERED,
	RULE_VIOLATION,
	type RuleViolation,
	type RuleWarning,
	type TermVerdict,
} from "./licenseterm-base.ts";
import {
	bareUnregistered,
	canonicalDisjointViolation,
	canonicalizeTokens,
	hasCanonicalRule,
	restrictionTokenWarning,
} from "./licenseterm-tokens.ts";
import { asArr, asObj, type Obj, str } from "./loose-object.ts";

export type { EntryVerdict, RuleViolation, RuleWarning, TermVerdict } from "./licenseterm-base.ts";
export {
	RULE_OBLIGATION_OTHER_REQUIRES_DETAIL,
	RULE_PRICING_UNIT_REGISTERED,
	RULE_QUOTA_METRIC_REGISTERED,
	RULE_RESTRICTION_CANONICAL_DISJOINT,
	RULE_RESTRICTION_TOKEN_REGISTERED,
} from "./licenseterm-base.ts";
export { canonicalRestrictionToken, knownRestrictionToken } from "./licenseterm-tokens.ts";
export type { Obj } from "./loose-object.ts";

const OBLIGATION_KIND_OTHER = "OBLIGATION_KIND_OTHER";

/**
 * normalizeLicenseTerm returns a deep copy of the term (proto-JSON, snake_case)
 * with its restriction tokens rewritten to canonical form on every axis that
 * carries a canonicalisation rule. Nothing else moves. The input is untouched;
 * the Go oracle rewrites in place, and the corpus pins the output either way.
 */
export function normalizeLicenseTerm(term: Obj): Obj {
	const out = structuredClone(term);
	for (const r of asArr(out.restrictions)) {
		const restriction = asObj(r);
		if (!restriction) continue;
		const kind = str(restriction.kind);
		if (!hasCanonicalRule(kind)) continue;
		if (restriction.permitted !== undefined) {
			restriction.permitted = canonicalizeTokens(kind, restriction.permitted);
		}
		if (restriction.prohibited !== undefined) {
			restriction.prohibited = canonicalizeTokens(kind, restriction.prohibited);
		}
	}
	return out;
}

/** normalizeResourceEntry returns a deep copy with every term normalised. */
export function normalizeResourceEntry(entry: Obj): Obj {
	const out = structuredClone(entry);
	const terms = asArr(out.terms);
	if (terms.length) {
		out.terms = terms.map((t) => {
			const term = asObj(t);
			return term ? normalizeLicenseTerm(term) : t;
		});
	}
	return out;
}

/**
 * validateLicenseTerm runs the ingest-tier checks over one term, in a fixed
 * order: a bare Pricing.unit that is not registered, then the first offending
 * quota metric, then the first restriction whose permitted and prohibited lists
 * name one token once canonicalised. An accepted term carries one warning per
 * unregistered bare restriction token — restriction order, permitted before
 * prohibited — then one per OBLIGATION_KIND_OTHER obligation without detail.
 *
 * Every check but the disjointness one reads the term as already canonical. The
 * wire tier is not re-run here; disjointness is the one property both tiers
 * assert, over different values, so a term the boundary clears can still fail
 * here.
 */
export function validateLicenseTerm(term: Obj): TermVerdict {
	const unregistered = unregisteredTokenViolation(term);
	if (unregistered) return { violation: unregistered, warnings: [], reason: RULE_VIOLATION };
	const restrictions = asArr(term.restrictions);
	for (let i = 0; i < restrictions.length; i++) {
		const r = asObj(restrictions[i]);
		if (!r) continue;
		const violation = canonicalDisjointViolation(i, r);
		if (violation) return { violation, warnings: [], reason: RULE_VIOLATION };
	}
	return {
		violation: null,
		warnings: [...restrictionWarnings(restrictions), ...obligationWarnings(asArr(term.obligations))],
		reason: "",
	};
}

// unregisteredTokenViolation is the violation for a bare pricing unit or quota metric the
// registry does not know, or undefined when every one is registered or namespaced.
function unregisteredTokenViolation(term: Obj): RuleViolation | undefined {
	const unit = str(asObj(term.pricing)?.unit);
	if (bareUnregistered(unit, pricingunits.isRegistered)) {
		return {
			rule: RULE_PRICING_UNIT_REGISTERED,
			path: "pricing.unit",
			token: unit,
			message: `pricing unit "${unit}" is not a registered metering token`,
		};
	}
	const quotas = asArr(term.quotas);
	for (let i = 0; i < quotas.length; i++) {
		const metric = str(asObj(quotas[i])?.metric);
		if (bareUnregistered(metric, quotametrics.isRegistered)) {
			return {
				rule: RULE_QUOTA_METRIC_REGISTERED,
				path: `quotas[${i}].metric`,
				token: metric,
				message: `quota metric "${metric}" is not a registered quota token`,
			};
		}
	}
	return undefined;
}

// restrictionWarnings are the warnings for the restriction tokens the registry does not know.
function restrictionWarnings(restrictions: unknown[]): RuleWarning[] {
	const warnings: RuleWarning[] = [];
	for (let i = 0; i < restrictions.length; i++) {
		const r = asObj(restrictions[i]);
		if (!r) continue;
		const kind = str(r.kind);
		for (const side of ["permitted", "prohibited"] as const) {
			const tokens = asArr(r[side]);
			for (let j = 0; j < tokens.length; j++) {
				const w = restrictionTokenWarning(kind, str(tokens[j]), `restrictions[${i}].${side}[${j}]`);
				if (w) warnings.push(w);
			}
		}
	}
	return warnings;
}

// obligationWarnings are the warnings for an obligation of kind OTHER that carries no detail.
function obligationWarnings(obligations: unknown[]): RuleWarning[] {
	const warnings: RuleWarning[] = [];
	for (let i = 0; i < obligations.length; i++) {
		const o = asObj(obligations[i]);
		if (!o) continue;
		if (str(o.kind) === OBLIGATION_KIND_OTHER && str(o.detail) === "") {
			warnings.push({
				rule: RULE_OBLIGATION_OTHER_REQUIRES_DETAIL,
				path: `obligations[${i}].detail`,
				token: "",
				message: "obligation of kind OTHER has no detail (term accepted)",
			});
		}
	}
	return warnings;
}

// Zod 3 types an issue path as (string | number)[]; Zod 4 widens it to PropertyKey[].
// A symbol segment cannot occur on a JSON document, so it is rendered by name.
function zodPath(path: readonly PropertyKey[]): string {
	let out = "";
	for (const seg of path) {
		if (typeof seg === "number") out += `[${seg}]`;
		else out = out === "" ? String(seg) : `${out}.${String(seg)}`;
	}
	return out;
}

// Every message instance reachable from an entry that carries a cross-field
// rule, with its entry-relative path. The generated schema is field-level and
// the composed cross-field schemas attach per message, so the walk is explicit.
function crossFieldSites(entry: Obj): Array<{ path: string; message: string; value: unknown }> {
	// The entry itself carries one: every catalog term carries its pricing
	// (resource_entry.terms.pricing_required). It is the entry's rule, not the
	// term's, because the term an offer carries holds no price.
	const sites: Array<{ path: string; message: string; value: unknown }> = [
		{ path: "", message: "ResourceEntry", value: entry },
	];
	const terms = asArr(entry.terms);
	for (let i = 0; i < terms.length; i++) {
		const term = asObj(terms[i]);
		if (!term) continue;
		const base = `terms[${i}]`;
		sites.push({ path: base, message: "LicenseTerm", value: term });
		if (term.license !== undefined) sites.push({ path: `${base}.license`, message: "License", value: term.license });
		if (term.pricing !== undefined) sites.push({ path: `${base}.pricing`, message: "Pricing", value: term.pricing });
		const restrictions = asArr(term.restrictions);
		for (let j = 0; j < restrictions.length; j++) {
			sites.push({ path: `${base}.restrictions[${j}]`, message: "Restriction", value: restrictions[j] });
		}
		const obligations = asArr(term.obligations);
		for (let k = 0; k < obligations.length; k++) {
			const o = asObj(obligations[k]);
			sites.push({ path: `${base}.obligations[${k}]`, message: "Obligation", value: obligations[k] });
			if (o?.scope_license !== undefined) {
				sites.push({ path: `${base}.obligations[${k}].scope_license`, message: "License", value: o.scope_license });
			}
		}
	}
	return sites;
}

// wireTierViolations are the violations of the generated field-level schema, read under the wire
// policy (see validateResourceEntry).
function wireTierViolations(entry: Obj): RuleViolation[] {
	const violations: RuleViolation[] = [];
	try {
		const parsed = ResourceEntrySchema.safeParse(underWirePolicy(ResourceEntrySchema, entry, ""));
		if (!parsed.success) {
			for (const issue of parsed.error.issues) {
				violations.push({ rule: `field.${issue.code}`, path: zodPath(issue.path), token: "", message: issue.message });
			}
		}
	} catch (cause) {
		// The naming refusal is the one policy failure that throws rather than
		// returning an issue, so it is mapped to a violation here. Same id as the
		// Python port reports it under, so a consumer branches on one string.
		if (!(cause instanceof WireNamingError)) throw cause;
		violations.push({
			rule: `field.${JSON_NAME_ALIAS_ERROR}`,
			path: cause.path,
			token: "",
			message: cause.message,
		});
	}
	return violations;
}

/**
 * validateResourceEntry reports the verdict the Exchange reaches for one entry
 * (proto-JSON, snake_case), both tiers in the Exchange's order: the wire tier —
 * the generated field-level schema over the entry as given, plus every
 * cross-field rule reachable from it — then the ingest tier over a normalised
 * copy of the terms. The entry passed in is never modified. The Exchange stops
 * at the first tier that fails; this face reports both so a publisher fixes
 * everything in one round. Paths are relative to the entry.
 *
 * The wire tier runs UNDER THE WIRE POLICY, the same seam every other parse of a
 * generated schema in this SDK goes through. A generated schema describes the
 * message and cannot describe the two things that are true of the wire: a `null`
 * is how proto-JSON spells "no value" for any field, and a lowerCamelCase
 * json_name alias is out of contract. A bare safeParse would answer wrongly in
 * both directions on bodies a publisher really produces — an Exchange serving
 * EmitUnpopulated renders an unset message field as null, and stock
 * protojson.Marshal emits camelCase, which the schemas STRIP, so an entry whose
 * every multiword field was silently dropped would come back accepted. This
 * face exists to predict the Exchange's verdict, so it applies the Exchange's
 * reading of the bytes.
 */
export function validateResourceEntry(entry: Obj): EntryVerdict {
	const violations = wireTierViolations(entry);
	// Everything below reads members off the entry, so a value that is not an object
	// has nothing to walk. The parse above has already said so — a non-object yields
	// the schema's own type violation — and continuing would throw instead of
	// returning that verdict. A publisher feeding this a parsed JSONL line reaches
	// it with whatever the line held, so a malformed row must get a verdict like any
	// other refusal rather than an exception the Python port does not raise either.
	if (!asObj(entry))
		return {
			ok: violations.length === 0,
			violations,
			warnings: [],
			reason: violations.length === 0 ? "" : RULE_VIOLATION,
		};
	for (const site of crossFieldSites(entry)) {
		for (const id of crossFieldRuleIds(site.message, site.value)) {
			violations.push({ rule: id, path: site.path, token: "", message: `cross-field rule violated: ${id}` });
		}
	}
	const warnings: RuleWarning[] = [];
	const normalized = normalizeResourceEntry(entry);
	const terms = asArr(normalized.terms);
	for (let i = 0; i < terms.length; i++) {
		const term = asObj(terms[i]);
		if (!term) continue;
		const prefix = `terms[${i}].`;
		const verdict = validateLicenseTerm(term);
		if (verdict.violation) {
			violations.push({ ...verdict.violation, path: prefix + verdict.violation.path });
			continue;
		}
		for (const w of verdict.warnings) warnings.push({ ...w, path: prefix + w.path });
	}
	return { ok: violations.length === 0, violations, warnings, reason: violations.length === 0 ? "" : RULE_VIOLATION };
}
