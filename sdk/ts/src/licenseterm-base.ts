// The vocabulary of the license-term rules: the rule names, the verdicts and the loose-object readers (see licenseterm.ts).

/** Rejects a bare (non-namespaced) Pricing.unit that is not a registered metering token. */
export const RULE_PRICING_UNIT_REGISTERED = "pricing.unit.registered";

/** Rejects a bare Quota.metric that is not a registered quota token. */
export const RULE_QUOTA_METRIC_REGISTERED = "quota.metric.registered";

/**
 * Rejects a restriction whose permitted and prohibited lists name the same token
 * once both are canonicalised. The wire tier's rule compares the tokens AS
 * WRITTEN, so two accepted spellings of one token — an alias beside its
 * registered form, or two spellings differing only in ASCII case — pass it and
 * collide only after the fold.
 */
export const RULE_RESTRICTION_CANONICAL_DISJOINT = "restriction.canonical_disjoint";

/** Warns about a bare restriction token not registered on its axis; the term is accepted. */
export const RULE_RESTRICTION_TOKEN_REGISTERED = "restriction.token.registered";

/** Warns about an OBLIGATION_KIND_OTHER obligation carrying no detail. */
export const RULE_OBLIGATION_OTHER_REQUIRES_DETAIL = "obligation.other.requires_detail";

/**
 * One reason an entry or a term would be refused. `rule` is the rule id (an
 * ingest-tier id above, a cross-field CEL id, or `field.<zod issue code>` for a
 * field-level refusal — the field-level ids are language-local); `path` is the
 * snake_case proto-JSON field path relative to the checked message; `token` is
 * the offending value when the rule is about one token, else "".
 */
export interface RuleViolation {
	rule: string;
	path: string;
	token: string;
	message: string;
}

/** One non-fatal finding; `message` is the exact wire string of the warning. */
export interface RuleWarning {
	rule: string;
	path: string;
	token: string;
	message: string;
}

/**
 * What validateLicenseTerm reports for one term. Every check but the disjointness
 * one reads the term as already canonical; that one folds what it compares, so it
 * is correct on a term as authored too.
 */
export interface TermVerdict {
	violation: RuleViolation | null;
	warnings: RuleWarning[];
	/** The reason token of the verdict: "rule_violation" when the term carries a violation, "" when it
	 * does not. */
	reason: string;
}

/** What validateResourceEntry reports: both tiers, wire tier first. */
export interface EntryVerdict {
	ok: boolean;
	violations: RuleViolation[];
	warnings: RuleWarning[];
	/** The reason token of the verdict: "rule_violation" when the entry carries a violation, "" when it
	 * carries none. */
	reason: string;
}

/** The reason token of a license term or resource entry that a rule refuses. */
export const RULE_VIOLATION = "rule_violation";
