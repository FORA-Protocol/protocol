// The evidence behind /resources/transparent-collective/ ("A fair licensing
// collective"): every factual claim the article makes, the verbatim quote that
// supports it and its source. Rendered at
// /resources/transparent-collective/evidence/. Each claim id is an anchor, so
// the article can link to #<id>. Groups follow the article's sections.
//
// Kinds: 'primary' (the source itself says it, FORA's own docs and spec
// included), 'reported' (press or another third party), 'reading' (an
// inference drawn from the sources, an absence, or how a collective on FORA
// is meant to work; the reasoning is in note).
//
// Quotes are copied from the saved source text and checked by script against
// it. Non-English quotes are given in the original, with a translation in the
// note. Two documents ILC shows publishers in its portal have no public URL, so
// they are cited by section. Links go to readable pages, never to a commit.

export type EvidenceKind = "primary" | "reported" | "reading";

export interface EvidenceSource {
	title: string;
	by: string;
	url?: string;
	/** Section, paragraph, clause or field, where there is one. */
	locator?: string;
}

export interface EvidenceClaim {
	/** Anchor id, unique on the page. */
	id: string;
	claim: string;
	/** Verbatim; " … " joins separate passages of the same source. None on an
	 *  absence or a status statement, where no passage says it. */
	quote?: string;
	source: EvidenceSource;
	kind: EvidenceKind;
	note?: string;
	/** Subheading inside a group, where the group has parts. */
	topic?: string;
}

export interface EvidenceGroup {
	id: string;
	title: string;
	claims: EvidenceClaim[];
}

/** When the sources were checked, for the page's intro line. */
export const EVIDENCE_CHECKED = "November 2026";
