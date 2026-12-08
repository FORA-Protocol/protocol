// Inline markup for resource pages that also appears inside HTML strings (a
// GlanceCard cell, a table cell, a step): a status tag and a citation marker.
// Their styles are global, in styles/landing.css ("Resource-page atoms"), so
// they look the same wherever a string lands. StatusTag.astro renders the same
// markup as statusTag(), so a tag in a component and a tag in a string match.
import { STATUS, type StatusKey } from "../data/content-marketplaces";

/** A status pill: Live, Beta, Closed beta, Pilot, Preview, Experimental, Design, Roadmap, Not public. */
export function statusTag(status: StatusKey): string {
	return `<span class="status-tag status-tag--${status}">${STATUS[status].label}</span>`;
}

/**
 * Citation markers: cite(1, 2) gives "[1, 2]", each number linked to its
 * entry in the page's numbered SourceList (id="src-N").
 */
export function cite(...n: number[]): string {
	return `<span class="cite">[${n.map((i) => `<a href="#src-${i}">${i}</a>`).join(", ")}]</span>`;
}

/** A link as an HTML string, for copy that goes through `set:html`. */
export function link(href: string, text: string): string {
	return `<a href="${href}">${text}</a>`;
}

/** Turns each [N] or [N, M] marker in the copy into a citation link, as `cite` does. */
export function cites(copy: string): string {
	return copy.replace(/\[(\d+(?:, \d+)*)\]/g, (_, numbers: string) => cite(...numbers.split(", ").map(Number)));
}

/** A source entry for a page's numbered SourceList, checked on `checked` (ISO date). */
export function sourceChecked(checked: string) {
	return (title: string, publisher: string, href: string) => ({ title, publisher, href, checked });
}
