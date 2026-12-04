import { HUB_SOURCES_A } from "./content-marketplaces-hub-sources-a";
import { HUB_SOURCES_B } from "./content-marketplaces-hub-sources-b";

// The SourceList, numbered in order of first citation: an entry's position,
// counted across the groups, is the N in cite(N).
export const SOURCES = [...HUB_SOURCES_A, ...HUB_SOURCES_B];
const FLAT = SOURCES.flatMap((g): { href?: string | undefined }[] => g.items);
/** Entry N's URL, for an inline link to the same source. */
export const src = (n: number, anchor = "") => {
	const entry = FLAT[n - 1];
	if (!entry) throw new Error(`content marketplaces hub: no source number ${n}`);
	return `${entry.href}${anchor}`;
};
