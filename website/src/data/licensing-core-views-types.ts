// The shapes the Licensing Core views share, and the RSL namespace their files declare.
// licensing-core-views.ts holds the sources and the rule the statuses follow.

export type Status = "maps" | "differs" | "linked" | "none";

export const STATUSES: Record<Status, { label: string; meaning: string }> = {
	maps: { label: "Maps", meaning: "A field or word in the standard says what the license clause says." },
	differs: {
		label: "Different meaning",
		meaning:
			"The closest field or word has a narrower, wider or different meaning, or only flags that the license says more.",
	},
	linked: {
		label: "Only in the linked text",
		meaning: "No field says it, but a document the declaration links to does.",
	},
	none: { label: "Not representable", meaning: "No field says it, and the declaration links no document that does." },
};

export type View = {
	file: string;
	rows: { status: Status; text: string }[];
	takeaway: string;
};

export type Standard = {
	id: "rsl" | "comp";
	name: string;
	fileLabel: string;
	intro: string;
	source: { label: string; href: string; pin?: string };
};

export const RSL_NS = 'xmlns="https://rslstandard.org/rsl"';
