// The licenses the Licensing Core explorer on /protocol/ maps, clause by clause, to one
// FORA LicenseTerm (components/LicensingExplorer.astro). The terms follow
// /protocol/licensing-terms/ and the vocab options in proto/fora/v1/fora.proto:
// registered tokens only, or a `vendor:` token where the registry has none. Digests are
// shortened placeholders. data/licensing-core-views.ts holds the same licenses as RSL and
// CoMP, row for row.

export type Restriction = { kind: string; permitted?: string[]; prohibited?: string[] };
export type Obligation = {
	kind: string;
	trigger: string;
	detail?: string;
	scope_license?: string;
};
export type Term = {
	semantics: "ENUMERATED" | "REFERENCE_ONLY";
	license?: { id?: string; name?: string; uri?: string; uri_digest?: string };
	scopes?: string[];
	restrictions?: Restriction[];
	quotas?: { metric: string; limit: number; window: string }[];
	pricing: Record<string, string | number>;
	obligations?: Obligation[];
};
export type Row = { says: string; goes: string; doc?: boolean };
export type Lic = { id: string; group: string; name: string; blurb: string; rows: Row[]; term: Term; note?: string };

export const LICENSES: Lic[] = [
	{
		id: "cc-by",
		group: "Open content",
		name: "CC BY 4.0",
		blurb: "The most common open license for articles, photos and music: use it for anything, credit the creator.",
		rows: [
			{
				says: "Copy and redistribute the material in any medium or format",
				goes: "FUNCTION permitted: reproduce, distribute",
			},
			{ says: "Remix, transform and build upon it", goes: "FUNCTION permitted: modify" },
			{ says: "For any purpose, even commercially", goes: "FUNCTION permitted: commercial; no USER_TYPE restriction" },
			{ says: "Worldwide, free of charge, no end date", goes: "GEOGRAPHY *; pricing FREE, metering NONE" },
			{
				says: "Give credit, link to the license, and say if you made changes",
				goes: "ATTRIBUTION obligation, on distribution",
			},
			{
				says: "No warranties; no additional restrictions on what the license permits",
				goes: "Stays in the license text, which the term identifies",
				doc: true,
			},
		],
		term: {
			semantics: "ENUMERATED",
			license: {
				id: "CC-BY-4.0",
				uri: "https://creativecommons.org/licenses/by/4.0/legalcode",
				uri_digest: "sha256:9d1c…",
			},
			restrictions: [
				{ kind: "FUNCTION", permitted: ["reproduce", "distribute", "modify", "commercial"] },
				{ kind: "GEOGRAPHY", permitted: ["*"] },
			],
			pricing: { model: "FREE", metering: "NONE" },
			obligations: [
				{
					kind: "ATTRIBUTION",
					trigger: "ON_DISTRIBUTION",
					detail: "Credit the creator, link the license, note any changes",
				},
			],
		},
	},
	{
		id: "cc-by-nc-sa",
		group: "Open content",
		name: "CC BY-NC-SA 4.0",
		blurb: "Free for non-commercial use, and anything you make from it carries the same license.",
		rows: [
			{ says: "Copy, redistribute and adapt the material", goes: "FUNCTION permitted: reproduce, distribute, modify" },
			{ says: "NonCommercial: not primarily for commercial advantage", goes: "FUNCTION prohibited: commercial" },
			{
				says: "ShareAlike: share your adaptations under the same license",
				goes: "SHARE_ALIKE obligation, scope_license CC-BY-NC-SA-4.0",
			},
			{ says: "Give credit and link to the license", goes: "ATTRIBUTION obligation, on distribution" },
			{ says: "Free, worldwide", goes: "GEOGRAPHY *; pricing FREE" },
			{
				says: "What exactly counts as commercial",
				goes: "Defined in the license text, which the term identifies",
				doc: true,
			},
		],
		term: {
			semantics: "ENUMERATED",
			license: {
				id: "CC-BY-NC-SA-4.0",
				uri: "https://creativecommons.org/licenses/by-nc-sa/4.0/legalcode",
				uri_digest: "sha256:2b7e…",
			},
			restrictions: [
				{ kind: "FUNCTION", permitted: ["reproduce", "distribute", "modify"], prohibited: ["commercial"] },
				{ kind: "GEOGRAPHY", permitted: ["*"] },
			],
			pricing: { model: "FREE", metering: "NONE" },
			obligations: [
				{ kind: "SHARE_ALIKE", trigger: "ON_DISTRIBUTION", scope_license: "CC-BY-NC-SA-4.0" },
				{ kind: "ATTRIBUTION", trigger: "ON_DISTRIBUTION", detail: "Credit the creator and link the license" },
			],
		},
	},
	{
		id: "mit",
		group: "Software",
		name: "MIT",
		blurb: "The short permissive software license: do anything, keep the notice.",
		rows: [
			{
				says: "Deal in the Software without restriction: use, copy, modify, merge, publish, distribute, sublicense, sell",
				goes: "No FUNCTION restriction: any use",
			},
			{ says: "Free of charge, to any person", goes: "pricing FREE; no USER_TYPE restriction" },
			{
				says: "Include the copyright notice and this permission notice in all copies",
				goes: "NOTICE obligation, on distribution",
			},
			{ says: 'Provided "as is", without warranty', goes: "Stays in the license text", doc: true },
		],
		term: {
			semantics: "ENUMERATED",
			license: { id: "MIT" },
			pricing: { model: "FREE", metering: "NONE" },
			obligations: [{ kind: "NOTICE", trigger: "ON_DISTRIBUTION", detail: "Keep the copyright and permission notice" }],
		},
	},
	{
		id: "agpl",
		group: "Software",
		name: "AGPL-3.0",
		blurb: "Copyleft that also reaches software offered as a network service.",
		rows: [
			{ says: "Run, study, modify and share the program", goes: "No FUNCTION restriction: any use" },
			{
				says: "Distribute modified versions only under the AGPL",
				goes: "SHARE_ALIKE obligation, scope_license AGPL-3.0-only",
			},
			{
				says: "Users who interact with it over a network get the source",
				goes: "NETWORK_COPYLEFT obligation, on network service",
			},
			{ says: "Keep the copyright and license notices", goes: "NOTICE obligation, on distribution" },
			{ says: "Patent grant, termination and cure periods", goes: "Stay in the license text", doc: true },
		],
		term: {
			semantics: "ENUMERATED",
			license: { id: "AGPL-3.0-only" },
			pricing: { model: "FREE", metering: "NONE" },
			obligations: [
				{ kind: "SHARE_ALIKE", trigger: "ON_DISTRIBUTION", scope_license: "AGPL-3.0-only" },
				{ kind: "NETWORK_COPYLEFT", trigger: "ON_NETWORK_SERVICE", detail: "Offer the source to network users" },
				{ kind: "NOTICE", trigger: "ON_DISTRIBUTION" },
			],
		},
	},
	{
		id: "rsl",
		group: "Web and AI",
		name: "AI answers, pay per crawl",
		blurb: "A news site's AI license: AI answers allowed for a fee per crawl, training not allowed.",
		rows: [
			{
				says: "permits usage: ai-input, search",
				goes: "FUNCTION permitted: ai-input, search (the same tokens: FORA starts from RSL 1.0's AI-use vocabulary)",
			},
			{ says: "prohibits usage: ai-train", goes: "FUNCTION prohibited: ai-train" },
			{ says: "payment type crawl, an amount per crawl", goes: "pricing PER_UNIT, unit fetches, metering NONE" },
			{ says: "Credit the publication", goes: "ATTRIBUTION obligation, on use" },
		],
		term: {
			semantics: "ENUMERATED",
			license: { uri: "https://news.example/license.xml", uri_digest: "sha256:4c1f…" },
			restrictions: [{ kind: "FUNCTION", permitted: ["ai-input", "search"], prohibited: ["ai-train"] }],
			pricing: { model: "PER_UNIT", unit: "fetches", rate: "0.05", currency: "USD", metering: "NONE" },
			obligations: [{ kind: "ATTRIBUTION", trigger: "ON_USE", detail: "Cite the publication at the original URL" }],
		},
	},
	{
		id: "subscription",
		group: "Web and AI",
		name: "Annual AI access deal",
		blurb: "A subscription: one AI company pays a yearly fee and its agents use the archive within a monthly cap.",
		rows: [
			{
				says: "Only for the subscriber, Thistlecomb AI",
				goes: "scopes: subscription:thistlecomb-2027. Only an agent that states the scope sees the term",
			},
			{
				says: "Yearly fee, invoiced under the deal",
				goes: "pricing FREE per access; the fee is settled outside the offer",
			},
			{
				says: "For AI answers and the AI system's own index, not for training",
				goes: "FUNCTION permitted: ai-input, ai-index; prohibited: ai-train",
			},
			{ says: "Up to 100,000 articles a month", goes: "Quota: accesses, 100000, MONTHLY" },
			{
				says: "Report usage within 30 days, with the quantity used",
				goes: "metering ONLINE: the offer's reporting requirement, window 30 days, field consumed_quantity",
			},
			{ says: "Liability, audit rights, renewal", goes: "Stay in the deal document", doc: true },
		],
		term: {
			semantics: "ENUMERATED",
			license: { uri: "https://news.example/deals/thistlecomb-2027.pdf", uri_digest: "sha256:a07e…" },
			scopes: ["subscription:thistlecomb-2027"],
			restrictions: [{ kind: "FUNCTION", permitted: ["ai-input", "ai-index"], prohibited: ["ai-train"] }],
			quotas: [{ metric: "accesses", limit: 100000, window: "MONTHLY" }],
			pricing: { model: "FREE", license_duration_months: 12, metering: "ONLINE" },
		},
	},
	{
		id: "stock",
		group: "Photos",
		name: "Royalty-free stock photo",
		blurb: "A typical standard stock license: pay once, use the image in many places, up to a print run.",
		rows: [
			{
				says: "Use the image in websites, social media, print and advertising",
				goes: "FUNCTION permitted: display, reproduce, advertising",
			},
			{ says: "Not as a product you sell, such as posters or merchandise", goes: "FUNCTION prohibited: sell" },
			{ says: "Up to 500,000 printed copies", goes: "Quota: copies, 500000, TOTAL" },
			{ says: "Pay once, use forever, worldwide", goes: "pricing FLAT, metering NONE; GEOGRAPHY *" },
			{ says: "No use in a trademark or logo; sensitive-subject rules", goes: "Stay in the license text", doc: true },
		],
		term: {
			semantics: "ENUMERATED",
			license: { uri: "https://stock.example/license/standard", uri_digest: "sha256:51a3…" },
			restrictions: [
				{ kind: "FUNCTION", permitted: ["display", "reproduce", "advertising"], prohibited: ["sell"] },
				{ kind: "GEOGRAPHY", permitted: ["*"] },
			],
			quotas: [{ metric: "copies", limit: 500000, window: "TOTAL" }],
			pricing: { model: "FLAT", rate: "29.00", currency: "USD", metering: "NONE" },
		},
	},
	{
		id: "editorial",
		group: "Photos",
		name: "Editorial-only news photo",
		blurb: "A news photo for reporting, never for ads, with a credit line on every use.",
		rows: [
			{ says: "Editorial use only: news, commentary, education", goes: "FUNCTION permitted: editorial" },
			{ says: "No advertising, promotion or merchandise", goes: "FUNCTION prohibited: advertising, commercial, sell" },
			{ says: "Licensed to news organizations", goes: "USER_TYPE permitted: news_publisher, broadcaster" },
			{ says: "Credit: photographer / agency, next to the image", goes: "ATTRIBUTION obligation, on use" },
			{ says: "For one year", goes: "pricing license_duration_months: 12" },
		],
		term: {
			semantics: "ENUMERATED",
			license: { uri: "https://photos.example/license/editorial", uri_digest: "sha256:e8f2…" },
			restrictions: [
				{ kind: "FUNCTION", permitted: ["editorial"], prohibited: ["advertising", "commercial", "sell"] },
				{ kind: "USER_TYPE", permitted: ["news_publisher", "broadcaster"] },
			],
			pricing: { model: "FLAT", rate: "150.00", currency: "USD", license_duration_months: 12, metering: "NONE" },
			obligations: [{ kind: "ATTRIBUTION", trigger: "ON_USE", detail: "Photo: J. Doe / Example Agency" }],
		},
	},
	{
		id: "sync",
		group: "Music",
		name: "TV sync license",
		blurb: "A track synchronized into one TV program, in two countries, for three years.",
		rows: [
			{
				says: "Synchronize the track into one program, broadcast it and stream it",
				goes: "FUNCTION permitted: sync, broadcast, stream",
			},
			{ says: "Not in advertising; no AI training", goes: "FUNCTION prohibited: advertising, ai-train" },
			{
				says: "Licensee: a broadcaster or production company",
				goes: "USER_TYPE permitted: broadcaster, commercial_entity",
			},
			{ says: "Territory: United Kingdom and Ireland", goes: "GEOGRAPHY permitted: GB, IE" },
			{ says: "Term: three years", goes: "pricing license_duration_months: 36" },
			{ says: "One production", goes: "Quota: vendor:productions, 1, TOTAL" },
			{ says: "Deliver a cue sheet through the broadcaster", goes: "OTHER obligation, on distribution" },
			{ says: "Credit the track; show the ℗ line", goes: "NOTICE obligation, on distribution" },
			{
				says: "Most-favored-nation terms, edit rights, credit placement",
				goes: "Stay in the license document, the authority for this term",
				doc: true,
			},
		],
		term: {
			semantics: "REFERENCE_ONLY",
			license: {
				name: "Sync license, one program",
				uri: "https://label.example/licenses/sync-tv.pdf",
				uri_digest: "sha256:bfab…",
			},
			restrictions: [
				{ kind: "FUNCTION", permitted: ["sync", "broadcast", "stream"], prohibited: ["advertising", "ai-train"] },
				{ kind: "USER_TYPE", permitted: ["broadcaster", "commercial_entity"] },
				{ kind: "GEOGRAPHY", permitted: ["GB", "IE"] },
			],
			quotas: [{ metric: "vendor:productions", limit: 1, window: "TOTAL" }],
			pricing: { model: "FLAT", rate: "450.00", currency: "EUR", license_duration_months: 36, metering: "NONE" },
			obligations: [
				{ kind: "OTHER", trigger: "ON_DISTRIBUTION", detail: "Cue sheet through the broadcaster" },
				{ kind: "NOTICE", trigger: "ON_DISTRIBUTION", detail: "℗ 2026 Example Records" },
			],
		},
	},
	{
		id: "blanket",
		group: "Music",
		name: "Collective blanket license",
		blurb: "A collecting society's agreement, too long and conditional to enumerate field by field.",
		rows: [
			{
				says: "Dozens of pages of tariffs, reporting schedules and exclusions",
				goes: "semantics REFERENCE_ONLY: the document is the authority, and the agent reads it before use",
			},
			{ says: "The document itself", goes: "license uri, pinned with uri_digest so it cannot be swapped" },
			{ says: "The price for this use", goes: "pricing FLAT. A price is always machine-readable, even here" },
			{ says: "Anything you do state as a field", goes: "Must agree with the document, and binds like any other term" },
		],
		term: {
			semantics: "REFERENCE_ONLY",
			license: {
				name: "Blanket sync license MR-7741",
				uri: "https://society.example/license/MR-7741",
				uri_digest: "sha256:3b1f…",
			},
			pricing: { model: "FLAT", rate: "500.00", currency: "USD" },
		},
	},
	{
		id: "dataset",
		group: "Data",
		name: "Research dataset, institutional",
		blurb: "A dataset free to subscribing universities, for training and inference, with share-alike on the models.",
		rows: [
			{ says: "For subscribing institutions", goes: "scopes: subscription:institution" },
			{ says: "Train and run models on it", goes: "FUNCTION permitted: ai-train, ai-input" },
			{ says: "Academic and non-profit use only", goes: "USER_TYPE permitted: academic, non_profit" },
			{ says: "Ten researchers a month", goes: "Quota: seats, 10, MONTHLY" },
			{
				says: "Release trained models under CC BY-NC-SA 4.0",
				goes: "SHARE_ALIKE obligation, scope_license CC-BY-NC-SA-4.0",
			},
		],
		term: {
			semantics: "ENUMERATED",
			scopes: ["subscription:institution"],
			restrictions: [
				{ kind: "FUNCTION", permitted: ["ai-train", "ai-input"] },
				{ kind: "USER_TYPE", permitted: ["academic", "non_profit"] },
			],
			quotas: [{ metric: "seats", limit: 10, window: "MONTHLY" }],
			pricing: { model: "FREE" },
			obligations: [{ kind: "SHARE_ALIKE", trigger: "ON_DISTRIBUTION", scope_license: "CC-BY-NC-SA-4.0" }],
		},
	},
	{
		id: "design",
		group: "Design files",
		name: "Manufacturing license",
		blurb: "A 3D-printable part, licensed for production runs reported after the fact.",
		rows: [
			{ says: "Manufacture the part", goes: "FUNCTION permitted: manufacture" },
			{ says: "Up to 1,000 units for the fee", goes: "Quota: units-manufactured, 1000, TOTAL" },
			{ says: "Report production runs; the licensor may audit", goes: "pricing metering OFFLINE_SELF_REPORTED" },
			{ says: "Suggested royalty above 1,000 units", goes: "CONTRIBUTION obligation, on use" },
		],
		term: {
			semantics: "ENUMERATED",
			restrictions: [
				{ kind: "FUNCTION", permitted: ["manufacture"] },
				{ kind: "GEOGRAPHY", permitted: ["*"] },
			],
			quotas: [{ metric: "units-manufactured", limit: 1000, window: "TOTAL" }],
			pricing: { model: "FLAT", rate: "200.00", currency: "USD", metering: "OFFLINE_SELF_REPORTED" },
			obligations: [
				{ kind: "CONTRIBUTION", trigger: "ON_USE", detail: "Suggested royalty: $0.50 per unit above 1,000" },
			],
		},
	},
];

export const GROUPS = [...new Set(LICENSES.map((l) => l.group))];
