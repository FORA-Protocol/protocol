import { required } from "../lib/required";
import { EXAMPLES } from "./license-examples";

export const TRACK = required(
	EXAMPLES.find((e) => e.id === "track"),
	"the track example",
);
export const DEMO = "/getting-started/live-demo-music/";

export const BUYERS = [
	{
		title: "Video and ad tools",
		text: "An editing agent scores a client's ad tonight and needs a track it can clear for online and TV.",
	},
	{
		title: "Games and apps",
		text: "A builder agent needs background music for every level, licensed for the platforms the game ships on.",
	},
	{
		title: "Podcasts and broadcast",
		text: "A production agent needs intros, beds and stings, with a cue sheet for the broadcaster.",
	},
];

export const RIGHTS_POINTS = [
	{ title: "The recording and the work.", text: "ISRC, ISWC, UPC and GRid identify exactly what was licensed." },
	{
		title: "Writers and publishers.",
		text: "Names, roles, IPI numbers, collecting societies and shares: what a cue sheet reports.",
	},
	{ title: "The release block.", text: "Label, release title and date, P-line and C-line, artwork." },
	{
		title: "Your own taxonomy.",
		text: "Genre, mood, themes and suitability in your own labels, searchable as they are.",
	},
];

// The track card: the music.* keys of one offer, as an agent reads them,
// from Example 1 of the music profile (/protocol/ext-music/#example-1-music-track-offer).
export const TRACK_CARD: [string, string][] = [
	["music.title", '"Galaxy Drift"'],
	["music.artist", '"Nova Orbit"'],
	["music.iswc", '"T0345246801"'],
	["music.upc", '"020123456782"'],
	["music.genre", '"electronica"'],
	["music.mood", '["grooving", "mysterious"]'],
	["music.bpm", "124"],
	["music.key", '"a minor"'],
	["music.version", '"instrumental"'],
	["music.p_line", '"(P) 2015 Example Records"'],
];

// music.contributors and music.publishers of the same offer, as a cue sheet
// lists them: name, role, IPI, collecting society (pro) and share of the
// performing right.
export const RIGHTS_ROWS = [
	{ name: "Nova Orbit", role: "Composer", ipi: "00123456789", pro: "PRS", share: "50%" },
	{ name: "Example Music Publishing", role: "Original publisher", ipi: "00987654321", pro: "PRS", share: "50%" },
];

export const FILTER_GROUPS = [
	{
		name: "How it sounds",
		keys: [
			"genre",
			"sub-genres",
			"mood",
			"instruments",
			"energy",
			"vocals",
			"tempo range",
			"key",
			"version",
			"duration range",
		],
	},
	{
		name: "Where it fits",
		keys: ["themes", "suitable for", "language", "release date range", "parental warning", "contains AI"],
	},
	{ name: "Exactly which", keys: ["ISRC", "ISWC", "UPC / EAN", "GRid", "IPI", "publisher", "label"] },
];

export const CONNECT = [
	{
		title: "You run a catalog",
		text: "Describe your tracks, your license documents and the licenses you sell, with prices, in one feed: JSON Lines, one track per line, with the music profile's fields. Push it to an Exchange. Delivery runs from your own domain and CDN, set up once.",
		href: "/protocol/jsonl-ingestion/",
		link: "Catalog feeds",
	},
	{
		title: "You run a marketplace",
		text: "Keep your catalog, your search and your delivery. Publish the catalog as a feed, and agents reach it through the FORA SDKs and the MCP endpoint, next to every other catalog on the network.",
		href: "/getting-started/existing-marketplace/",
		link: "For content marketplaces",
	},
];

export const STANDARDS = [
	"DDEX ERN",
	"DDEX MEAD",
	"ISRC",
	"ISWC",
	"IPI",
	"ISNI",
	"GRid",
	"UPC / EAN",
	"CWR publisher roles",
];

export const FAQ = [
	{
		q: "Does FORA pay royalties or file cue sheets?",
		a: "No. FORA sells the license and keeps the evidence. Your license states what the licensee owes, such as a credit or a cue sheet, and the writers, publishers, IPI numbers and ISWC travel with every license, so collecting societies pay from their own registrations.",
	},
	{
		q: "What about AI training?",
		a: "Training is its own permission, and it is off unless you offer it. A sync license doesn't include it.",
	},
	{
		q: "Who sees my catalog metadata?",
		a: "No one anonymously. Every request comes from an identified agent, and you and your Exchange decide which agents see which fields.",
	},
	{
		q: "Can I keep my existing deals and blanket licenses?",
		a: "Yes. A license too detailed to list field by field points to your document as the authority, and a subscription is a term that only your subscribers' agents see.",
	},
	{
		q: "Does it work for a streaming service?",
		a: 'Yes. The service runs the Exchange, its player licenses each play for a listener, and it splits a pool by a rule it publishes. <a href="/resources/music-dsp/">FORA for a music DSP</a> maps each part.',
	},
	{
		q: "What about the master and the publishing side?",
		a: "Each owner sells its own side from its own Exchange. An agent licenses the recording from the label and the composition from the publisher, and gets a receipt from each.",
	},
	{
		q: "What does it cost?",
		a: 'The protocol and FORA Server are free and open source. Run it yourself, or <a href="/getting-started/publisher-onboarding/">have it hosted for you</a>.',
	},
];
