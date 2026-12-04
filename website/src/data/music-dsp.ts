import { link as a } from "../lib/resource-markup";
import { SRC } from "./music-dsp-sources";

// Every external source the page cites. Checked on CHECKED.

// The text equivalent of the DspMap schema, one item per row, in its order.
export const MAP_STEPS = [
	"<b>The catalog becomes resources on the operator's Exchange.</b> Each recording has its own URL and carries its ISRC, ISWC and writers' IPI numbers in FORA's <a href=\"/protocol/ext-music/\">music profile</a>.",
	"<b>Each rights holder's deal becomes license terms</b> on its recordings: the use (stream), the markets, the price per stream and a subscription scope, so the Exchange presents the term only to the operator's player, which proves each subscriber's pass. A deal too long to list field by field stays a document the term points to, with a fingerprint of the file, so nobody can swap it.",
	"<b>Playlists and radio become the operator's search and ranking.</b> The operator writes the rules that rank results, and can publish them.",
	"<b>A stream becomes a transaction, metered in <code>streams</code>.</b> For each play, the Exchange signs an offer for that one recording, and the player buys it.",
	"<b>The monthly report to the Mechanical Licensing Collective (The MLC) becomes usage reports bound to transactions.</b> The player reports each play against its transaction, within the window the offer sets.",
	"<b>The royalty pool becomes the operator's pool.</b> The operator collects subscriptions and ad revenue and pays rights holders through its own payment provider.",
	"<b>Streamshare becomes the published allocation rule,</b> so a rights holder can redo its own share from its own records.",
	"<b>Audits get a signed record per play to check against.</b> Whoever holds an offer can verify its signature with the key the Exchange publishes; revenue is still checked by audit.",
];

// A rights holder's term as the offer carries it: the fields of its
// LicenseTerm, with the price and the reporting window the offer adds.
export const TERM: [string, string][] = [
	["resource", "label.example/recordings/GBXYZ2600001"],
	["use", "FUNCTION permitted: stream · prohibited: ai-train"],
	["markets", "GEOGRAPHY permitted: GB, IE"],
	["seen by", "scopes: subscription:premium"],
	["price", 'PER_UNIT · unit: streams · rate: "0.002" USD'],
	["reporting", "usage report within 30 days"],
	["the deal", "license uri · uri_digest, the file's fingerprint"],
];

export const POOL: [string, string][] = [
	["pool", "max( revenue share × net revenue, Σ per-stream charges )"],
	["top-up", "pool − Σ per-stream charges, settled by the operator"],
	["your pay", "your signed charges + your share of the top-up, under the published rule"],
	["inputs", "streams from signed transactions · revenue by audit"],
];

export const MUSIC_STEPS = [
	"Listeners pay subscriptions, and advertisers pay for ads, in each market.",
	"The service puts about two-thirds of its net music revenue, per market and per month, into a royalty pool.",
	"The pool pays labels and distributors for recordings, and publishers and collecting societies for compositions. In the US, mechanical royalties for compositions go through The MLC.",
	"Each rights holder gets the pool times its share of the streams.",
	"Rights holders pay artists and songwriters under their own contracts.",
	"In the US, the Copyright Royalty Board sets the mechanical rate. The service reports the number of streams of each recording to The MLC each month, and The MLC may audit it.",
];

export const SPOTIFY: [string, string][] = [
	["pool", "≈ ⅔ × net music revenue (Premium + ads)"],
	["your pay", "pool × your streams ÷ all streams"],
	[
		"counts if",
		"≥ 1,000 streams in the past 12 months, and an undisclosed minimum of unique listeners (recordings, since April 2024)",
	],
];

export const MECHANICAL: [string, string][] = [
	["1 all-in", "max( rate × service revenue, min( 26.2% × what the service pays labels, $1.10 × subscribers ) )"],
	["2", "minus performance royalties"],
	["3 payable pool", "max( step 2, $0.60 × subscribers )"],
	["4 per song", "payable pool × the song's plays ÷ all plays (computed by The MLC)"],
	["rate", "15.1% in 2023 · 15.2% · 15.25% · 15.3% · 15.35% in 2027"],
];

export const SPLITS = [
	{
		kind: "prorata" as const,
		title: "Pro-rata",
		rule: "pool × artist's streams ÷ all streams",
		text: "All the money goes into one pool, and each artist gets its share of all plays. A gets $18 and B gets $2.",
		who: `The model "adopted by most streaming services", says the ${a(SRC.cma, "UK competition regulator")}. Spotify splits this way, and Apple's ${a(SRC.apple, "2021 letter")} says "royalties from streaming services are calculated on a stream share basis".`,
		fora: "the plays are the transactions in each market and month, so each rights holder counts its own.",
	},
	{
		kind: "listener" as const,
		title: "Per listener",
		rule: "Σ listeners ( payment × artist's share of that listener's plays )",
		text: "Each listener's money goes only to the artists that listener played. A gets $10 and B gets $10.",
		who: `${a(SRC.scGuide, "SoundCloud")}, since April 2021, for artists who monetize through SoundCloud for Artists: "If a fan spends 100% of their time listening to you, their subscription or ad revenue goes to you", says its ${a(SRC.scHelp, "help center")}.`,
		fora: "each play arrives with that subscriber's pass, so the operator can group plays by listener and split by share of that listener's plays (or time, if the usage report carries it).",
	},
	{
		kind: "weighted" as const,
		title: "Weighted",
		rule: "pool × artist's weighted streams ÷ all weighted streams",
		text: "One pool, but some plays count more. Listener 2 searched for B, so B's plays count twice. A gets $16.36 and B gets $3.64.",
		who: `${a(SRC.deezerUmg, "Deezer")}, in France since ${a(SRC.deezerSacem2023, "October 2023")}, gives a "double boost" to "songs that are actively searched for or found in non-algorithmic playlists", says its ${a(SRC.deezerAcps, "2025 release with Sacem")}. Apple counts plays of Spatial Audio tracks at 1.1.`,
		fora: "the usage report says how each play was found, in a field the operator's reporting profile defines, and the weights are published.",
	},
];

export const FAQ = [
	{
		q: "Does FORA pay royalties?",
		a: "No. The operator collects subscriptions and ad revenue, computes the pool and pays rights holders through its own payment provider. FORA licenses each play, and the Exchange signs the offer and records the transaction and its report.",
	},
	{
		q: "Can a rights holder keep its rates private?",
		a: "Yes, from other rights holders. The operator's Exchange presents the term only to its own player, which proves the subscriber's pass on each request.",
	},
	{
		q: "Where does a threshold like Spotify's 1,000 streams go?",
		a: "In the allocation rule. An operator that wants one publishes it there, and a rights holder checks each recording against it from its own transactions.",
	},
	{
		q: "What about the composition?",
		a: 'It has rights holders and terms of its own. The writers, publishers, IPI numbers and ISWC travel with every license in the <a href="/protocol/ext-music/">music profile</a>, so collecting societies pay from their own registrations.',
	},
];
