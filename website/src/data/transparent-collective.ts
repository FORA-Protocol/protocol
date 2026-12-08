import { link as a } from "../lib/resource-markup";
import { SRC } from "./transparent-collective-sources";

export const EVIDENCE = "/resources/transparent-collective/evidence/";

// The page's main point, stated once here and once in the selection section.
export const SELECTION =
	"None of the eight schemes below publishes how an AI system picks whose content to use in an answer, and in a pool split by use that pick decides who gets paid.";

// The opening diagram: one article, followed through a pool today and through
// a collective on FORA. "A pool today" sums up the eight schemes, so each cell
// is worded to hold for all eight.
export const JOURNEY = {
	title: "Your article is used in an AI answer",
	columns: ["A pool today", "A collective on FORA"] as [string, string],
	input: {
		label: "What you put in",
		today: { main: "The uses the scheme defines: every AI use, or a fixed list." },
		fora: { main: "Your own terms, as simple or as detailed as you want." },
	},
	steps: [
		{
			label: "Picked",
			today: {
				main: "The AI company's or the operator's own system",
				sub: "No scheme publishes how it picks for an answer",
			},
			fora: { main: "The operator's search", sub: "The operator can publish the method" },
		},
		{
			label: "Counted",
			today: { main: "The payer's own report or engine", sub: "Or no count at all" },
			fora: { main: "A signed record of every fetch", sub: "The payer didn't write it" },
		},
		{
			label: "Split",
			today: { main: "Undisclosed rules or weights", sub: "In seven of the eight schemes" },
			fora: { main: "A published formula and published weights" },
		},
		{
			label: "You see",
			today: { main: "A statement, at most" },
			fora: { main: "Your own records", sub: "You can redo the sum" },
		},
	],
	legend: ["You can't look inside", "You can check it"] as [string, string],
	caption:
		"The money takes the same path on both sides. The left column sums up the eight schemes below. CCC and CLA haven't said how they will count AI use, and one scheme, GPT-NL, publishes its split rule.",
};

// Each formula is a list of pieces. A line breaks only between pieces, so a
// narrow screen never splits an expression in the middle.
export const FORMULA: { label: string; parts: string[] }[] = [
	{ label: "each AI company pays", parts: ["min( cap,", "max( rate × its revenue,", "floor × fetches ) )"] },
	{ label: "your pay", parts: ["( pool − operator's cut )", "× your weight", "÷ all members' weight"] },
];

// A few sentences per scheme, from its own documents. `wide` gives ILC, the
// scheme most publishers are weighing, the full row; the eighth card takes the
// last row to itself.
export const SCHEMES = [
	{
		name: "Internet Licensing Collective (ILC)",
		tag: "Live · United States",
		wide: true,
		text: `ILC ${a(SRC.ilcPress, "launched on November 12, 2026")}, with Yahoo Scout as its first licensee. An AI company takes one blanket license for a negotiated fee, which ILC doesn't publish, and reports its own use. Two terms favor the publisher: ${a(SRC.ilcFaq, "participation is non-exclusive")}, and a publisher can exclude a specific AI company. Uses are all or nothing. ${a(SRC.ilcPublishers, "ILC's site")} tells publishers: "Choose which AI uses you authorize". Its participation agreement sets the uses in each AI company's license, and the check in ILC's publisher portal accepts only a license declaration, the file where a publisher states its terms, that grants every AI use, training included. The launch release says "There is no black box". The Royalty Distribution Policy that ILC shows publishers in its portal says the detailed calculations "are not publicly disclosed".`,
	},
	{
		name: "ProRata / Gist",
		tag: "Live · the operator is the buyer",
		text: `${a(SRC.prorataTerms, "ProRata's partner agreement")} puts "fifty percent (50%) of the Total Revenue" of its own answer products into a pool for all content partners, and ProRata's attribution engine splits it. No outside AI company pays in. Partner content "is never used for model training", ${a(SRC.prorataPublishers, "ProRata says")}.`,
	},
	{
		name: "Perplexity Comet Plus",
		tag: "Launched in 2025 · the operator is the buyer",
		text: `Perplexity ${a(SRC.cometPlus, "announced Comet Plus")} in August 2025: subscription revenue goes to participating publishers, "minus a small portion for Perplexity's compute costs", split by "human visits, search citations, and agent actions". Perplexity runs the pool and is its only payer. Its ${a(SRC.cometPartners, "launch partners")} were Condé Nast, Fortune, Le Figaro, Le Monde, the Los Angeles Times and The Washington Post. Perplexity's ${a(SRC.pplxPricing, "pricing page")} doesn't list Comet Plus. CNN's short agreement with Perplexity never became final, and CNN ${a(SRC.cnnSuit, "sued Perplexity")} in May 2026.`,
	},
	{
		name: "CCC AI Systems Training License",
		tag: "Offered · no licensee named · United States",
		text: `The Copyright Clearance Center describes ${a(SRC.cccSheet, "this license")} as "a voluntary, non-exclusive collective license" for training AI systems and for "the subsequent use of the trained system as a service". CCC tells rightsholders: "This license is open for your participation." Its public pages name no licensee, no price and no distribution rule for it.`,
	},
	{
		name: "CLA, with PLS and ALCS",
		tag: "Sign-up open · no license sold · United Kingdom",
		text: `The UK's Copyright Licensing Agency is building a generative AI license with PLS, which represents publishers, and ALCS, which represents authors. CLA and PLS are regulated collectives. Publishers decide "the type of generative AI use they wish to license for", ${a(SRC.plsNews, "PLS says")}, and it names two: training and retrieval. Publishers that license through NLA Media Access can't join. No AI licensee has been announced, and the license terms sit behind PLS's member login.`,
	},
	{
		name: "DPCMO",
		tag: "Test with ProRata · Denmark",
		text: `Denmark's collective for press publishers is regulated, and its members vote in a general assembly. Its one signed AI agreement is a ${a(SRC.dpcmoProrata, "framework with ProRata")}, which its ${a(SRC.dpcmoReport, "transparency report")} calls a test; each member opts in on its own. In February 2026, DPCMO ${a(SRC.dpcmoOpenai, "took OpenAI to court")}.`,
	},
	{
		name: "Kopinor and the National Library of Norway",
		tag: "Live and paid · Norway · closed",
		text: `Kopinor licensed the National Library to train Norwegian language models on newspapers. ${a(SRC.kopinorAgreement, "The contract")} sets "an annual total remuneration of NOK 45,000,000 (in 2026)", the one published price among these schemes. Kopinor ${a(SRC.kopinorPayout, "paid NOK 44.1 million")} to MBL, the Norwegian media businesses' association. It has one licensee and covers Norwegian press only.`,
	},
	{
		name: "NDP Nieuwsmedia and GPT-NL",
		tag: "Live · no revenue shown · Netherlands · closed",
		text: `NDP Nieuwsmedia, the Dutch news publishers' association, ${a(SRC.ndpNews, "licensed articles")} from more than 30 news titles, plus the news agency ANP, to TNO, a public research body, to train the GPT-NL model. Contributors who choose revenue sharing split 50% of the net revenue from licensing the model; the template also offers no compensation, or a one-time payment. "TNO will retain 50% of Net Revenues", says ${a(SRC.gptnlRevenue, "the published rule")}, and its half "will be re-invested" in the model. Each share is a token count times a quality multiplier. Publishers choose what to contribute, and TNO filters and weights it. Leaving takes six months' notice, and models already trained may be used for two more years. The ${a(SRC.gptnlTemplate, "published terms")} are TNO's template; NDP's own contract isn't public. No paying licensee of the model and no payout has been shown. The license covers NDP's Dutch member titles only.`,
	},
];

// The eight rows where the eight existing schemes differ from each other. Rows where
// only FORA differs are in ADDS, not here. `key` marks the selection row.
export const SCORE = {
	columns: [
		"ILC",
		"ProRata / Gist",
		"Perplexity Comet Plus",
		"CCC",
		"CLA / PLS",
		"DPCMO",
		"Kopinor",
		"NDP / GPT-NL",
		"On FORA",
	],
	rows: [
		{
			q: "Who pays you today?",
			cells: [
				"Yahoo Scout",
				"ProRata itself, from its own products",
				"Perplexity itself, from subscriptions",
				"No licensee named",
				"No licensee announced",
				"ProRata, as a test",
				"The National Library: NOK 45 million a year",
				"TNO, from GPT-NL license revenue; no paying licensee shown",
				"No one: no collective runs on FORA yet",
			],
		},
		{
			q: "Which uses do you license, and who picks them?",
			cells: [
				"Every AI use in each license; you can exclude a licensee or a section",
				"Answers; no training; fixed",
				"Pays on visits, citations and agent actions; choice not stated",
				"Training; you opt into the license",
				"You pick: training or retrieval",
				"Retrieval; you opt in per deal",
				"Training only; fixed",
				"Training only; fixed",
				"You pick, per term; a pool leaves training out",
			],
		},
		{
			q: "Who picks whose content gets used, and is the method published?",
			key: true,
			cells: [
				"The AI company; method not published",
				"ProRata's own engine; method not published",
				"Perplexity's own engine; method not published",
				"The AI company, from content it already buys; method not stated",
				"You choose what to offer; the AI company's pick is not stated",
				"ProRata's engine, in the test; DPCMO's documents don't say",
				'The National Library "shall determine which publications are used"; method not published',
				"You choose what to contribute; TNO filters and weights it for training, by a published rule",
				"The operator's search; the ranking rule is the operator's own, and it can publish it",
			],
		},
		{
			q: "Who counts the use your share rests on?",
			cells: [
				"The AI company, in its own report",
				"ProRata's attribution engine",
				"Perplexity",
				"Not stated for AI; licensee surveys in CCC's other licenses",
				"Not stated for AI; licensee reports, audits and surveys in CLA's other licenses",
				"ProRata's attribution engine",
				"No one: a lump sum",
				"TNO, once: your tokens in the training set, and their quality",
				"Signed fetch records, with AI companies' reports checked against them",
			],
		},
		{
			q: "Is the split rule published?",
			cells: [
				'Principles; the calculations "are not publicly disclosed"',
				"The formula, not the attribution weights",
				"Three categories of traffic",
				"No",
				"General splits; no AI rule yet",
				"Not online",
				"General guidelines; the split among newspapers not found",
				"Yes, in TNO's template: token count times a quality multiplier",
				"Every weight and threshold",
			],
		},
		{
			q: "What does the operator keep?",
			cells: [
				'Its costs, "projected at or below 10%"',
				"50%",
				'"a small portion"; 20% in press reports',
				"Not published",
				"11% (CLA) and 6% (PLS) on standard licenses; not stated for AI",
				"Not published",
				"Not published for this money",
				"50%, re-invested in the model",
				"The operator sets it, and publishes it",
			],
		},
		{
			q: "Is it regulated, and do members vote?",
			cells: [
				"Not regulated; no member vote; a publisher steering committee",
				"A private company; no vote",
				"A private company; no vote found",
				"Not regulated; no vote found",
				"Regulated; publishers vote through trade associations",
				"Regulated; members vote",
				"Regulated; member organizations vote",
				"Not regulated; no direct vote; a contributors' Content Board",
				"Not regulated; each operator sets its governance",
			],
		},
		{
			q: "Does it reach copies an AI company took before any license?",
			cells: [
				"Yes",
				"No: retrieval only",
				"Not stated",
				"Not stated",
				'No: "No retrospective cover"',
				"No; DPCMO is suing OpenAI over it",
				"The library's own collections, yes; earlier training of its base models, no",
				"No: it covers GPT-NL's own training only",
				"No: a copy already held leaves no record to check",
			],
		},
	],
};

// Points that no scheme's public documents offer and a collective on FORA
// does. They are a list, not table rows.
export const ADDS = [
	{
		title: "A record of every fetch that the payer didn't produce.",
		text: "In the six schemes that say how use is counted, the AI company reports its own use, the operator or the licensee counts it, or no one counts per use. CCC and CLA haven't said for AI. On FORA, every fetch is a transaction for one URL. The operator's Exchange, the marketplace that lists members' content, signs the offer, and the AI company signs its acceptance.",
	},
	{
		title: "Reports checked against the records, every period.",
		text: "The schemes' public terms offer at most an audit or a dispute right. On FORA, the operator reconciles each AI company's report with the fetch records before it splits the pool.",
	},
	{
		title: "A share you can recompute.",
		text: "Seven of the eight don't publish enough to redo the sum. GPT-NL publishes its rule; its public documents don't say whether a contributor gets the token counts and quality scores the sum needs. On FORA, your statement gives your weight, the total weight, the pool, the operator's cut and the version of the rule.",
	},
	{
		title: "Your own data, fetch by fetch.",
		text: "ProRata sends monthly statements down to the article; ILC sends periodic ones and makes them confidential. None promises data per fetch. On FORA, you see each of your transactions, and the report filed against it, as it arrives.",
	},
	{
		title: "Your own priced terms beside the pool's.",
		text: "Join the pool with one term for everything, or a term per section and per use. Terms you price yourself run next to it, and the same fetch records back both.",
	},
];

// "Around the world": what publishers' bodies outside the eight schemes are
// doing about AI licensing, one line each (the Netherlands is the eighth
// scheme, so it isn't repeated here). `tag` is one of:
// live, test, announced, internal use only, litigation, complaint.
export const FAQ = [
	{
		q: "What does it cost to run a collective on FORA?",
		a: "FORA is free. Each collective chooses how it prices its service.",
	},
	{
		q: "Can I keep one AI company out?",
		a: "Yes. Scope your terms to the AI companies you license. Any you leave out get no offer.",
	},
	{
		q: "Does FORA hold the pool's money?",
		a: "No. The operator collects the fees and pays publishers through its own payment provider. The protocol signs and records. It never moves money.",
	},
	{
		q: "Can I stay in ILC and join a collective on FORA?",
		a: `ILC allows it. Its ${a(SRC.ilcFaq, "FAQ")} says: "Participation is non-exclusive. You keep the right to license your content directly to anyone, and any existing licensing deals remain unchanged." If you want an ILC licensee to pay through a FORA collective, exclude it in ILC first.`,
	},
	{
		q: "Does a collective on FORA license training?",
		a: "No. The pool licenses uses that start with a fetch, such as AI answers and search. A model that trains on a copy it holds fetches nothing, so no record exists to check its report against. You can still license training on your own priced term.",
	},
	{
		q: "Why would an AI company join?",
		a: "For one license to many publishers and one report format. It also gets licensed access to each member's pages, where an AI company outside the collective meets a per-fetch price or a block. No law makes it join.",
	},
];
