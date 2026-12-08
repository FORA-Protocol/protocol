import { cite, statusTag } from "../lib/resource-markup";
import { FORA_CELLS, GLANCE_GROUPS, type GlanceKey, SEE_ABOUT } from "./content-marketplaces";
import { src } from "./content-marketplaces-hub-sources";
import { a } from "./content-marketplaces-shared";

export const ABOUT = '<a href="#about">About FORA</a>';

// What FORA takes: FORA's cells of the GlanceCard, under the shared row labels.
const FORA_GLANCE: Record<GlanceKey, string> = {
	payer: FORA_CELLS.payer,
	fees: FORA_CELLS.fees,
	reporting: `Each sale, and daily income as a CSV, in your operator's publisher console. No bot-traffic report ${cite(1)}.`,
	contract: `An agreement with your Exchange operator. With each purchase the buyer signs an acceptance of your terms, which the console can check ${cite(1, 2)}.`,
	status: `${statusTag("live")} ${SEE_ABOUT}`,
	dns: `No record to add, and nothing delegated ${cite(1)}.`,
	cdn: FORA_CELLS.cdn,
	firewall: `Your rules run first. They must let signed requests and your FORA file through ${cite(1, 3)}.`,
	site: `One file, <code>fora.json</code>, and a sitemap the operator imports your pages from. No keys to make, no catalog to push ${cite(1)}.`,
	search: `Google's, Bing's and Apple's crawlers pass. The rest is your choice: see ${a("#together", "Search traffic")} ${cite(2, 3)}.`,
	upkeep: `Keep your terms current with your Exchange. A change to your FORA file needs no redeploy ${cite(1)}.`,
	leaving: FORA_CELLS.leaving,
};
const GLANCE_TITLES = ["FORA for your revenue team", "What FORA takes on your stack"];
export const GLANCE = GLANCE_GROUPS.map((g, i) => ({
	title: GLANCE_TITLES[i] ?? g.name,
	group: g.name,
	rows: g.rows.map((r) => ({ label: r.label, cell: FORA_GLANCE[r.key] })),
}));

export const SHORT_ANSWER = [
	{
		title: "Seven kinds of channel sell future use, and court settlements pay for the past.",
		text: "Some charge bots at your CDN, and some hold a copy of your content and sell search over it. Others are the AI company itself, paying a share, a fee or by contribution.",
	},
	{
		title: "They differ on who sets the price.",
		text: "At a bot paywall you set it per page. In an answer engine's pool or Google's pilots, the buyer decides your share. In Microsoft's marketplace the terms aren't public.",
	},
	{
		title: "FORA lets anyone run a channel you price yourself.",
		text: "It is an open protocol and free, open-source software, so any company can run a FORA marketplace, an Exchange. You sell through one, several or your own, and set terms and a price for each use of your pages. The operator bills the buyer and pays you. It runs beside your other deals.",
	},
];

export const KEY_FACTS = [
	{ value: "400+", text: `publications Google pays in its News AI pilot ${cite(9)}` },
	{ value: "$203.0 million", text: `in aggregate AI licensing deals, in Reddit's S-1 filing ${cite(10)}` },
	{ value: "NOK 45 million", text: `a year to Kopinor from the National Library of Norway ${cite(20)}` },
	{
		value: "Nearly 20%",
		text: `of nearly 7,000 TollBit sites have earned, by TollBit's CEO in April 2026, unaudited ${cite(25)}`,
	},
];

// The map: FORA's row first, then one group per category of channel.
export const MAP_COLUMNS = [
	"Player",
	"What's sold",
	"Who pays today",
	"Fee, payout and reporting",
	"Who sets the price",
	"Unit",
	"What your engineers change",
	"How FORA works with it",
];
export const MAP_FORA = {
	player: "FORA",
	cells: [
		`A license to each page or file, under offers your Exchange signs ${cite(4)}`,
		"—",
		`FORA itself is free. Each sale in your operator's console ${cite(1)}. The console's fee and payout: see ${ABOUT}`,
		`You, per term, by use, country and buyer type ${cite(5)}`,
		`Free, flat, or per unit you name: text tokens (about ¾ of a word), pages, seconds or your own ${cite(4, 5)}`,
		`An edge function and one file; Cloudflare, Fastly or CloudFront only ${cite(1, 2)}. See ${a("#fora", "What FORA takes")}`,
		"—",
	],
};

export const RELATIONS = [
	{
		title: "Sell the same page.",
		text: "Bot paywalls, retrieval marketplaces, AI companies buying directly, and Supertab Connect's license server each sell what a FORA Exchange sells. Each sale goes to one of them, and they run side by side on one site.",
	},
	{ title: "Work alongside FORA.", text: "The payment rails, at settlement; answer engines; and training-data deals." },
	{
		title: "Could run on FORA.",
		text: "A retrieval marketplace, a collective or a rights agency can run a FORA Exchange and Broker over its own catalog, keep its search, and reach every FORA agent.",
	},
];

export const ENGINEERS_FULL = [
	{
		title: "TollBit and Cloudflare:",
		text: `the setup is on their deep pages, ${a("/resources/content-marketplaces/tollbit/", "TollBit")} and ${a("/resources/content-marketplaces/cloudflare/", "Cloudflare")}.`,
	},
	{
		title: "AWS WAF:",
		text: "the site on CloudFront. A global web ACL with Bot Control, its blocking rules set to Count so bots reach a price. One Monetize rule per price, on AWS's bot labels. A USDC wallet or Stripe account, and your own log pipeline.",
	},
	{
		title: "Fastly, Akamai:",
		text: "for TollBit, a backend and VCL snippet (Fastly) or a Conditional Origin and Cloudlet (Akamai).",
	},
	{ title: "Google:", text: "for ENP, a DNS TXT record to verify the property. No CDN rule, feed or log export." },
	{ title: "Microsoft PCM:", text: "no ingestion format, DNS or CDN change, bot rule or log feed is documented." },
	{ title: "CCC:", text: "a rightsholder agreement. No DNS, CDN or log change, and nothing enforced at your site." },
	{ title: "FORA:", text: `see ${a("#together", "What changes on your CDN")}.` },
];

// hub-4: how money reaches a publisher, one tile per channel and FORA's.
export const MONEY_TILES = [
	{
		title: "1 · Bot paywalls",
		flow: ["AI bot", "TollBit, Cloudflare", "You"],
		lines: [
			"Pays per page or crawl, at your CDN",
			"Price: yours. TollBit adds a buyer fee",
			"whose size it doesn't publish",
		],
	},
	{
		title: "2 · Payment rails",
		flow: ["Agent", "x402, MPP", "You"],
		lines: ["One payment for one request", "No license travels with it", "Skyfire: charged after delivery"],
	},
	{
		title: "3 · Retrieval marketplaces",
		flow: ["Buyer", "Marketplace, your copy", "You"],
		lines: [
			"Pays per query or result",
			"Price: yours at Dappier and Cashmere,",
			"the marketplace's at Valyu and AskNews",
		],
	},
	{
		title: "4 · Answer engines",
		flow: ["Their revenue", "ProRata, Perplexity", "You"],
		lines: ["Pays a share, from a pool", "ProRata: 50% of net revenue", "Split by the use they count"],
	},
	{
		title: "5 · Buying directly",
		flow: ["Google, Microsoft, AI companies", "You"],
		lines: [
			"Pays from its own programs or deals",
			"Google decides the amount",
			"Direct deals: mostly a flat annual fee",
		],
	},
	{
		title: "6 · Training data",
		flow: ["AI lab", "Dataset vendor", "You"],
		lines: ["Pays per deal, for bulk copies", "Read whether the grant is exclusive", "Created by Humans: a 20% fee"],
	},
	{
		title: "7 · Collectives",
		flow: ["Licensee", "Collective", "Members"],
		lines: ["One license across many members", "Split by the scheme's own rule", "Kopinor: NOK 45 million a year"],
	},
	{
		title: "8 · Court settlements",
		flow: ["Anthropic", "$1.5 billion fund", "Claimants"],
		lines: ["Paid once, for past copying", "About $3,000 a work, court's estimate", "No future price, no license"],
	},
	{
		title: "FORA",
		flow: ["Agent", "Exchange operator", "You"],
		lines: ["Charges the agent's own account", "The operator bills and pays you"],
		fora: true,
	},
];

export const CAUTIONS = [
	{
		title: "TollBit's fetcher must get through.",
		text: `If its requests "are blocked, challenged, or rate-limited, your Agent Site will not work correctly" (${a(src(33), "Verifying a property")}).`,
	},
	{
		title: "Bot pages can reach readers.",
		text: `On CloudFront, steps done out of order mean "Agent Site responses can be cached and then served to human visitors" (${a(src(54), "CloudFront")}).`,
	},
	{
		title: "Your firewall decides first.",
		text: `At Cloudflare, "WAF custom rules are enforced before pay per crawl", so a crawler one of them blocks is never offered a price (${a(src(40), "WAF")}).`,
	},
	{
		title: "Search can suffer.",
		text: `Charging a search crawler "may negatively impact your site's SEO performance" (${a(src(55), "Select crawlers")}).`,
	},
];

// The seven sections after bot paywalls: a heading and HTML paragraphs.
export const KINDS = [
	{
		title: "Payment rails: one payment per request",
		paras: [
			`x402 and MPP carry a payment for one request. Skyfire's passes are charged after delivery, and settlement takes up to about 51 hours (${a(src(60), "Skyfire")}). No rail carries a license. Supertab Connect adds an RSL license server and names no licensee.`,
		],
	},
	{
		title: "Retrieval marketplaces: they hold a copy and sell search over it",
		paras: [
			`You hand over your archive or feed, and the marketplace sells search results. At Dappier and Cashmere you set the price; at Valyu and AskNews the marketplace does and pays you a share. Snowflake's Cortex Knowledge Extensions sell access by subscription: "Usage-based billing with CKEs isn't supported" (${a(src(73), "Snowflake")}). Most reach agents over MCP, which carries no price or license ${cite(78)}. Newstex and xpay charge per call over x402.`,
		],
	},
	{
		title: "Answer engines: the buyer measures and pays a share",
		paras: [
			`ProRata pays a pool of 50% of its net revenue, split per answer by how much came from you (${a(src(80), "MSA")}). Perplexity's Comet Plus pools subscription revenue by "human visits, search citations, and agent actions" (${a(src(83), "Perplexity")}).`,
			`Deep pages: ${a("/resources/content-marketplaces/prorata-gist/", "ProRata and Gist")}, ${a("/resources/content-marketplaces/perplexity/", "Perplexity")}.`,
		],
	},
	{
		title: "AI companies buying directly",
		paras: [
			`In October 2026, Google said its News AI pilot pays "more than 400 publications worldwide" for "enhanced content" (${a(src(9), "Google")}). Its AI contribution pilot pays when content "contributes significantly" to an answer in Gemini, AI Overviews and AI Mode, by Google's help text as Search Engine Roundtable published it ${cite(11)}. Google decides the amount and shows one monthly number in Search Console. Microsoft says PCM publishers "will be paid on delivered value", with pricing, unit and fee not public ${cite(14)}. Direct deals are private contracts, and some end a lawsuit: Folha's deal with OpenAI, signed with UOL in May 2026, ended the suit Folha filed in 2025 ${cite(17, 18)}.`,
			`Deep page: ${a("/resources/content-marketplaces/microsoft-pcm/", "Microsoft PCM")}.`,
		],
	},
	{
		title: "Training data: bulk copies under contract",
		paras: [
			`Defined.ai, Protege, Wirestock and Troveo package archives for model training, deal by deal, and Created by Humans does the same for books. Exclusivity is the term to read: Troveo says "around 95 percent" of its rights holders license exclusively (${a(src(90), "Troveo")}).`,
		],
	},
	{
		title: "Collectives and rights agencies: one license, many works",
		paras: [
			`A collective licenses many members' content at once and splits the money by its own rule. ${a("/resources/transparent-collective/", "A fair licensing collective")} compares eight schemes. CCC sells rights only: "This is a rights-only license and does not provide access to or authorize scraping of content" (${a(src(22), "CCC")}). Its AI Summarization sells one summary per order, at the rightsholder's price.`,
		],
	},
	{
		title: "Court settlements: paid once, for the past",
		paras: [
			`In Bartz v. Anthropic, the court approved a $1.5 billion fund for 440,490 claimed books on July 20, 2026. Its "estimated per-work payment" is "approximately $3,000" (${a(src(93), "final approval order")}). It sets no price for future use and grants no license.`,
		],
	},
];
