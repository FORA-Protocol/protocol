import { cite } from "../lib/resource-markup";
import { FORA_CELLS, SEE_ABOUT, SERIES } from "./content-marketplaces";
import { ABOUT } from "./content-marketplaces-hub";
import { src } from "./content-marketplaces-hub-sources";
import { a, HUB_HREF } from "./content-marketplaces-shared";
import { RESOURCES } from "./resources";

export const AHEAD = [
	{
		title: "The buyer comes with the contract.",
		text: "Google buys in its pilots and Copilot in Microsoft's marketplace; at ProRata and Perplexity, the channel itself is the buyer. On FORA, any agent can buy under your terms.",
	},
	{
		title: "One integration reaches many sites.",
		text: `A TollBit buyer uses one key, one card and one search across the network. TollBit's homepage says "over 10,000 sites", up from the "nearly 7,000" its CEO cited in April 2026 (${a(src(56), "TollBit")}, vendor's figures). A FORA agent opens an account at each Exchange it buys from (${a(src(4), "What is FORA?")}).`,
	},
	{
		title: "Blocking bots on sites FORA isn't installed on.",
		text: `Cloudflare can refuse a crawler on any site it fronts, and says "More than 20% of the web sits behind Cloudflare’s network" (${a(src(36), "Cloudflare")}). FORA's edge function refuses unlicensed AI bots on sites that install it, and nowhere else.`,
	},
	{
		title: "Less to install.",
		text: `Google, CCC, Microsoft and Perplexity work through a contract, a portal or Search Console, with no paywall on your CDN. Google and Perplexity need their crawlers left unblocked. TollBit changes nothing on your origin or CMS. FORA needs its edge function on your CDN and its file on your site (see ${a("#fora", "What FORA takes")}).`,
	},
	{
		title: "Paying by how much your content shaped the answer.",
		text: `Google's contribution pilot pays when content "contributes significantly"; ProRata scores each source's share of an answer; Parallel says it pays by each source's estimated contribution ${cite(11, 80, 85)}. FORA cannot: the charge is fixed at the sale, and "a usage report never re-prices a purchase" (${a(src(5, "#metering-modes"), "Licensing terms")}).`,
	},
	{
		title: "Seeing which bots visit before you sell.",
		text: `TollBit and Cloudflare show which bots fetch what ${cite(31, 37)}. FORA Server records transactions and makes no bot-traffic report. It's open source, so an operator can add a log of what agents search for and what its Exchange offers them.`,
	},
	{
		title: "A warranty in the license.",
		text: `TollBit's ${a(src(26), "standard license")} has you warrant "all rights necessary to provide the Site Content" and indemnify the buyer. FORA cannot state either as a term. A term's obligations are all the buyer's, so a warranty fits only in a license document the term points to (${a(src(5, "#obligations"), "Licensing terms")}).`,
	},
	{
		title: "Payment and bot identity come from other standards.",
		text: `x402 and MPP settle per request, and Web Bot Auth was first drafted at Cloudflare ${cite(101)}. FORA defines no payment rail, by design, and its agents sign their requests with Web Bot Auth.`,
	},
];

// The eight questions: "Others:" and "FORA:" on separate lines.
export const qa = (others: string, fora: string) =>
	`<span class="qa"><span class="qa-who">Others:</span> ${others}</span><span class="qa"><span class="qa-who qa-fora">FORA:</span> ${fora}</span>`;
export const QUESTIONS = [
	{
		title: "How do you say what's for sale?",
		text: qa(
			`most channels hold your terms in a dashboard or a contract. Supertab and ILC use RSL, and AWS points to an RSL file ${cite(21, 42, 64)}. Cloudflare's Content Signals and the <code>__usage_ai-training</code> group in <code>robots.txt</code> state a preference and no price ${cite(102)}. Anthropic, OpenAI, Google and Microsoft committed to honor that group ${cite(103, 104, 105, 106)}.`,
			`your FORA file names the Exchanges that sell your content, and each holds your terms per page. FORA's ${a("/resources/ai-crawlers/", "rules generator")} writes the training group. The ${a("/resources/standards-map/", "standards map")} compares them all.`,
		),
	},
	{
		title: "How does a buyer find your content?",
		text: qa(
			`each channel runs its own index under its own rules: TollBit's search, Cloudflare's list of charging domains, Dappier's and Valyu's search. Coinbase's x402 Bazaar ranks by relevance and by "recent call volume and unique payers", and doesn't publish the weights (${a(src(76), "Bazaar")}). Google, ProRata and Perplexity pick sources inside their own products.`,
			`from your FORA file and your Exchange, or through a Broker that orders offers by relevance (see ${a("#broker-order", "How a Broker orders offers")}). No index spans every FORA site.`,
		),
	},
];
export const QUESTIONS_REST = [
	{
		title: "Who is the buyer, provably?",
		text: qa(
			`most use an account and an API key; TollBit and MonetizationOS also match user agents. Cloudflare, AWS and Akamai check Web Bot Auth signatures, and Parallel's crawlers sign with it ${cite(44, 57, 58, 86)}.`,
			`a signature on every request, checked against a key on the buyer's own domain. Cloudflare's bot verification doesn't recognize a FORA agent: it "will fail to verify a message if" it uses the later drafts' header form, which FORA's SDKs send (${a(src(57), "Cloudflare")}). FORA's edge function checks the signed link itself, and your Cloudflare rules must let signed requests through.`,
		),
	},
	{
		title: "What lets a given use happen?",
		text: qa(
			"a pass only TollBit can check; a signed price header Cloudflare checks; an x402 payment AWS verifies; an API key.",
			"a signed link that expires and can be bound to the agent's key. Any edge holding the Exchange's public key can check it.",
		),
	},
	{
		title: "Who sets the price, in what unit?",
		text: qa(
			"you, at bot paywalls, Dappier, Cashmere, Snowflake and CCC's per-order sales. The channel itself, at answer engines, Google, Valyu, AskNews and Factiva. The buyer, in Pay Per Use. Units run from a page to a query, a summary, a share or a year.",
			`you, per term. A term is free, flat or per unit, limited by use, country and buyer type, with caps (${a(src(5), "Licensing terms")}). FORA has no revenue-share price. A buyer that already pays you a share under a contract buys under a deal term (${a(src(5, "#revenue-share-arrangements"), "Revenue share")}).`,
		),
	},
	{
		title: "How does money move?",
		text: qa(
			"TollBit, Cloudflare, CCC and Snowflake collect from the buyer and pay you; Google pays you from its own programs; the rails move money per request.",
			FORA_CELLS.money,
		),
	},
	{
		title: "What do you see?",
		text: qa(
			`TollBit and Cloudflare show bot traffic ${cite(31, 37)}; AWS lists each settlement; Google shows one monthly earnings number; ProRata sends monthly statements per article.`,
			"each sale, in the publisher console your Exchange operator runs. No protocol call returns your sales.",
		),
	},
	{
		title: "What if the numbers are wrong?",
		text: qa(
			"TollBit and Cloudflare bill only on a delivered page and document no dispute call; ProRata grants an audit right.",
			FORA_CELLS.disputes,
		),
	},
];

export const SETUP = [
	{
		title: "Register your domain.",
		text: `On the publisher console, name your domain and the paths you license, then choose your terms (${a(src(1), "Publisher onboarding")}).`,
	},
	{ title: "Serve your FORA file.", text: "Serve it unchanged on your site. A later change to it needs no redeploy." },
	{
		title: "Add the edge function.",
		text: "The console builds it for Cloudflare or CloudFront, and it sits beside what your CDN already runs.",
	},
	{
		title: "Let two kinds of request through your firewall.",
		text: `Signed requests, and requests for your FORA file, must get past your WAF and bot product (${a(src(3, "#keeping-cdn-bot-protection-on"), "Keeping CDN bot protection on")}).`,
	},
	{ title: "Keep a sitemap.", text: "The operator imports your pages from it." },
];

export const BUY_STEPS = [
	{ text: "You set your terms with your Exchange, and your FORA file names the Exchanges that sell your pages." },
	{
		text: `An AI agent signs every request with one key, published on its own domain. An assistant on MCP gets one from FORA's ${a(src(6), "Identity Service")}.`,
	},
	{
		text: "The agent asks a Broker, with a list of URLs or in plain words. For each URL, the Broker reads your FORA file and asks one of your Exchanges that it trusts.",
	},
	{ text: "Your Exchange answers with offers it signed, each carrying your terms and price." },
	{ text: "The Broker checks every signature and returns the offers, grouped by URL. The agent chooses." },
	{
		text: `The agent signs one acceptance over every offer it picks, across Exchanges. The Broker splits the purchase per Exchange (${a(src(7, "#buying-through-the-broker"), "Broker")}).`,
	},
	{
		text: "Each Exchange charges the agent's own account and issues a signed link. The agent fetches the page from your CDN, which checks the link. The Broker never charges anyone and never sees the content.",
	},
	{ text: `Your Exchange operator pays you under your agreement. ${SEE_ABOUT}` },
];

export const SELL_THROUGH = [
	{
		title: "Marketplaces with their own catalog.",
		text: `A retrieval marketplace, a collective or a rights agency can run a FORA Exchange and Broker over its own catalog and keep its search (${a(src(8), "For content marketplaces")}).`,
	},
	{
		title: "Buyers that pay a share or a fee.",
		text: `An AI company that pays you a share or a fee under a deal could buy as a FORA agent, under a deal term (${a(src(5, "#revenue-share-arrangements"), "Revenue share")}).`,
	},
	{
		title: "Rights agencies and rails.",
		text: "A CCC order maps almost field for field to a FORA term; CCC documents no buyer API. An Exchange operator can collect over x402 or fund an agent's account through Skyfire; settlement stays outside the protocol.",
	},
];

export const TODO = [
	{ title: "Ask who has paid.", text: "Ask each channel for named buyers and the totals they paid." },
	{
		title: "Ask for the fee.",
		text: `TollBit's, Cloudflare's and Microsoft's aren't published. Ask what a buyer pays in total and what you keep. FORA itself is free, open-source software; for the fee at FORA's publisher console, see ${ABOUT}.`,
	},
	{
		title: "List what you hand over.",
		text: "A subdomain, your logs with your readers' requests in them, a copy of your archive, a CDN rule. Ask how many engineer-days each one takes.",
	},
	{ title: "Keep one price per page.", text: "If a page is on sale in two places, know both prices." },
	{
		title: "Order your CDN rules.",
		text: "Let each partner's fetcher and the search crawlers through, and keep each paywall's rule off the others' paying buyers.",
	},
	{
		title: "Sell to agents as well.",
		text: "Register with an Exchange operator, serve your FORA file and install the edge function on Cloudflare, Fastly or CloudFront. Agents can then buy under your terms beside every channel above.",
	},
];

export const LEGAL = [
	{
		title: "Exclusivity.",
		text: `Check whether a grant includes training, and whether it is exclusive. An exclusive training grant stops you selling training anywhere else. ProRata's MSA is non-exclusive (${a(src(80), "ProRata MSA")}).`,
	},
	{
		title: "Room for another channel.",
		text: "Microsoft's PCM runs beside FORA on one site only if your PCM contract allows it.",
	},
	{
		title: "A record of each FORA sale.",
		text: `With each purchase the buyer signs an acceptance of your terms, and the publisher console can check that signature (${a(src(1, "#after-setup"), "Publisher onboarding")}).`,
	},
];

// Deep pages: the series' pages (their index summaries), with the collective
// page from the Resources list, in the copy's order.
const collective = RESOURCES.find((r) => r.href === "/resources/transparent-collective/");
const series = SERIES.filter((p) => p.href !== HUB_HREF);
export const DEEP = [
	...series.filter((p) => p.href.startsWith(HUB_HREF)),
	...(collective ? [collective] : []),
	...series.filter((p) => !p.href.startsWith(HUB_HREF)),
].map(({ href, title, summary }) => ({ href, title, summary }));
