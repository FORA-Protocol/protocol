import { cite, statusTag } from "../lib/resource-markup";
import { compareRows, FORA_CELLS, glanceGroups, SEE_ABOUT } from "./content-marketplaces";
import { a } from "./content-marketplaces-shared";
import { T } from "./content-marketplaces-tollbit-sources";

export const GLANCE = glanceGroups({
	payer: [`TollBit, through Stripe, early each month, in US dollars ${cite(1, 2)}.`, FORA_CELLS.payer],
	fees: [`You keep your full rate. The buyer pays a fee on top; its size isn't published ${cite(3)}.`, FORA_CELLS.fees],
	reporting: [
		`Daily bot analytics, and each sale: agent, page, price ${cite(3, 4)}.`,
		`Each sale in your operator's publisher console, with totals and a daily CSV. No bot-traffic report ${cite(26)}.`,
	],
	contract: [
		`A license between you and each buyer; TollBit isn't a party ${cite(5)}. New York law ${cite(6)}. No dispute call.`,
		`Your agreement with your Exchange operator. Your terms go into each offer the Exchange signs ${cite(26, 27)}. Disputes: see <a href="#about">About FORA</a>.`,
	],
	status: [
		`${statusTag("live")} A publisher reports revenue ${cite(36)}. No TollBit page names a big AI company as a buyer.`,
		`${statusTag("live")} ${SEE_ABOUT}`,
	],
	dns: [
		`A TXT record, and an NS record that hands a subdomain to TollBit ${cite(7)}.`,
		`No record to add ${cite(26)}.`,
	],
	cdn: [
		`One forwarding rule for 69 AI user agents ${cite(8)}. Guides for 12 platforms ${cite(9)}.`,
		"A drop-in edge function. The rest depends on your own setup; FORA adds to what you run rather than replacing it.",
	],
	firewall: [
		`An allow rule for TollBit's fetcher in every layer ${cite(7)}.`,
		`On most CDNs they run first, so they must let signed requests and your two licensing files through. Keep them: the edge function knows AI agents mainly by the name they send ${cite(26, 28)}.`,
	],
	site: [
		`No change. TollBit fetches, cleans and serves the page. Your HTTP logs, readers' requests included, go to TollBit ${cite(1, 4)}.`,
		`Serve one file, <code>fora.json</code>, from your site. The operator imports your pages from your sitemap ${cite(26)}.`,
	],
	search: [
		`Googlebot and Bingbot aren't on TollBit's list; they reach your site as today ${cite(8)}.`,
		`Googlebot, Bingbot and Applebot always pass ${cite(28)}. See <a href="#search-traffic">Search traffic</a>, below.`,
	],
	upkeep: [
		`On most platforms, update the bot list by hand each quarter ${cite(10)}.`,
		`Change your Exchanges by editing your FORA file, with nothing to redeploy ${cite(29)}.`,
	],
	leaving: [`No offboarding page. You can end the terms only with no active license ${cite(5)}.`, FORA_CELLS.leaving],
});

export const SHORT_ANSWER = [
	{
		title: "TollBit catches the bots that never asked.",
		text: "Your CDN spots AI bots by the name they send and hands them to TollBit, which charges per page at your rate.",
	},
	{
		title: "FORA serves the agents that do ask.",
		text: "An agent signs each request, buys under a signed offer, and fetches with a signed link, which your CDN checks. You price by use, country, buyer type and unit.",
	},
	{
		status: "design" as const,
		title: "TollBit's rates behind a FORA Broker.",
		text: "A Broker would call TollBit with each agent's own TollBit account and show TollBit's rates beside your FORA offers.",
	},
];

export const PAID_STEPS = [
	{
		title: "You set rates per license, per 1,000 pages.",
		text: `Summarization covers "a summary, grounding, or citation with a single use license". Full Display lets a buyer "display the complete text of an article once". Custom is for a partner you have a deal with. Rates can differ by bot, page, keyword, time and directory (${a(T.settingRates, "Setting rates")}).`,
	},
	{
		title: "Buyers find you through TollBit and buy a pass for one URL.",
		text: `One API key searches TollBit's index, which covers sites "across the web" and flags TollBit's own. It shows each URL's licenses and prices (${a(T.licensedSearch, "Licensed search")}, ${a(T.rates, "Rates")}).`,
	},
	{
		title: "The pass is short-lived.",
		text: `TollBit calls it a token: "Tokens expire 5 minutes after issuance." Each works once and names the buyer's agent, the license type and the most the buyer will pay (${a(T.tokens, "Tokens")}).`,
	},
	{
		title: "TollBit delivers the page.",
		text: `With a pass, TollBit fetches your page from your site, strips what you exclude, and returns Markdown or HTML (${a(T.security, "Security")}; ${a(T.overview, "Platform overview")}, §3.5).`,
	},
	{
		title: "Billing waits for delivery.",
		text: `Nobody is billed "until the token is actually accepted and a 200 OK response is delivered" (${a(T.overview, "Platform overview")}, §5.1).`,
	},
	{
		title: "Your rate is your net.",
		text: `The buyer pays your rate plus "a small transaction fee on top of the rates you set" (${a(T.settingRates, "Setting rates")}). TollBit doesn't publish the fee's size. You're paid through Stripe early each month, in US dollars (${a(T.overview, "Platform overview")}, §1.4; ${a(T.tokens, "Tokens")}).`,
	},
];

export const KEY_FACTS = [
	{ value: "1,000 pages", text: `The unit you set each rate in, per license type ${cite(3)}` },
	{ value: "5 minutes", text: `How long a buyer's pass for one URL lasts. It works once ${cite(2)}` },
	{
		value: "Nearly 20%",
		text: `Of TollBit's nearly 7,000 sites had earned money by April 2026. The CEO's figure, unaudited ${cite(37)}`,
	},
	{
		value: "37 million",
		text: `"content transactions" TollBit handled in Q2 2025, by its own count. It doesn't say how many were paid ${cite(13)}`,
	},
];

export const SETUP_STEPS = [
	{
		title: "Hand TollBit a subdomain.",
		text: `A TXT record proves you own the domain. An NS record delegates <code>tollbit.news.example.com</code> to TollBit's nameservers, so TollBit answers for that host under your name (${a(T.verifying, "Verifying a property")}). TollBit's paywall for bots runs there, as your "Agent Site".`,
	},
	{
		title: "Let TollBit's fetcher through.",
		text: `TollBit pulls your pages from your public site, through your CDN, and reads your sitemap from <code>robots.txt</code> when you add the site. The fetcher sends <code>tollbot/1.0</code> from two ${a(T.staticIps, "published addresses")}. Every firewall, rate limit and bot shield in front of your origin has to let it in.`,
	},
	{
		title: "Stream your logs.",
		text: `The Platform overview requires them: "Every site that onboards to TollBit is required to send us their HTTP logs" (${a(T.overview, "Platform overview")}, §1.3). Your CDN streams them with a secret key, or TollBit reads a storage bucket, which "takes up to 24 hours" to verify (${a(T.architecture, "Platform architecture")}). TollBit's Cloudflare guide says the paywall works without them (${a(T.cloudflare, "Cloudflare")}).`,
	},
	{
		title: "Add one forwarding rule at your CDN.",
		text: `It tests the <code>User-Agent</code> header, the name a bot sends, against 69 AI user agents (${a(T.cloudflare, "Cloudflare")}). On Cloudflare and Fastly the rule proxies the request, so the bot gets TollBit's answer at your URL. On CloudFront it switches the origin. On Vercel, Imperva, Google Cloud and Azure it redirects, and TollBit advises "a 302 (temporary) redirect" (${a(T.other, "Other")}). TollBit has guides for 12 platforms (${a(T.integrations, "Integrations")}).`,
	},
	{
		title: "Decide what each bot gets.",
		text: `Your copy of the list decides which bots are forwarded at all. On Fastly, DataDome and Netacea you can pick agents one by one in a console instead. In TollBit's dashboard you "define which agents are allowed in, which are blocked, and which are subject to your paywall" (${a(T.configure, "Configure Agent Site")}). Open Access serves bots or paths you choose a cached copy for free (${a(T.cache, "Content cache")}). By default, any other forwarded bot without a pass gets a short message with HTTP 402, "payment required", and no price in it (${a(T.defaults, "Default settings")}).`,
	},
];

export const CAUTIONS = [
	{
		title: "A blocked fetcher breaks the paywall.",
		text: `"If our requests are blocked, challenged, or rate-limited, your Agent Site will not work correctly" (${a(T.verifying, "Verifying a property")}).`,
	},
	{
		title: "Readers' requests change too.",
		text: `On the recommended CloudFront setup, "Your regular origin will receive requests with its own domain as the <code>Host</code> rather than your public domain" (${a(T.aws, "AWS")}).`,
	},
	{
		title: "No fallback, even when you leave.",
		text: `One CloudFront setup "cannot fall back to your origin" when the Agent Site is down, so visitors get an error (${a(T.aws, "AWS")}). TollBit's docs have no offboarding page; see "Plan the exit", below.`,
	},
	{
		title: "Bots that hide their name get through.",
		text: `"We primarily focus on the big, self-identified bots" (${a(T.botManagement, "Bot management")}). A bot that isn't on the list, or sends a browser's name, reaches your origin.`,
	},
	{
		title: "The bot list goes stale.",
		text: `TollBit updates it "every quarter", and "publishers would then manually update their edge configurations" on most platforms (${a(T.botManagement, "Bot management")}).`,
	},
];

export const AHEAD = [
	{
		title: "A buyer integrates once.",
		text: `One account, one card and one search reach every TollBit site that shows that buyer a rate (${a(T.devOverview, "Developer overview")}). A FORA agent signs with one identity everywhere, but opens an account at each Exchange it buys from (${a("/getting-started/what-is-fora/", "What is FORA?")}).`,
	},
	{
		title: "It runs on more of your platforms.",
		text: `TollBit has setup guides for 12 platforms: CDNs, clouds, hosts and bot-security vendors. On Arc XP, WordPress VIP, DataDome and Netacea, forwarding bots is a setting in that vendor's console (${a(T.integrations, "Integrations")}). FORA's publisher console sets up two networks, Cloudflare and AWS CloudFront (${a("/getting-started/publisher-onboarding/", "Publisher onboarding")}).`,
	},
	{
		title: "You see the bots before any sale.",
		text: `TollBit's dashboard shows scrapes, visits and referrals by agent, from your logs (${a(T.analytics, "Enable analytics")}). FORA Server records transactions, not bot traffic or searches. It's open source, so an operator can add logs of Broker queries and Exchange offers to see what agents look for.`,
	},
	{
		title: "It prepares content for buyers.",
		text: `TollBit converts pages to Markdown, holds back wire copy and embargoed articles, and tells buyers about new pages by webhook (${a(T.overview, "Platform overview")}, §3). FORA leaves delivery to your CDN by design, and has no change feed to agents.`,
	},
	{
		title: "Its license carries a warranty and an indemnity.",
		text: `FORA cannot state either as a term. Its obligations are duties of the agent, so a warranty fits only as prose in a license document a term points to (${a("/protocol/licensing-terms/", "Licensing terms")}).`,
	},
];

export const COMPARE = compareRows([
	[
		`Nowhere on your site. A forwarded bot gets a 402 by default; your rates live in TollBit's dashboard ${cite(3, 21)}.`,
		`Your <code>fora.json</code> names the Exchanges that sell your content, and you set terms with each ${cite(27)}.`,
	],
	[
		`TollBit's search, which covers sites across the web and flags its own network ${cite(11)}. How the index is built isn't documented.`,
		`From your file and your Exchange, or through a Broker ${cite(27, 31)}. No index spans the network.`,
	],
	[
		`Bots: by user agent, from a list of 69 ${cite(8)}. Buyers: a TollBit account, bound into each pass, which only TollBit can check ${cite(1, 2, 4)}.`,
		`A signature on each request, checked against the buyer's published key ${cite(32)}. The edge also matches the names bots send ${cite(28)}.`,
	],
	[
		`A pass for one URL, five minutes, one use, checked by TollBit alone ${cite(2, 4)}.`,
		`A signed link that expires and can be bound to the agent's key. Any edge with the Exchange's public key can check it ${cite(27, 33)}.`,
	],
	[
		`You: per 1,000 pages, per license type, by bot, page, keyword, time and directory. US dollars ${cite(2, 3)}.`,
		`You: free, per unit (pages, text tokens, seconds or your own) or flat, limited by use, country and buyer type, with caps. A currency per price ${cite(27, 30)}.`,
	],
	[
		`Through Stripe, monthly. You keep your full rate; the buyer pays an unpublished fee on top ${cite(1, 3)}.`,
		FORA_CELLS.money,
	],
	[
		`Daily bot analytics, and each sale: agent, page, price ${cite(3, 4)}.`,
		`Each sale, in the publisher console your Exchange operator runs ${cite(26, 27)}. No protocol call returns your sales.`,
	],
	[
		`No dispute call, and no charge without a delivered page ${cite(1)}. Then New York courts, or arbitration with TollBit ${cite(5, 6)}.`,
		FORA_CELLS.disputes,
	],
]);

export const BOTH_STEPS = [
	{
		title: "FORA's buyers skip TollBit's rule.",
		text: `So do requests for your FORA file. TollBit's rule looks for the link's signature and expiry (${a("/components/edge-function/signed-url-verification/", "Signed URL verification")}). FORA's edge function then checks the link and serves the page from your origin.`,
	},
	{
		title: "TollBit's own fetcher goes to your origin.",
		text: `FORA's edge function refuses user agents with a word ending in "bot" on the paths you license, and <code>tollbot/1.0</code> is one. Add it to the edge function's allow list, beside your search crawlers (FORA Server's ${a(T.edgeConfig, "edge configuration")}).`,
	},
	{ title: "Other AI bots get FORA's refusal or TollBit's paywall,", text: "path by path." },
	{ title: "Readers go to your origin.", text: "" },
];

export const TODO = [
	{
		title: "Ask what a buyer pays.",
		text: "You keep your full rate, and TollBit's fee on top isn't published. Ask for the total a buyer pays for a page at your rate. FORA itself is free, open-source software.",
	},
	{
		title: "Read the license you accept.",
		text: `Activating rates accepts TollBit's standard license, warranty included (${a(T.settingRates, "Setting rates")}). Send the points below to legal.`,
	},
	{
		title: "Count what you hand over.",
		text: "A subdomain under your name, and your HTTP logs, with your readers' requests in them. On most platforms your engineers also update the bot list by hand each quarter.",
	},
	{ title: "Check your rule order.", text: "Let TollBit's fetcher through, and keep its rule off FORA links." },
	{
		title: "Plan the exit.",
		text: "Remove the forwarding rule before the DNS records, or setups without a fallback show visitors errors.",
	},
	{
		title: "Ask about Web Bot Auth.",
		text: `TollBit logs the signature headers that some AI agents send with each request (${a(T.cloudflare, "Cloudflare")}). Ask whether it verifies them.`,
	},
	{
		title: "Sell to agents as well.",
		text: `Name your FORA Exchanges in <code>fora.json</code>, with terms TollBit's rate card has no field for: a price by country or buyer type, or per text token (${a(T.rates, "Rates")}).`,
	},
];

export const LEGAL = [
	{
		title: "TollBit isn't a party to the license.",
		text: `The license is a PDF contract between you and each buyer: "TollBit is not a party" (${a(T.terms, "Publisher Terms")}).`,
	},
	{
		title: "You give a warranty and an indemnity.",
		text: `You warrant that you have "all rights necessary to provide the Site Content". You indemnify the buyer against third-party claims that the content infringes a US copyright or trade secret. The license bars training, and passing content on without "express written consent". New York law (${a(T.license, "standard license")}, §1.3, §6.2, §8.1, §9.4).`,
	},
	{
		title: "Disputes.",
		text: `TollBit has no dispute call. Disputes with a buyer go to the courts of New York; disputes with TollBit go to arbitration (${a(T.terms, "Publisher Terms")}).`,
	},
	{
		title: "Your logs carry readers' data.",
		text: `They cover "both bot and human requests". For sites that joined from Q4 2025 they include IP addresses, after TollBit revised its Data Processing Agreement (${a(T.overview, "Platform overview")}, §1.3).`,
	},
	{
		title: "Exit waits for active licenses.",
		text: `You can end the Publisher Terms only "if you are not a party to an active Content License Agreement" (${a(T.terms, "Publisher Terms")}).`,
	},
	{
		title: "Versions.",
		text: 'Publisher Terms updated October 29, 2025; standard license "Last Updated: September 23, 2024". TollBit can change both.',
	},
];
