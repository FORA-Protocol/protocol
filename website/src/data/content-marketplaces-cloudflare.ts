import { cite, statusTag } from "../lib/resource-markup";
import { compareRows, FORA_CELLS, glanceGroups, SEE_ABOUT } from "./content-marketplaces";
import { C } from "./content-marketplaces-cloudflare-sources";
import { a } from "./content-marketplaces-shared";

export const GLANCE = glanceGroups({
	payer: [
		`Cloudflare, as merchant of record, monthly, to a new Stripe Connect account, after settlement periods and payout thresholds ${cite(1, 2)}.`,
		FORA_CELLS.payer,
	],
	fees: ["Not public. Cloudflare's docs, posts and terms state no fee.", FORA_CELLS.fees],
	reporting: [
		`Which crawlers visit and how often they're charged. Your earnings balance isn't in the dashboard ${cite(3)}.`,
		`Each sale with its usage-report status, and daily income with a CSV download, in your operator's publisher console ${cite(33)}.`,
	],
	contract: [
		`Pay Per Crawl's program terms: not public. Pay Per Use: each program's terms say what the buyer may do ${cite(4)}. No dispute process documented.`,
		`Your agreement with your Exchange operator. Your terms go into each offer the Exchange signs ${cite(34)}. Disputes: see <a href="#about">About FORA</a>.`,
	],
	status: [
		`Pay Per Crawl ${statusTag("closed-beta")}, charging listed under Enterprise plans with Bot Management ${cite(1, 5)}. Pay Per Use ${statusTag("beta")} ${cite(4)}. No AI company named as paying through Pay Per Crawl.`,
		`${statusTag("live")} ${SEE_ABOUT}`,
	],
	dns: [
		`Cloudflare's nameservers, with DNSSEC off first, or your own DNS provider on Business or Enterprise ${cite(6, 7, 8)}. Every web hostname routed through Cloudflare ${cite(9)}.`,
		`No record to add ${cite(33)}.`,
	],
	cdn: [
		`Cloudflare only ${cite(6)}.`,
		"A drop-in edge function. The rest depends on your own setup; FORA adds to what you run rather than replacing it.",
	],
	firewall: [
		`Your rules run first, so a crawler they block is never offered a price ${cite(10)}. Turn off Block AI Bots to join ${cite(11)}.`,
		`Your WAF and bot product run first. Let signed requests and your two files through them; FORA's guide gives two setups ${cite(35)}.`,
	],
	site: [
		`No change for one price. A price per page needs a response header from your origin or a Worker ${cite(12)}.`,
		`One file, <code>fora.json</code>, naming your Exchanges, and a sitemap the operator imports your pages from ${cite(33)}.`,
	],
	search: [
		`Only crawlers you set to Charge pay. Cloudflare warns that charging a search crawler may hurt your SEO ${cite(13)}.`,
		`Googlebot, Bingbot and Applebot always pass ${cite(35)}. See <a href="#search-traffic">Search traffic</a>, below.`,
	],
	upkeep: [
		`Cloudflare keeps the list of crawlers you can charge ${cite(14)}. Logpush can't fill in the past, and logs are lost while a job fails ${cite(15)}.`,
		`Change your Exchanges by editing your discovery file, with nothing to redeploy ${cite(33)}.`,
	],
	leaving: [
		"The docs describe no step to turn Pay Per Crawl off, close its Stripe account or take a final payout.",
		FORA_CELLS.leaving,
	],
});

export const SHORT_ANSWER = [
	{
		title: "Cloudflare charges at the door.",
		text: "Pay Per Crawl charges a crawler one price per page, and Cloudflare collects and pays out. In Pay Per Use, an AI company proposes a price for a use, and you accept or decline. Both are in beta. Pay Per Crawl needs your site's traffic to run through Cloudflare.",
	},
	{
		title: "FORA sells the license.",
		text: "You set the uses, buyers, caps and price for each resource, and can offer one article on several terms. An AI agent (software that acts for a user, one task at a time) buys under an offer your Exchange signs. Pay Per Crawl needs no Exchange of yours, because Cloudflare is one.",
	},
	{
		status: "closed-beta" as const,
		title: "Pay Per Crawl is by admission only.",
		text: "Cloudflare's plan table lists charging under Enterprise plans with Bot Management. You need a new Stripe account, and your balance isn't in the dashboard. Cloudflare names no AI company paying through it.",
	},
];

export const PPC_STEPS = [
	{
		title: "Your site runs through Cloudflare, and is admitted.",
		text: `"Your domain must be using Cloudflare's nameservers, or have DNS records managed by Cloudflare" (${a(C.enable, "Enable in account settings")}). The program is a closed beta (${a(C.whatIs, "What is Pay Per Crawl")}). The plan table lists charging under Enterprise plans with Bot Management (${a(C.getStarted, "Get started")}).`,
	},
	{
		title: "You set one price and pick who pays it.",
		text: `Cloudflare lists the AI crawlers it knows, and you set each one to Charge, Allow or Block. Cloudflare says "you can only set a single price" for every crawler set to Charge (${a(C.faq, "FAQ")}), and "The minimum price is $0.001 USD per crawl" (${a(C.setPrice, "Set a price")}).`,
	},
	{
		title: "The crawler registers.",
		text: `It signs its requests with Web Bot Auth, an IETF draft for signing bot requests. It passes Cloudflare's review and connects Stripe (${a(C.crawlPages, "Crawl pages")}).`,
	},
	{
		title: "Cloudflare quotes.",
		text: "An unpaid request gets HTTP 402, Payment Required, with the price. The crawler retries with a signed agreement to it, or states a maximum up front.",
	},
	{
		title: "Cloudflare charges each successful fetch.",
		text: `"Error responses are not billed", and a crawler "will incur the cost set by the site owner" on every visit (${a(C.faq, "FAQ")}).`,
	},
	{
		title: "Cloudflare pays you.",
		text: `"Cloudflare acts as the Merchant of Record for pay per crawl" (${a(C.whatIs, "What is Pay Per Crawl")}): it is the party that takes the crawler's payment. It pays monthly to a dedicated Stripe Connect account, "subject to settlement periods and minimum payout thresholds" (${a(C.payouts, "Manage payouts")}).`,
	},
];

export const KEY_FACTS = [
	{ value: "$0.001", text: `The lowest price you can set per crawl ${cite(17)}` },
	{
		value: "1",
		text: `Price for every crawler you set to Charge, unless your origin or a Worker prices each page ${cite(12, 16)}`,
	},
	{ value: "20%+", text: `Of the web behind Cloudflare's network, the vendor's own figure ${cite(19)}` },
];

export const SETUP = [
	{
		title: "Your DNS and proxy.",
		text: `Your domain moves to Cloudflare's nameservers, and "If your domain uses DNSSEC, you must turn it off at your registrar before changing nameservers" (${a(C.onboard, "Onboard a domain")}). Keeping your DNS provider is "only available to customers on a Business or Enterprise plan" (${a(C.cname, "CNAME setup")}). A hostname not routed through Cloudflare (left unproxied) never meets Pay Per Crawl (${a(C.proxy, "Proxy status")}).`,
	},
	{
		title: "Your content stays on your servers.",
		text: `Cloudflare keeps no copy or catalog of your pages. A crawler gets the list of domains that charge it and finds the pages itself (${a(C.discover, "Discover payable content")}). "The Cloudflare CDN does not cache HTML or JSON by default", so each crawl normally reaches your origin (${a(C.cache, "Default cache behavior")}).`,
	},
	{
		title: "Cloudflare decides which bots you can charge.",
		text: `You choose Charge, Allow or Block only for crawlers on Cloudflare's list. Bot operators apply to join it, and "Cloudflare reserves the right to re-assign Verified bot categories" (${a(C.verifiedBots, "Verified bots")}). On the free plan, AI Crawl Control "identifies AI crawlers based on their user agent strings" (${a(C.manage, "Manage AI crawlers")}).`,
	},
	{
		title: "Your other rules run first.",
		text: `Firewall rules and bot tools act before Pay Per Crawl, so a crawler they block is never offered a price (${a(C.waf, "AI Crawl Control with WAF")}).`,
	},
	{
		title: "Per-page prices need a header.",
		text: `Since June 2026, your origin or a Worker can price each page in a response header (${a(C.advanced, "Advanced configuration")}).`,
	},
	{
		title: "Refusals and redirects.",
		text: `A blocked crawler gets a 403 (refused), or on paid plans a 402 (pay first) with a message of your own (${a(C.manage, "Manage AI crawlers")}). The one redirect shipped sends a verified AI crawler to the page's canonical URL (${a(C.redirects, "Redirects for AI Training")}), not to a license or a marketplace.`,
	},
	{
		title: "Logs.",
		text: `Cloudflare's log export, Logpush, streams each request with a Pay Per Crawl outcome, whose values aren't listed (${a(C.logpush, "Logpush")}).`,
	},
	{
		title: "FORA agents and Cloudflare's signature check.",
		text: `Cloudflare's verifier reads an older form of Web Bot Auth than the one FORA's software sends, and "will fail to verify a message if" it uses the later form (${a(C.webBotAuth, "Web Bot Auth")}). So Cloudflare can't verify a FORA agent by its signature, and the agent can't pay Pay Per Crawl with it. FORA sales don't depend on it: the agent brings a signed link, which FORA's Worker checks. Let signed requests through your rules, as under Running both. The working group's -01, of 2026-10-29, lets a verifier accept Cloudflare's older form and tells signers to send the form FORA's software sends (${a(C.draft01, "draft-ietf-webbotauth-httpsig-protocol-01")}).`,
	},
];

export const CAUTIONS = [
	{
		title: "Your balance comes on request.",
		text: `"You can request balance updates from your Cloudflare team" (${a(C.monitor, "Monitor activity")}).`,
	},
	{
		title: "You need a new Stripe account.",
		text: `"Pre-existing Stripe accounts are not compatible with this feature" (${a(C.payouts, "Manage payouts")}).`,
	},
	{
		title: "Logs can be lost.",
		text: `"If your job is disabled or fails, logs generated during that period are permanently lost" (${a(C.logpush, "Logpush")}). Logpush is billed per gigabyte above 25 GB a month on the Free to Business plans (${a(C.logpushPricing, "Logpush pricing")}).`,
	},
	{
		title: "Country blocks win.",
		text: `Crawlers from countries you block "will continue to be blocked, even if they provide the required headers" (${a(C.waf, "AI Crawl Control with WAF")}).`,
	},
	{
		title: "A bad price is your error.",
		text: `An invalid per-page price reaches the crawler as an error: "This is a site owner configuration issue" (${a(C.errors, "Error codes")}).`,
	},
];

export const AHEAD_FIRST = [
	{
		title: "It enforces where FORA can't.",
		text: `"More than 20% of the web sits behind Cloudflare's network" (${a(C.smarter, "Making AI search smarter")}, published 2026-07-01; vendor's own figure). A crawler you set to Charge with no billing relationship gets "the functional equivalent of a network level block" (${a(C.launch, "launch post")}, published 2025-07-01). In July 2026, Cloudflare announced that on 2026-09-15 it would change the settings of every free customer that hadn't changed them (${a(C.press, "press release")}). FORA's edge function refuses unlicensed AI bots only on the sites that install it.`,
	},
];
export const AHEAD_REST = [
	{
		title: "It detects bots, and FORA uses that.",
		text: `Cloudflare verifies a bot by its signature, a published IP list or reverse DNS (${a(C.verifiedBots, "Verified bots")}).`,
	},
	{
		title: "It moves the money.",
		text: `Cloudflare is the merchant of record ${cite(1)}. In 2025 it said beta crawlers are "charged a single fee via a connected credit card or bank account at the end of each day" (${a(C.x402, "x402 post")}, published 2025-09-23). FORA never moves money, by design. ${SEE_ABOUT}`,
	},
	{
		title: "The price travels in HTTP.",
		text: `A registered crawler reads the price from a 402 response and agrees to it with one signed header (${a(C.crawlPages, "Crawl pages")}). A FORA purchase takes protocol calls, in practice through an SDK or FORA Server's Identity Service.`,
	},
	{
		title: "No code, on a site already on Cloudflare.",
		text: `There, one price for your site takes dashboard settings, admission to the beta, a review of your security rules and a new Stripe account. Pay Per Use needs "no origin change" ${cite(4)}. FORA needs a <code>fora.json</code> file, the edge function and an Exchange.`,
	},
];

export const COMPARE = compareRows([
	[
		`Dashboard settings: allow, charge or block per listed crawler, one price, free paths ${cite(12, 13, 16)}. Preferences go in robots.txt as Content Signals, a line that states a preference with no price ${cite(30)}. Cloudflare's docs describe no license in the 402.`,
		`A file on your site names your Exchanges ${cite(34)}. Each resource can carry several terms, up to 32: uses, buyers, places, caps, duties and a price ${cite(36)}.`,
	],
	[
		`A registered crawler asks Cloudflare for the domains that charge it, finds pages itself, and gets each page's price from a 402 ${cite(18, 20)}. Pay Per Use: the domains that accepted its offer ${cite(4)}.`,
		`An agent asks your Exchange, or a Broker, which returns the signed offers whole (${a("/resources/content-marketplaces/#broker-order", "how a Broker orders offers")}) ${cite(37)}.`,
	],
	[
		`A Web Bot Auth signature in an older draft's form, which deployed crawlers still send, plus a reviewed registration ${cite(18, 24, 40)}. On the free plan, the user agent ${cite(22)}.`,
		`A Web Bot Auth signature in the form of the working group's first draft (-00), checked against a key on the buyer's domain ${cite(38)}.`,
	],
	[
		`Cloudflare's edge, per request: a verified crawler set to Charge, with a signed price ${cite(18)}. Use limits sit in robots.txt, or in each Pay Per Use program's terms ${cite(3, 4)}.`,
		`An offer the Exchange signs and the agent accepts and signs, then a signed link that expires, checked at your CDN ${cite(34)}.`,
	],
	[
		`You: one price per fetch for every charged crawler, or a price per page ${cite(12, 16)}. Pay Per Use: the buyer sets a price per use; you accept or decline ${cite(4)}.`,
		`You, per term: free, per unit (a fetch, an access, a token) or flat. One article can be free for research and paid for commercial use. No revenue-share price ${cite(36)}.`,
	],
	[
		`Cloudflare charges the buyer through Stripe and pays you monthly ${cite(2)}. Its fee isn't published.`,
		FORA_CELLS.money,
	],
	[
		`Which crawlers visit, how often they're charged, robots.txt violations. "Your accrued earnings balance is not currently visible in the dashboard." (${a(C.monitor, "Monitor activity")})`,
		`A signed record of each sale, with its usage-report status, in the publisher console your Exchange operator runs ${cite(34)}. No protocol call returns your sales.`,
	],
	[
		`No dispute process is documented. Pay Per Use reports are the buyer's own; Cloudflare checks each names an enrolled site ${cite(4)}.`,
		FORA_CELLS.disputes,
	],
]);

export const WORKS = [
	{
		title: "FORA's edge runs on Cloudflare.",
		text: `On Cloudflare, FORA's edge function is a Worker on a route that covers your hostname. It gets both Cloudflare's detection, through its verified-bot signal, and FORA's own lists, and the deployment is yours. Cloudflare's protections, AI Crawl Control included, run first, so let signed requests, your FORA and RSL files, and the Exchange's reads of your sitemap through them.<span class="pl-para">FORA's guide gives two setups: the edge function decides for every client on the paths you license, or your bot product stays in front and signed requests skip it (${a("/components/edge-function/bot-detection/#cloudflare", "Bot detection")}). The edge function also runs on CloudFront, so FORA doesn't need Cloudflare's DNS.</span>`,
	},
	{
		title: "Point every crawler at your license.",
		text: `Cloudflare documents a rule that adds a link to your terms or RSL license to its responses, "even when those crawlers are blocked" (${a(C.transform, "Transform Rules")}).`,
	},
	{
		title: "Keep your signals and terms in step.",
		text: `Cloudflare's Markdown for Agents adds a signal allowing training when your origin sends none (${a(C.markdown, "Markdown for Agents")}). If a FORA term forbids training, send a signal that says so.`,
	},
];

export const TODO = [
	{
		title: "Decide per crawler first.",
		text: `AI Crawl Control allows or blocks each crawler on every plan, with no beta to wait for (${a(C.getStarted, "Get started")}).`,
	},
	{
		title: "Check your Cloudflare setup before you join.",
		text: `Every web hostname must run through Cloudflare's proxy. List the firewall and bot rules that would block a crawler you want to charge. Pay Per Crawl runs after Cloudflare's bot tools, so "you need to first turn off Block AI Bots" (${a(C.bots, "AI Crawl Control with bots")}).`,
	},
	{
		title: "Ask before you join Pay Per Crawl.",
		text: "Ask for the fee, the payout threshold and which crawlers pay; none is published. FORA itself is free, open-source software. Agree how often you'll get balance updates, and plan for a new Stripe account. For the terms and the exit, see For legal.",
	},
	{
		title: "Start your logs on day one.",
		text: "Logpush can't fill in the past, so set it up before the first charge.",
	},
	{
		title: "Sell to agents as well.",
		text: "Name your FORA Exchanges in <code>fora.json</code>, set terms per resource, and run FORA's edge on the paths you license.",
	},
];

export const LEGAL = [
	{
		title: "Pay Per Crawl's terms aren't published.",
		text: "Ask for the program terms before you join. Cloudflare is the merchant of record.",
	},
	{
		title: "Pay Per Use sets use limits per program.",
		text: `Each program's terms define "what the AI company may do with the content, including any restrictions on training" (${a(C.payPerUse, "Pay Per Use")}). The buyer reports its own uses.`,
	},
	{
		title: "Leaving.",
		text: "The docs describe no step to turn Pay Per Crawl off, close its Stripe account or take a final payout.",
	},
	{ title: "Disputes.", text: "Neither program documents a dispute process." },
];
