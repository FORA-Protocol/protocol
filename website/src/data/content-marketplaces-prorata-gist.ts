import { cite, statusTag } from "../lib/resource-markup";
import { compareRows, FORA_CELLS, glanceGroups, SEE_ABOUT } from "./content-marketplaces";
import { P } from "./content-marketplaces-prorata-gist-sources";
import { a } from "./content-marketplaces-shared";

export const GLANCE = glanceGroups({
	payer: [
		`ProRata itself, monthly, by bank transfer once you're owed more than $1,000. Its Gist Ads network ended on 2026-09-01; Gist Answers still runs. ProRata hasn't said what funds the pool since ${cite(1, 2)}.`,
		FORA_CELLS.payer,
	],
	fees: [`A share of a pool, not a rate: see <a href="#paid">How you're paid</a> ${cite(1)}.`, FORA_CELLS.fees],
	reporting: [
		`A monthly statement, and per article: answers it was used in, its average attribution, citation clicks. Not the month's total revenue or answer count ${cite(1, 3)}.`,
		`Each sale in your operator's console: gross, the Exchange fee and net, and a check of both signatures ${cite(9)}.`,
	],
	contract: [
		`ProRata's online MSA, accepted on a web form. Non-exclusive. ProRata can change it; if you object, you can only end it ${cite(1)}.`,
		`Your agreement with your Exchange operator. Your terms go into each offer the Exchange signs ${cite(10)}.`,
	],
	status: [
		`${statusTag("live")} "150+" publishing partners, by ProRata's count. No payout total published ${cite(4)}.`,
		`${statusTag("live")} ${SEE_ABOUT}`,
	],
	dns: [`No change ${cite(3)}.`, `No record to add ${cite(9)}.`],
	cdn: [
		`No code. Cache rules must keep the feed working, and you purge the cache after a correction ${cite(3)}.`,
		"A drop-in edge function. The rest depends on your own setup; FORA adds to what you run rather than replacing it.",
	],
	firewall: [
		`An allow rule for ProRata's crawler. Its user agent and IP ranges aren't published: ask ProRata ${cite(3)}.`,
		`Leave your licensed paths and your discovery file to the edge function, or keep your bot product on and let signed requests and the file through ${cite(11)}.`,
	],
	site: [
		`The WordPress plugin or one script tag. Posts only, by default. How other CMSs get in isn't documented ${cite(3, 4)}.`,
		`One discovery file on your site, and a sitemap the operator imports your pages from ${cite(9)}. No WordPress plugin.`,
	],
	search: [
		`Gist blocks no bot ${cite(3)}.`,
		`Googlebot, Bingbot and Applebot always pass ${cite(11)}. See <a href="#search-traffic">Search traffic</a>, below.`,
	],
	upkeep: [
		`WordPress's scheduler must run, or nothing is sent. Removals go by email ${cite(3)}.`,
		`The operator imports your pages on a schedule. Editing your discovery file needs no redeploy ${cite(9)}.`,
	],
	leaving: [`End the MSA. Content already ingested stays until you email the URLs ${cite(1, 3)}.`, FORA_CELLS.leaving],
});

export const SHORT_ANSWER = [
	{
		title: "ProRata measures the answer.",
		text: `Its engine splits each Gist answer into claims, finds the sources that support them, and divides a pool of half its net revenue by those shares.`,
	},
	{
		title: "FORA prices the access.",
		text: "You set the price, the unit and the terms for each resource, and your Exchange signs each offer. Any agent your terms allow can buy on them, and each purchase is a signed record.",
	},
	{
		title: "They fit on one site.",
		text: "ProRata's contract is non-exclusive, so you can sell through FORA on the same site. Gist needs its WordPress plugin or a script tag.",
	},
];

export const PAID_STEPS = [
	{
		title: "Half the month's revenue becomes a pool.",
		text: `Half of ProRata's net revenue from its answer products goes to "the pool of all content partners" (${a(P.msa, "MSA §5")}). That revenue comes from "advertising, subscriptions, and sponsorships (if any)" in ProRata's own products.`,
	},
	{
		title: "Every answer that month is worth the same.",
		text: "Each valid answer, as ProRata counts them, carries the month's revenue divided by the month's valid answers. So what one answer earned ProRata doesn't change what it pays you.",
	},
	{
		title: "Your share depends on how much of the answer is yours.",
		text: `You get that amount, times 50%, times your attribution percent: the share of the answer's claims your content supplied (${a(P.msa, "MSA §5")}).`,
	},
	{
		title: "You're paid above $1,000.",
		text: `ProRata sends a monthly statement and pays by bank transfer "once the amount due to Partner exceeds one thousand dollars ($1,000)" (${a(P.msa, "MSA §5")}). Until then, your earnings carry over.`,
	},
];

export const KEY_FACTS = [
	{ value: "50%", text: `of ProRata's net revenue from its answer products goes to the partner pool ${cite(1)}` },
	{ value: "50%", text: `of the widget's ad revenue on your site is yours ${cite(1)}` },
	{ value: "1 year", text: `ProRata keeps the records you can have inspected ${cite(1)}` },
	{
		value: "7 days",
		text: `"from kickoff to live for a typical site, depending on your CMS and catalog size", by ProRata's count ${cite(4)}`,
	},
];

export const ARTICLE_STEPS = [
	{
		title: "You sign.",
		text: `You accept ProRata's Online Master Services Agreement (MSA) on a web form, and an API key follows "within 2 business days upon approval" (${a(P.msa, "sign-up page and MSA")}).`,
	},
	{
		title: "ProRata reads your site.",
		text: `You paste one script tag or install the WordPress plugin. The plugin registers your public posts feed and sends each post's address when the post is saved. ProRata's crawler, a program that fetches your pages, then reads the post through the feed: "Gist Answers sees only what an anonymous visitor sees" (${a(P.guide, "WordPress user guide")}).`,
	},
	{
		title: "Readers ask.",
		text: `The Gist widget on your pages, and ProRata's own answer site, ask.gist.ai, answer readers' questions. You choose the sources: your site, your whole organization, or the "Full Gist network" (${a(P.answers, "Gist Answers")}).`,
	},
	{
		title: "The engine measures each answer.",
		text: `It breaks the answer into claims, "atomic units of fact", and matches them to the sources. Then it computes "the proportion of the answer's total claims provided by each source and creator" (${a(P.how, "How it works")}). The white paper names three weights, for originality, specificity and commonality, and gives no values for them (${a(P.paper, "white paper")}).`,
	},
];

export const ENGINEERS = [
	{
		title: "Content.",
		text: 'By default ProRata takes posts only, through your public posts feed, <code>/wp-json/wp/v2/posts</code>. Pages and custom post types need a filter in code, and "Adding a post type with a filter is not retroactive".',
	},
	{
		title: "Sending.",
		text: "The plugin queues each post's address on save, and WordPress's scheduler sends the queue.",
	},
	{
		title: "Cache.",
		text: 'The feed must honor its date filter, which "a page or edge cache rule, a security rule, or a plugin that changes REST queries" can break. The plugin "does not bypass or purge any cache", so after a correction you purge the post and the feed yourself.',
	},
	{
		title: "Bot protection.",
		text: "Your bot protection has to let ProRata's crawler read the feed: a 401 or 403 \"means the crawl of the feed fails\". The crawler's user agent and IP ranges aren't published, so an allow rule needs them from ProRata.",
	},
	{
		title: "Widget and logs.",
		text: "Readers' browsers load the widget from Gist's own CDN. There is no log stream; the console shows per-article numbers and the MSA adds the monthly statement.",
	},
];

export const CAUTIONS = [
	{
		title: "Paywalled text arrives empty.",
		text: 'A password-protected post, or text a paywall plugin hides, reaches Gist empty: "Gist Answers can answer from neither".',
	},
	{
		title: "A stopped scheduler stops everything.",
		text: 'Sending runs on WordPress\'s scheduler: "Without it, queued content is never sent."',
	},
	{
		title: "No consent control.",
		text: 'For consent banners, "There is no consent setting and no JavaScript API to load or unload the widget".',
	},
];

// Six points; the edge function's define callout follows the fourth, the
// point that first names it.
export const AHEAD_1 = [
	{
		title: "It measures how much of an answer you supplied.",
		text: `ProRata returns "attribution scorecards at claim, article, publication, and publisher levels" (${a(P.how, "How it works")}). ProRata can pay you by your share of each answer; FORA cannot. A FORA price is fixed when the agent buys, and a usage report, the buyer's later account of its use, "never re-prices a purchase" (${a("/protocol/licensing-terms/#metering-modes", "Licensing terms")}).`,
	},
	{
		title: "It publishes its payout rule.",
		text: `The pool, the split per answer and the $1,000 threshold are in a contract anyone can read (${a(P.msa, "MSA §5")}). The console shows each article's "Average attribution", "the percentage of an answer that an article's content makes up" (${a(P.guide, "user guide")}). The attribution itself is ProRata's to compute: the weights' values aren't published. FORA is software and sets no payout terms: each Exchange operator pays you under its own agreement (${a("/getting-started/what-is-fora/", "What is FORA?")}).`,
	},
	{
		title: "It pays you itself, and gives your readers a product.",
		text: `You don't wait for an AI company to buy: ProRata pays the pool from its own answer products. The widget answers readers on your pages at no AI cost to you, and the MSA gives you half of the widget's ad revenue on your site (${a(P.msa, "MSA §5")}). ProRata says readers who use Gist Answers on one McClatchy site, Woman's World, stay about three times as long. That's its own data, with no period given (${a(P.answers, "Gist Answers")}). On FORA, any agent your terms allow buys from your Exchange, and your operator pays you.`,
	},
	{
		title: "It puts no code on your CDN.",
		text: `Gist needs one script tag or plugin on your pages, and its WordPress plugin "handles ingestion, configuration, management and reporting" (${a(P.answers, "Gist Answers")}). Your work is the feed, your cache rules and an allow rule for the crawler, whose identity you get from ProRata. FORA asks more: you set your terms in an Exchange operator's console, serve one file that names your Exchanges, and add FORA's edge function to your CDN (${a("/getting-started/publisher-onboarding/", "Publisher onboarding")}). A WordPress plugin for FORA is planned ${statusTag("roadmap")}.`,
	},
];
export const AHEAD_2 = [
	{
		title: "It gives you an audit right.",
		text: `If you dispute a payment, an independent third party can inspect ProRata's records, kept for a year after each payment (${a(P.msa, "MSA §6")}). FORA's protocol gives a publisher no audit right. ${SEE_ABOUT}`,
	},
	{
		title: "It reaches you through your trade association.",
		text: `The News/Media Alliance, which by its own count represents "more than 2,200" news, magazine and digital media organizations, lets its members opt into a license with ProRata (${a(P.nma, "N/MA")}, announced 2025-03-26). Denmark's DPCMO offers its members "a pre-negotiated partnership agreement" (${a(P.dpcmo, "DPCMO")}, announced 2025-12-10). With FORA, an association can run an Exchange for its members.`,
	},
];

export const COMPARE = compareRows([
	[
		`You click to accept the MSA, which grants fixed uses: answers in ProRata's products, and attribution. Nothing on your site says so to anyone else ${cite(1)}.`,
		`Your <code>fora.json</code> names the Exchanges that sell your content; you set terms per resource in the Exchange operator's console ${cite(9, 10)}.`,
	],
	[
		`No outside buyer does. ProRata's engine picks sources from its own index of partner content and doesn't publish how it picks them. On your widget, "Answers come from your content first" ${cite(4)}.`,
		`From your Exchange, or through a Broker (${a("/resources/content-marketplaces/#broker-order", "how a Broker orders offers")}) ${cite(13)}.`,
	],
	[
		`There is no outside buyer. ProRata's crawler publishes no user agent or IP ranges ${cite(3)}.`,
		`Each request carries a signature, checked against a key the buyer publishes on its own domain (Web Bot Auth, the IETF working group's -00 draft for signed bot requests) ${cite(10)}.`,
	],
	[
		`The MSA grant, for every answer ProRata generates during the contract ${cite(1)}.`,
		`An offer the Exchange signs and the agent accepts, and a signed link that expires, checked at your CDN ${cite(10)}.`,
	],
	[
		`ProRata: 50% of net revenue, split per valid answer by attribution. The online MSA sets the same split for every partner who accepts it. ProRata can change the terms ${cite(1)}.`,
		`You: free, per unit (pages, text tokens, seconds or your own) or a flat fee, signed on each offer. No revenue-share price, by design: a share is a free term shown to agents that state the deal's scope, with a reporting duty (${a("/protocol/licensing-terms/#revenue-share-arrangements", "Revenue share")}).`,
	],
	[`ProRata pays by bank transfer, monthly, once you're owed more than $1,000 ${cite(1)}.`, FORA_CELLS.money],
	[
		`A monthly statement per partner, publication and article (above a minimum number of answers): answers, average attribution, revenue. Not the month's total revenue or answer count ${cite(1)}.`,
		`The operator's console: each sale with gross, fee and net, and a check of both signatures. The console is each operator's own; no protocol call returns your sales ${cite(9)}.`,
	],
	[
		`An independent inspection of one year of records, then the courts of Los Angeles County ${cite(1)}.`,
		FORA_CELLS.disputes,
	],
]);

export const ONE_SITE = [
	{
		title: "Run both.",
		text: `ProRata's licenses "are nonexclusive" (${a(P.msa, "MSA §13")}), and Gist Answers "fits alongside anything else in your AI strategy" (${a(P.answers, "Gist Answers")}). Your FORA discovery file names your FORA Exchanges; the ProRata deal stays a private contract.`,
	},
	{
		title: "Let ProRata's crawler through your bot product.",
		text: `On most CDNs the bot product runs before FORA's edge function, so it can block the crawler first (${a("/components/edge-function/bot-detection/", "Bot detection")}). Allow the crawler there, with the user agent and IP ranges you get from ProRata. FORA's edge function recognizes AI bots mainly by the name they give, and ProRata's crawler isn't on its list, so the edge lets it through (${a("/getting-started/publisher-onboarding/", "Publisher onboarding")}).`,
	},
	{
		title: "If you license your articles at the edge, license the feed too.",
		text: `Your WordPress posts feed serves the same article text to any client. If only the article pages are licensed, an AI bot can read the text from the feed instead. So license the feed's path with your articles (${a("/getting-started/publisher-onboarding/", "Publisher onboarding")}). Before you do, ask your engineers what else reads the feed, such as your mobile app or your AMP pages, and test them after the change.`,
	},
];

export const TODO = [
	{
		title: "Ask for the pool totals.",
		text: "Your statement doesn't show the month's total revenue or total valid answers, so you can't recompute your share. Ask for both, which answers count as valid, and where the share of each answer that no partner gets goes.",
	},
	{
		title: "Ask what funds the pool.",
		text: "Ask which products pay into the pool now that Gist Ads has ended, and whether the widget on your pages still carries ads, and whose.",
	},
	{
		title: "Check the feed as a stranger would.",
		text: "Open your posts feed in a private browser window, with and without a date filter, as the user guide shows. Ask support@gist.ai for the crawler's user agent and IP ranges, and allow it at your CDN.",
	},
	{
		title: "Keep your own removal list.",
		text: `The plugin sends no removal signal, so content stays in Gist until you email the URLs (${a(P.guide, "user guide")}). Ask what happens to the content already ingested if you end the MSA.`,
	},
	{
		title: "Audit within the year.",
		text: `ProRata keeps its records for one year after each payment (${a(P.msa, "MSA §6")}).`,
	},
	{
		title: "Sell to agents as well.",
		text: `ProRata's contract is non-exclusive. Choose an Exchange operator (see <a href="#about">About FORA</a>), name your FORA Exchanges in <code>fora.json</code>, set your price per resource, and cover the posts feed at the edge.`,
	},
];

export const LEGAL = [
	{
		title: "ProRata can change the terms.",
		text: `It amends the MSA by posting a new version. "If you object to any such changes, your sole recourse will be to terminate this Agreement" (${a(P.msa, "MSA §13")}).`,
	},
	{
		title: "Non-exclusive.",
		text: '"The rights and licenses that each Party grants to the other Party under this Agreement are nonexclusive" (MSA §13).',
	},
	{
		title: "Audit.",
		text: 'A partner that "reasonably disputes Revenue Share paid" can have "an independent third party confidentially inspect the Records", kept for a year after each payment (MSA §6).',
	},
	{
		title: "Removal.",
		text: 'After written notice, ProRata stops using the content "within one (1) business day" (MSA §7). The plugin sends no removal signal, so the notice is yours to send.',
	},
	{ title: "Consent.", text: 'The widget has no consent setting (see <a href="#caution">What can go wrong</a>).' },
	{
		title: "Venue.",
		text: '"The federal and state courts located in Los Angeles County will have sole and exclusive jurisdiction" (MSA §13).',
	},
	{ title: "Version.", text: 'The MSA quoted here is the one "Last updated: October 27, 2026".' },
];
