import { cite, statusTag } from "../lib/resource-markup";
import { compareRows, FORA_CELLS, glanceGroups, SEE_ABOUT } from "./content-marketplaces";
import { X } from "./content-marketplaces-perplexity-sources";
import { a } from "./content-marketplaces-shared";

export const GLANCE = glanceGroups({
	payer: [
		`Perplexity says it pays, from a pool of Comet Plus revenue, by its own counts. Schedule, threshold and currency: Not public ${cite(1)}.`,
		FORA_CELLS.payer,
	],
	fees: [`Perplexity keeps "a small portion" for compute; 20% in press reports ${cite(1, 12)}.`, FORA_CELLS.fees],
	reporting: [
		`No Comet Plus statement format is published ${cite(1, 2)}. 2024 partners got analytics on how Perplexity cites them ${cite(3)}.`,
		`Each sale, in your operator's publisher console, with gross, the Exchange fee and net (${a("/getting-started/publisher-onboarding/", "Publisher onboarding")}).`,
	],
	contract: [
		`A private contract, after an email to Perplexity. No standard agreement is published ${cite(1)}.`,
		`Your agreement with your Exchange operator; your terms go into each offer it signs ${cite(21)}.`,
	],
	status: [
		`${statusTag("not-public")} Comet Plus isn't on Perplexity's ${a(X.pricing, "pricing page")}. Whether it still pays out isn't public.`,
		`${statusTag("live")} ${SEE_ABOUT}`,
	],
	dns: [`No change in Perplexity's docs ${cite(5)}.`, `No record to add ${cite(20)}.`],
	cdn: [
		`No code in Perplexity's docs ${cite(5)}.`,
		"A drop-in edge function. The rest depends on your own setup; FORA adds to what you run rather than replacing it.",
	],
	firewall: [
		`An allow rule that matches each Perplexity crawler to its own IP ranges ${cite(5)}.`,
		`Keep your bot protection, and let AI agents that name themselves reach the edge function. Or let signed requests and your discovery file through (${a("/components/edge-function/bot-detection/", "Bot detection")}).`,
	],
	site: [
		`No feed, file or API. How your paywall lets a Comet Plus subscriber in: Not public ${cite(5, 6)}.`,
		`One file that names your Exchanges, and a sitemap the operator imports your pages from ${cite(20)}.`,
	],
	search: [
		`PerplexityBot builds Perplexity's search index and follows robots.txt ${cite(5, 6)}.`,
		`Googlebot, Bingbot and Applebot always pass ${cite(22)}. PerplexityBot is refused on licensed paths by default. See <a href="#search-traffic">Search traffic</a>, below.`,
	],
	upkeep: [
		`A scheduled job to refresh Perplexity's IP ranges, which Perplexity updates regularly ${cite(5)}.`,
		`Change your Exchanges by editing your discovery file, with nothing to redeploy ${cite(20)}.`,
	],
	leaving: ["Not public.", FORA_CELLS.leaving],
});

export const SHORT_ANSWER = [
	{
		title: "Perplexity is the buyer.",
		text: "Comet Plus is meant to share Perplexity's own revenue with the publishers it signs, for use in its answer engine, its Comet browser and Comet Assistant. No other AI company buys publisher content through its programs.",
	},
	{
		status: "not-public" as const,
		title: "Whether Comet Plus still pays isn't public.",
		text: "Comet Plus isn't on Perplexity's pricing page or plan guide. CNN, a launch partner, never got from its term sheet to a contract, its complaint says. CNN sued Perplexity on 2026-05-28.",
	},
	{
		title: "FORA prices the access, on the same site.",
		text: "You set the price, the unit and the terms for each page. Any agent can buy, and each purchase is a signed record. You can let Perplexity's search crawler in and sell to other agents through FORA on one site.",
	},
];

export const PAY_STEPS = [
	{
		title: "You email and sign.",
		text: `"Publishers interested in participating can join the program by emailing us via publishers@perplexity.ai" (${a(X.comet, "Introducing Comet Plus")}). No standard agreement is published.`,
	},
	{
		title: "Subscribers pay Perplexity.",
		text: `"Comet Plus will be a $5 standalone subscription. Pro and Max subscribers get Comet Plus included in their memberships" ${cite(1)}.`,
	},
	{
		title: "Subscribers reach your site.",
		text: `They get "direct access to the sites and content of participating publishers", and their assistants can "complete tasks on those sites" ${cite(1)}. How your paywall recognizes a subscriber isn't public.`,
	},
	{
		title: "Perplexity counts three kinds of traffic.",
		text: `Comet Plus "allocates revenue to our partners based on three types of internet traffic: human visits, search citations, and agent actions" ${cite(1)}. Digiday describes the visits as "direct visits to publisher's sites by people browsing using Comet". It describes agent actions as content "used to complete tasks by Comet's AI assistant" (${a(X.digiday, "Digiday")}, published 2025-08-26). Perplexity counts all three in its own products, with no independent count described.`,
	},
	{
		title: "The revenue becomes a pool.",
		text: `"We're distributing all of that revenue to participating publishers, minus a small portion for Perplexity's compute costs" ${cite(1)}. Digiday reported that "Perplexity keeps 20% of it" and that Perplexity is "opening up a pool of $42.5 million to publishers". Perplexity's own pages give neither figure.`,
	},
	{
		title: "The pool is split by weights you don't see.",
		text: "Asked whether one kind of use weighs more, Jessica Chan, Perplexity's head of publisher partnerships, told Digiday: \"The details will be very specific to our partners, but you are thinking about it correctly.\" The weights aren't published.",
	},
	{ title: "Perplexity says it pays.", text: "No schedule, threshold, currency or statement format is published." },
];

export const KEY_FACTS = [
	{ value: "$5", text: `Comet Plus on its own; Pro and Max subscribers get it included ${cite(1)}` },
	{
		value: "3",
		text: `Kinds of traffic Perplexity counts: human visits, search citations and agent actions ${cite(1)}`,
	},
	{ value: "$42.5 million", text: `The pool Digiday reported; Perplexity's own pages don't give it ${cite(1, 12)}` },
	{ value: "Not public", text: `The weight on each kind of traffic, per partner ${cite(12)}` },
];

export const ENGINEERS = [
	{
		title: "How your content reaches Perplexity.",
		text: "PerplexityBot crawls your pages for Perplexity's search index, and \"Perplexity partners with third-party crawlers to help build our search index\". Perplexity-User fetches a page when a user's question needs it. You publish no feed, file or API.",
	},
	{
		title: "The allow rule.",
		text: "If your firewall screens bots, Perplexity asks for an allow rule that matches each crawler's user agent to its own published IP ranges. It advises an automated job to keep the ranges current.",
	},
	{
		title: "On Cloudflare.",
		text: "A custom rule set to Skip, placed above the rules that block or challenge, lets both crawlers past them.",
	},
	{
		title: "With FORA on the same site.",
		text: `Apply Perplexity's IP-range rules in your CDN's firewall, which runs before FORA's edge function. The edge function knows both crawlers by the names they send, and a name can be copied (${a("/components/edge-function/bot-detection/", "Bot detection")}).`,
	},
	{
		title: "Nothing is metered at your site.",
		text: 'Perplexity\'s docs describe no payment response, no redirect and no signed link. It counts visits, citations and agent actions in its own products, and describes no log feed in either direction. Its one word on logs is to "Monitor your logs" to see that its crawlers get through.',
	},
];

export const CAUTIONS = [
	{
		title: "A blocked page can still show.",
		text: `If robots.txt blocks a page, Perplexity "may still index the domain, headline, and a brief factual summary" ${cite(6)}.`,
	},
	{ title: "Changes take time.", text: `A robots.txt change "may take up to 24 hours" to apply ${cite(5)}.` },
	{
		title: "The ranges move.",
		text: `"These addresses are updated regularly", so an allow rule that isn't refreshed falls behind ${cite(5)}.`,
	},
	{
		title: "Bot Fight Mode stays on.",
		text: `On Cloudflare, "Bot Fight Mode can't be skipped with WAF custom rules" ${cite(5)}.`,
	},
];

export const AHEAD = [
	{
		title: "You have a buyer from the day you sign.",
		text: `Perplexity is the buyer. The Financial Times reported "around $200 million in annual revenue" (via ${a(X.gigazine, "Gigazine")}, published 2026-02-19). A Perplexity executive told it the service has "more than 100 million users", the vendor's own figure. On FORA, any agent your terms allow can buy from your Exchange.`,
	},
	{
		title: "Joining asks only for crawler rules.",
		text: `Joining is an email and a contract, and the only technical ask Perplexity documents is the crawler rules above. FORA asks you to publish a file that names your Exchanges, sign with an Exchange, set your terms in its console and install its edge function on your CDN (${a("/getting-started/what-is-fora/", "What is FORA?")}).`,
	},
	{
		title: "It counts traffic FORA can't see.",
		text: `Two of Comet Plus's counts, human visits and agent actions, happen in the reader's browser, as Digiday describes them. Perplexity's position is that "Your AI assistant must be indistinguishable from you" (${a(X.bullying, "Bullying is not innovation")}, published 2025-11-04). FORA's edge function knows AI bots by the names they send, and a request it doesn't recognize passes as a reader.`,
	},
	{
		title: "Its share counts citations.",
		text: `Search citations are one of its three counts. FORA fixes the charge when the agent buys, and a usage report "never re-prices a purchase" (${a("/protocol/licensing-terms/#metering-modes", "Licensing terms")}). A FORA usage report can record a citation, but no FORA pricing unit counts them.`,
	},
	{
		title: "It sends paying readers to your own site.",
		text: `Comet Plus "is specifically designed to allow publishers to own the direct relationship with their audience" ${cite(2)}. FORA has no reader product. It licenses machine access.`,
	},
	{
		title: "The pool is a set sum, if it still pays.",
		text: `Publishing executives told Digiday the model "does seem more developed than the ad revenue share program … mostly because the company is setting aside a specific pool of money" (${a(X.hurdles, "Digiday")}, published 2025-08-28). On FORA, your income is the sum of what agents buy, with no floor.`,
	},
];

export const COMPARE = compareRows([
	[
		`In a private contract. Nothing on your site states the terms to anyone else ${cite(1)}.`,
		`Your <code>fora.json</code> names the Exchanges that sell your content; you set terms per resource in the Exchange operator's console ${cite(21)}.`,
	],
	[
		`No outside buyer does. PerplexityBot and third-party crawlers build Perplexity's own index ${cite(5, 6)}.`,
		`An agent asks your Exchange, or a Broker, which returns your signed offers unchanged (${a("/resources/content-marketplaces/#broker-order", "how a Broker orders offers")}) ${cite(24)}.`,
	],
	[
		`Two crawlers, known by name and published IP ranges ${cite(5)}. Perplexity's crawler docs describe no request signatures, and its site serves no signing-key directory ${cite(5, 8)}. Comet Assistant is meant to be "indistinguishable from you" ${cite(7)}.`,
		`Each request carries a signature, checked against a key the buyer publishes on its own domain (Web Bot Auth, the IETF working group's -00 draft) ${cite(21, 25)}.`,
	],
	[
		`The contract. PerplexityBot follows robots.txt; Perplexity-User, which fetches pages for a user, "generally ignores robots.txt rules" ${cite(5, 6)}.`,
		`A signed offer the agent accepts and signs, and a signed link that expires, checked at your CDN ${cite(21)}.`,
	],
	[
		`Perplexity: the pool, its own cut ("a small portion"; 20% in press reports) and each partner's weights. You set no price ${cite(1, 12)}.`,
		`You: free, per unit (an access, or text tokens, about ¾ of a word each) or a flat fee, signed on each offer. A revenue share is a term priced at zero that only agents naming the deal see, with a reporting duty (${a("/protocol/licensing-terms/#revenue-share-arrangements", "Revenue share")}).`,
	],
	[
		`Perplexity pays from the pool, by its own account. Schedule, threshold and currency aren't published ${cite(1)}.`,
		FORA_CELLS.money,
	],
	[
		`2024 partners got analytics on how Perplexity cites them ${cite(3)}. No Comet Plus statement format is published ${cite(1, 2)}.`,
		`Each sale, with its signed offer and the agent's signed acceptance, in your Exchange operator's console (FORA Server's shows gross, fee and net). No protocol call returns your sales ${cite(20)}.`,
	],
	[
		`No dispute process is published. Publishers' disagreements with Perplexity have gone to court; see <a href="#legal">For legal</a> ${cite(9, 15, 16)}.`,
		FORA_CELLS.disputes,
	],
]);

export const WORKS_TODAY = [
	{
		title: "Run both.",
		text: 'Your <code>fora.json</code> names your FORA Exchanges. Your Perplexity deal stays a private contract. Check it for exclusivity first; see <a href="#legal">For legal</a>.',
	},
	{
		title: "Choose which Perplexity crawler gets in.",
		text: `On the paths you license, FORA's edge function refuses Perplexity-User without a signed link, as it does every bot that fetches a page because a user asked (${a("/components/edge-function/bot-detection/", "Bot detection")}). It refuses PerplexityBot there too by default. If Perplexity sends you readers, let PerplexityBot in; it then reads those pages free.`,
	},
];

export const TODO = [
	{
		title: "Ask whether Comet Plus still pays.",
		text: "It isn't on Perplexity's pricing page or plan guide. Ask before you plan on it.",
	},
	{
		title: "Ask how your share is computed.",
		text: "Ask for your counts of human visits, search citations and agent actions each period, the weight on each, and the pool total. Without them you can't recompute your share.",
	},
	{
		title: "Ask what the pool holds.",
		text: `Digiday reported that Pro and Max revenue is pooled; Press Gazette reported "$5 from the more expensive Pro and Max subscriptions" (${a(X.pressGazette, "Press Gazette")}, published 2025-10-02). Ask which.`,
	},
	{
		title: "Ask how a subscriber gets past your paywall.",
		text: "Perplexity doesn't document it, so ask before your team estimates the work.",
	},
	{
		title: "Ask how Comet's visits show in your numbers.",
		text: "Perplexity doesn't document which user agent Comet sends. Ask whether its visits count as human pageviews in your analytics and ad reporting, and how to tell them apart. Ask your ad partners too.",
	},
	{ title: "Read the contract for limits and exclusivity.", text: 'See <a href="#legal">For legal</a>.' },
	{
		title: "Set your crawler rules.",
		text: "Decide whether PerplexityBot reads your licensed pages, which FORA's edge refuses by default (see <a href=\"#search-traffic\">Search traffic</a>). Keep Perplexity's published IP ranges current in your firewall.",
	},
	{
		title: "Sell to other agents as well.",
		text: `Name your FORA Exchanges in <code>fora.json</code> and set your price per resource. FORA itself is free, open-source software. For the publisher console's fees, see <a href="#about">About FORA</a>.`,
	},
];

export const LEGAL = [
	{
		title: "No standard agreement.",
		text: "Joining is an email and a private contract. Perplexity publishes no standard agreement.",
	},
	{
		title: "Use in answers.",
		text: `CNN's complaint names "limits on Perplexity's use of CNN content in its answers to users" among the issues CNN and Perplexity couldn't agree on (${a(X.cnn, "CNN's complaint")}, ¶47). Settle how Perplexity may use your content in answers.`,
	},
	{
		title: "Exclusivity.",
		text: "Whether a Comet Plus contract limits licensing the same content to other AI companies isn't public. Check yours before you set FORA terms for the same uses.",
	},
	{
		title: "Disputes.",
		text: `Perplexity publishes no dispute process. Publishers' disagreements with Perplexity have gone to court as copyright suits: CNN, The New York Times and Dow Jones, among others, have sued it ${cite(9, 15, 16)}.`,
	},
];

export const TIMELINE = [
	{
		title: "July 2024: an ad-revenue share.",
		text: `The Publishers' Program shared ad revenue "when Perplexity earns revenue from an interaction where a publisher's content is referenced" (${a(X.program, "Publishers' Program")}). Of that ad share, Chan told Digiday in August 2025: "we are not disclosing any of those numbers." Asked whether checks had gone out to publishers, she said: "Checks have gone out."`,
	},
	{
		title: "From the end of 2025: no ads.",
		text: `The Financial Times reported, as Gigazine relayed, that Perplexity would phase out its ads from the end of 2025 ${cite(13)}.`,
	},
	{
		title: "October 2025: CNN, a launch partner.",
		text: `CNN's deal began as a term sheet, "with an agreement to finalize the contract within sixty days" (¶46) ${cite(15)}. Perplexity's partner page listed CNN as a launch partner from 2025-10-02 until at least 2025-12-04 (${a(X.archive, "Internet Archive, capture of 2025-12-04")}).`,
	},
	{
		title: "November 2025: the term sheet ends.",
		text: `CNN's complaint says the term sheet never became a contract, over issues that include limits on use in answers (see <a href="#legal">For legal</a>). It says the two agreed to end the term sheet on 2025-11-24 (¶47) ${cite(15)}.`,
	},
	{
		title: "May 2026: CNN sues.",
		text: `CNN sued Perplexity on 2026-05-28. Perplexity's response, to TheWrap: "You can’t copyright facts." ${cite(19)}`,
	},
	{
		title: "November 2026: off the pricing page.",
		text: `Perplexity's ${a(X.pricing, "pricing page")} and ${a(X.plans, "plan guide")} don't list Comet Plus, and Perplexity hasn't announced its end.`,
	},
];
