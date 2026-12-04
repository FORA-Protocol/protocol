// Every external source the page links.
export const P = {
	msa: "https://gist.ai/support/ga/wpnewpartner",
	ads: "https://gist.ai/gist-ads-discontinued",
	guide: "https://gist.ai/support/ga/wpuserguide",
	answers: "https://gist.ai/products/gist-answers",
	products: "https://prorata.ai/products",
	how: "https://prorata.ai/how-it-works",
	paper: "https://prorata.ai/resources/without-attribution-quality-content-cannot-survive",
	terms: "https://gist.ai/terms-of-use",
	nma: "https://www.newsmediaalliance.org/prorata-licensing-partnership/",
	dpcmo:
		"https://dpcmo.dk/2025/12/10/prorata-partners-with-dpcmo-to-launch-the-first-decentralized-sovereign-ai-answer-engine/",
};

// The SourceList, numbered in order of first citation: an entry's position,
// counted across the groups, is the N in cite(N).
export const SOURCES = [
	{
		name: "ProRata.ai and Gist",
		items: [
			{
				title: "ProRata Online Master Services Agreement (MSA)",
				publisher: "ProRata.ai",
				href: P.msa,
				checked: "2026-11-15",
			},
			{ title: "Gist Ads discontinued", publisher: "ProRata.ai", href: P.ads, checked: "2026-11-14" },
			{
				title: "Gist Answers for WordPress: user guide",
				publisher: "ProRata.ai",
				href: P.guide,
				checked: "2026-11-15",
			},
			{ title: "Gist Answers", publisher: "ProRata.ai", href: P.answers, checked: "2026-11-14" },
			{ title: "Products", publisher: "ProRata.ai", href: P.products, checked: "2026-11-14" },
			{ title: "How it works", publisher: "ProRata.ai", href: P.how, checked: "2026-11-14" },
			{
				title: "Without attribution, quality content cannot survive (white paper)",
				publisher: "ProRata.ai",
				href: P.paper,
				checked: "2026-11-14",
			},
			{ title: "Terms of Use", publisher: "Gist", href: P.terms, checked: "2026-11-14" },
		],
	},
	{
		name: "FORA",
		items: [
			{
				title: "Publisher onboarding",
				publisher: "FORA documentation",
				href: "/getting-started/publisher-onboarding/",
				checked: "2026-11-15",
			},
			{
				title: "What is FORA?",
				publisher: "FORA documentation",
				href: "/getting-started/what-is-fora/",
				checked: "2026-11-15",
			},
			{
				title: "Bot detection",
				publisher: "FORA documentation",
				href: "/components/edge-function/bot-detection/",
				checked: "2026-11-15",
			},
			{
				title: "Licensing terms",
				publisher: "FORA documentation",
				href: "/protocol/licensing-terms/",
				checked: "2026-11-15",
			},
			{ title: "Broker", publisher: "FORA documentation", href: "/components/broker/overview/", checked: "2026-11-15" },
		],
	},
	{
		name: "Press, filings and others",
		items: [
			{ title: "ProRata licensing partnership", publisher: "News/Media Alliance", href: P.nma, checked: "2026-11-14" },
			{ title: "ProRata partners with DPCMO", publisher: "DPCMO", href: P.dpcmo, checked: "2026-11-14" },
		],
	},
];
