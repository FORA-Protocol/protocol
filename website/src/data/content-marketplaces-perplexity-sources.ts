// Every external source the page links.
export const X = {
	comet: "https://www.perplexity.ai/hub/blog/introducing-comet-plus",
	partners: "https://www.perplexity.ai/hub/blog/announcing-comet-plus-launch-partners",
	program: "https://www.perplexity.ai/hub/blog/introducing-the-perplexity-publishers-program",
	pricing: "https://www.perplexity.ai/hub/pricing",
	crawlers: "https://docs.perplexity.ai/docs/resources/perplexity-crawlers",
	robots: "https://www.perplexity.ai/help-center/en/articles/10354969-how-does-perplexity-follow-robots-txt",
	bullying: "https://www.perplexity.ai/hub/blog/bullying-is-not-innovation",
	keys: "https://www.perplexity.ai/.well-known/http-message-signatures-directory",
	dowJones: "https://www.perplexity.ai/hub/blog/about-the-dow-jones-lawsuit",
	searchApi: "https://www.perplexity.ai/hub/legal/perplexity-api-terms-of-service-search",
	plans:
		"https://www.perplexity.ai/help-center/en/articles/11187416-which-perplexity-subscription-plan-is-right-for-you",
	digiday:
		"https://digiday.com/media/how-perplexity-new-revenue-model-works-according-to-its-head-of-publisher-partnerships/",
	gigazine: "https://gigazine.net/gsc_news/en/20260219-perplexity-drops-ads-hurt-trust-ai",
	hurdles:
		"https://digiday.com/media/media-briefing-here-are-the-hurdles-to-perplexitys-pitch-as-the-publisher-friendly-llm",
	cnn: "https://storage.courtlistener.com/recap/gov.uscourts.nysd.664916/gov.uscourts.nysd.664916.1.0_1.pdf",
	nyt: "https://www.sec.gov/Archives/edgar/data/71691/000007169126000041/nyt-20260930.htm",
	pressGazette:
		"https://pressgazette.co.uk/news/perplexity-launches-ai-subscription-revenue-share-scheme-for-publishers/",
	archive:
		"https://web.archive.org/web/20251204132150/https://www.perplexity.ai/hub/blog/announcing-comet-plus-launch-partners",
	thewrap:
		"https://www.thewrap.com/industry-news/public-policy-legal/cnn-sues-perplexity-ai-stealing-news-chatbot-copyright/",
};

// The SourceList, numbered in order of first citation: an entry's position,
// counted across the groups, is the N in cite(N).
export const SOURCES = [
	{
		name: "Perplexity",
		items: [
			{ title: "Introducing Comet Plus", publisher: "Perplexity", href: X.comet, checked: "2026-11-15" },
			{
				title: "Announcing Comet Plus launch partners",
				publisher: "Perplexity",
				href: X.partners,
				checked: "2026-11-14",
			},
			{
				title: "Introducing the Perplexity Publishers' Program",
				publisher: "Perplexity",
				href: X.program,
				checked: "2026-11-14",
			},
			{ title: "Pricing", publisher: "Perplexity", href: X.pricing, checked: "2026-11-15" },
			{ title: "Perplexity Crawlers", publisher: "Perplexity", href: X.crawlers, checked: "2026-11-15" },
			{
				title: "How does Perplexity follow robots.txt?",
				publisher: "Perplexity",
				href: X.robots,
				checked: "2026-11-15",
			},
			{ title: "Bullying is not innovation", publisher: "Perplexity", href: X.bullying, checked: "2026-11-14" },
			{
				title: "Signing-key directory address (returns HTTP 404)",
				publisher: "Perplexity",
				href: X.keys,
				checked: "2026-11-15",
			},
			{ title: "About the Dow Jones lawsuit", publisher: "Perplexity", href: X.dowJones, checked: "2026-11-14" },
			{
				title: "API Terms of Service - Search Service",
				publisher: "Perplexity",
				href: X.searchApi,
				checked: "2026-11-14",
			},
			{
				title: "Which Perplexity Subscription Plan is right for you?",
				publisher: "Perplexity",
				href: X.plans,
				checked: "2026-11-15",
			},
		],
	},
	{
		name: "Press, filings and others",
		items: [
			{
				title: "How Perplexity's new revenue model works, according to its head of publisher partnerships",
				publisher: "Digiday",
				href: X.digiday,
				checked: "2026-11-14",
			},
			{
				title: "Perplexity will phase out ads introduced in 2024 from the end of 2025",
				publisher: "Gigazine",
				href: X.gigazine,
				checked: "2026-11-14",
			},
			{
				title: "Media Briefing: Here are the hurdles to Perplexity's pitch as the publisher-friendly LLM",
				publisher: "Digiday",
				href: X.hurdles,
				checked: "2026-11-14",
			},
			{
				title: "Cable News Network, Inc. v. Perplexity AI, Inc., complaint",
				publisher: "U.S. District Court for the Southern District of New York",
				href: X.cnn,
				checked: "2026-11-14",
			},
			{
				title: "Form 10-Q for the quarter ended September 30, 2026",
				publisher: "The New York Times Company",
				href: X.nyt,
				checked: "2026-11-14",
			},
			{
				title: "Perplexity launches AI subscription revenue-share scheme for publishers",
				publisher: "Press Gazette",
				href: X.pressGazette,
				checked: "2026-11-14",
			},
			{
				title: "Announcing Comet Plus launch partners, capture of 2025-12-04",
				publisher: "Internet Archive",
				href: X.archive,
				checked: "2026-11-14",
			},
			{
				title:
					"CNN Sues Perplexity for Unlawfully Distributing News Content, AI Company Responds: ‘You Can’t Copyright Facts’",
				publisher: "TheWrap",
				href: X.thewrap,
				checked: "2026-11-14",
			},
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
			{
				title: "Authentication",
				publisher: "FORA documentation",
				href: "/protocol/authentication/",
				checked: "2026-11-15",
			},
		],
	},
];
