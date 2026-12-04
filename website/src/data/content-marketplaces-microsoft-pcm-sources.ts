import { fora } from "./content-marketplaces-shared";
// Every external source the page links.
export const M = {
	launch:
		"https://about.ads.microsoft.com/en/blog/post/february-2026/building-toward-a-sustainable-content-economy-for-the-agentic-web",
	product: "https://preview-about.ads.microsoft.com/en/solutions/technology/publisher-content-marketplace",
	bing: "https://blogs.bing.com/search/2026/10/your-content-your-choice-clearer-preferences-for-training-and-grounding/",
	kolar: "https://digiday.com/media/qa-nikhil-kolar-vp-microsoft-ai-scales-its-click-to-sign-ai-content-marketplace/",
	yahoo: "https://www.yahooinc.com/press/introducing-yahoo-scout-a-new-ai-answer-engine",
	sej: "https://www.searchenginejournal.com/googles-ai-payment-pilot-vs-cloudflare-and-microsoft-models/589636/",
	gannett:
		"https://www.editorandpublisher.com/stories/gannett-announces-third-quarter-2025-results-new-ai-licensing-deal-with-microsoft-and-updated,258540",
	iac: "https://ir.iac.com/static-files/e2666073-0141-41f8-a45d-77ea800a65be",
	ap: "https://digiday.com/media/media-briefing-associated-press-deal-cements-microsofts-quiet-rise-in-ai-licensing",
	bi: "https://talkingbiznews.com/media-news/business-insider-joining-microsoft-content-marketplace/",
	verge: "https://www.theverge.com/news/873296/microsoft-publisher-content-marketplace-ai-licensing",
};
// FORA's docs, as the copy links them.
export const D = {
	onboarding: "/getting-started/publisher-onboarding/",
	afterSetup: "/getting-started/publisher-onboarding/#after-setup",
	serveFile: "/getting-started/publisher-onboarding/#serve-your-discovery-file",
	deployment: "/components/edge-function/deployment/",
	providersDocs: "/components/edge-function/deployment/#the-providers-own-documents",
	botDetection: "/components/edge-function/bot-detection/",
	keepBotProtection: "/components/edge-function/bot-detection/#keeping-cdn-bot-protection-on",
	whatIsFora: "/getting-started/what-is-fora/",
	howItWorks: "/getting-started/what-is-fora/#how-it-works",
	edgeOverview: "/components/edge-function/overview/",
	terms: "/protocol/licensing-terms/",
	metering: "/protocol/licensing-terms/#metering-modes",
	revenueShare: "/protocol/licensing-terms/#revenue-share-arrangements",
	broker: "/components/broker/overview/",
	auth: "/protocol/authentication/",
};

// The SourceList, numbered as the copy numbers it: an entry's position,
// counted across the groups, is the N in cite(N).
export const SOURCES = [
	{
		name: "Microsoft",
		items: [
			{
				title: "Building toward a sustainable content economy for the agentic web",
				publisher: "Microsoft Advertising",
				href: M.launch,
				checked: "2026-11-14",
			},
			{
				title: "Publisher Content Marketplace",
				publisher: "Microsoft Advertising, served on Microsoft's preview host (preview-about.ads.microsoft.com)",
				href: M.product,
				checked: "2026-11-15",
			},
			{
				title: "Your content, your choice: clearer preferences for training and grounding",
				publisher: "Bing",
				href: M.bing,
				checked: "2026-11-14",
			},
		],
	},
	{
		name: "FORA",
		items: [
			fora("Publisher onboarding", D.onboarding),
			fora("Deployment", D.deployment),
			fora("Bot detection", D.botDetection),
			fora("What is FORA?", D.whatIsFora),
			fora("Edge function overview", D.edgeOverview),
			fora("Licensing terms", D.terms),
			fora("Broker", D.broker),
			fora("Authentication", D.auth),
		],
	},
	{
		name: "Press, filings and others",
		items: [
			{ title: "Q&A: Nikhil Kolar, vp Microsoft AI", publisher: "Digiday", href: M.kolar, checked: "2026-11-14" },
			{ title: "Introducing Yahoo Scout", publisher: "Yahoo", href: M.yahoo, checked: "2026-11-14" },
			{
				title: "Google's AI payment pilot vs. Cloudflare and Microsoft models",
				publisher: "Search Engine Journal",
				href: M.sej,
				checked: "2026-11-14",
			},
			{
				title: "Gannett announces third quarter 2025 results",
				publisher: "Editor and Publisher",
				href: M.gannett,
				checked: "2026-11-14",
			},
			{ title: "Third quarter 2025 results", publisher: "IAC", href: M.iac, checked: "2026-11-14" },
			{
				title: "Associated Press deal cements Microsoft's quiet rise in AI licensing",
				publisher: "Digiday",
				href: M.ap,
				checked: "2026-11-14",
			},
			{
				title: "Business Insider joining Microsoft content marketplace",
				publisher: "Talking Biz News",
				href: M.bi,
				checked: "2026-11-14",
			},
			{
				title: "Microsoft's Publisher Content Marketplace",
				publisher: "The Verge",
				href: M.verge,
				checked: "2026-11-14",
			},
		],
	},
];
