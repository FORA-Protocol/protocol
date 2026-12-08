import { S } from "./standards-map";
export const SOURCES = [
	{
		name: "robots.txt and AIPREF",
		items: [
			{ title: "RFC 9309: Robots Exclusion Protocol", publisher: "IETF", href: S.robots, checked: "2026-11-14" },
			{
				title: "State of the Bots, Q3–Q4 2025",
				publisher: "TollBit",
				href: "https://tollbit.com/state-of-the-bots/q3-q4-2025/",
				checked: "2026-11-14",
			},
			{ title: "AI Preferences (aipref) working group", publisher: "IETF", href: S.aipref, checked: "2026-11-15" },
			{
				title: "A Vocabulary For Expressing AI Usage Preferences, draft -08",
				publisher: "IETF AIPREF working group",
				href: "https://datatracker.ietf.org/doc/draft-ietf-aipref-vocab/",
				checked: "2026-11-15",
			},
			{
				title: "Machine-Readable Training Preference Signal",
				publisher: "IETF, individual Internet-Draft",
				href: "https://datatracker.ietf.org/doc/draft-kelley-aipref-training-preference-signal/",
				checked: "2026-11-15",
			},
			{
				title: "robots.txt controls",
				publisher: "Anthropic",
				where: "Anthropic help center, article 8896518 (no link)",
				checked: "2026-11-15",
			},
			{
				title: "Your content, your choice: clearer preferences for training and grounding",
				publisher: "Microsoft, Bing blog",
				href: "https://blogs.bing.com/search/2026/10/your-content-your-choice-clearer-preferences-for-training-and-grounding/",
				checked: "2026-11-15",
			},
			{
				title: "Google's common crawlers",
				publisher: "Google for Developers",
				href: "https://developers.google.com/crawling/docs/crawlers-fetchers/google-common-crawlers",
				checked: "2026-11-15",
			},
			{
				title: "Helping websites express AI training preferences",
				publisher: "OpenAI",
				href: "https://openai.com/index/helping-websites-express-ai-training-preferences/",
				checked: "2026-11-14",
			},
			{
				title: "State of the Bots, Q1 2025",
				publisher: "TollBit",
				href: "https://tollbit.com/state-of-the-bots/q1-2025/",
				checked: "2026-11-14",
			},
		],
	},
	{
		name: "TDMRep",
		items: [
			{
				title: "TDM Reservation Protocol (TDMRep), Final Community Group Report",
				publisher: "W3C TDMRep Community Group",
				href: S.tdmrep,
				checked: "2026-11-14",
			},
			{
				title: "TDMRep adopters",
				publisher: "W3C TDMRep Community Group, on GitHub",
				href: "https://github.com/w3c/tdm-reservation-protocol/blob/main/docs/adopters.md",
				checked: "2026-11-14",
			},
			{
				title: "Text and Data Mining Reservation Protocol Community Group",
				publisher: "W3C",
				href: "https://www.w3.org/community/tdmrep/",
				checked: "2026-11-14",
			},
		],
	},
	{
		name: "RSL and ILC",
		items: [
			{
				title: "Really Simple Licensing (RSL) 1.0 specification",
				publisher: "RSL Technical Steering Committee",
				href: S.rsl,
				checked: "2026-11-14",
			},
			{
				title: "RSL AI Licensing 1.0 now an official industry standard",
				publisher: "RSL, press release",
				href: "https://rslstandard.org/press/rsl-1-specification-2025",
				checked: "2026-11-14",
			},
			{
				title: "The Internet Licensing Collective launches with Yahoo Scout as first commercial partner",
				publisher: "Internet Licensing Collective, press release",
				href: "https://internetcollective.org/press/ilc-launch-2026",
				checked: "2026-11-14",
			},
			{ title: "RSL quickstart", publisher: "RSL", href: "https://rslstandard.org/", checked: "2026-11-14" },
			{
				title: "The ILC Platform",
				publisher: "Internet Licensing Collective",
				href: "https://internetcollective.org/platform",
				checked: "2026-11-13",
			},
			{
				title: "ILC's RSL file",
				publisher: "Internet Licensing Collective",
				href: "https://internetcollective.org/rsl.xml",
				checked: "2026-11-13",
			},
		],
	},
	{
		name: "CoMP",
		items: [
			{
				title: "CoMP 1.0: Content Metadata Marketplace Supply Specification",
				publisher: "IAB Tech Lab, on GitHub",
				href: S.comp,
				checked: "2026-11-14",
			},
			{
				title: "CoMP: Content Monetization Protocols initiative",
				publisher: "IAB Tech Lab",
				href: "https://iabtechlab.com/standards/comp-content-monetization-protocols-initiative/",
				checked: "2026-11-14",
			},
		],
	},
	{
		name: "FORA",
		items: [
			{
				title: "What Is FORA?",
				publisher: "FORA documentation",
				href: "/getting-started/what-is-fora/",
				checked: "2026-11-15",
			},
			{
				title: "Authentication",
				publisher: "FORA documentation",
				href: "/protocol/authentication/",
				checked: "2026-11-15",
			},
			{
				title: "FORA protocol repository",
				publisher: "FORA-Protocol on GitHub",
				href: "https://github.com/FORA-Protocol/protocol",
				checked: "2026-11-15",
			},
			{ title: "Broker", publisher: "FORA documentation", href: "/components/broker/overview/", checked: "2026-11-15" },
			{
				title: "Search-Only Contract",
				publisher: "FORA documentation",
				href: "/getting-started/search-only-contract/",
				checked: "2026-11-15",
			},
			{
				title: "FORA Server",
				publisher: "FORA-Protocol on GitHub",
				href: "https://github.com/FORA-Protocol/reference-implementation/tree/v1.1.0",
				checked: "2026-11-15",
			},
			{
				title: "Licensing Terms",
				publisher: "FORA documentation",
				href: "/protocol/licensing-terms/",
				checked: "2026-11-15",
			},
			{
				title: "The licensing core explorer",
				publisher: "FORA",
				href: "/protocol/#licensing-core",
				checked: "2026-11-15",
			},
			{
				title: "Publisher Onboarding",
				publisher: "FORA documentation",
				href: "/getting-started/publisher-onboarding/",
				checked: "2026-11-15",
			},
		],
	},
	{
		name: "llms.txt",
		items: [
			{ title: "The /llms.txt file", publisher: "Jeremy Howard, llmstxt.org", href: S.llms, checked: "2026-11-14" },
		],
	},
	{
		name: "Web Bot Auth",
		items: [
			{
				title: "HTTP Message Signatures for automated traffic (draft-ietf-webbotauth-httpsig-protocol)",
				publisher: "IETF webbotauth working group",
				href: S.wba,
				checked: "2026-11-14",
			},
			{
				title: "ChatGPT Work's cloud browser allowlisting",
				publisher: "OpenAI Help Center",
				href: "https://help.openai.com/en/articles/11845367",
				checked: "2026-11-14",
			},
			{
				title: "Web Bot Auth",
				publisher: "Cloudflare docs",
				href: "https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/",
				checked: "2026-11-14",
			},
		],
	},
	{
		name: "MCP",
		items: [
			{
				title: "Model Context Protocol specification, revision 2026-07-28",
				publisher: "Model Context Protocol",
				href: S.mcp,
				checked: "2026-11-15",
			},
			{
				title: "MCP joins the Agentic AI Foundation",
				publisher: "Model Context Protocol blog",
				href: "https://blog.modelcontextprotocol.io/posts/2025-12-09-mcp-joins-agentic-ai-foundation/",
				checked: "2026-11-15",
			},
			{
				title: "MCP server documentation",
				publisher: "Cashmere",
				href: "https://cashmere.io/docs/mcp",
				checked: "2026-11-14",
			},
			{
				title: "MCP server",
				publisher: "AskNews docs",
				href: "https://docs.asknews.app/en/mcp",
				checked: "2026-11-15",
			},
			{ title: "Newstex MCP Server", publisher: "Newstex", href: "https://mcp.newstex.com/", checked: "2026-11-15" },
		],
	},
	{
		name: "C2PA",
		items: [
			{
				title: "C2PA: Coalition for Content Provenance and Authenticity",
				publisher: "C2PA",
				href: S.c2pa,
				checked: "2026-11-14",
			},
			{
				title: "C2PA Technical Specification 2.5",
				publisher: "C2PA",
				href: "https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html",
				checked: "2026-11-14",
			},
			{ title: "About C2PA", publisher: "C2PA", href: "https://c2pa.org/about/", checked: "2026-11-14" },
			{
				title: "ISO/CD 22144, Authenticity of information: Content credentials",
				publisher: "ISO",
				href: "https://www.iso.org/standard/90726.html",
				checked: "2026-11-14",
			},
			{ title: "Membership", publisher: "C2PA", href: "https://c2pa.org/membership/", checked: "2026-11-14" },
			{
				title: "C2PA founding press release",
				publisher: "C2PA",
				href: "https://c2pa.org/c2pa-founding-press-release/",
				checked: "2026-11-14",
			},
			{
				title: "Training and Data Mining Assertion 1.1",
				publisher: "Creator Assertions Working Group",
				href: "https://cawg.io/training-and-data-mining/1.1/",
				checked: "2026-11-14",
			},
		],
	},
	{
		name: "Payments: x402 and MPP",
		items: [
			{ title: "x402", publisher: "x402 Foundation", href: S.x402, checked: "2026-11-14" },
			{
				title: "Linux Foundation announces operational launch of x402 Foundation",
				publisher: "x402 Foundation",
				href: "https://x402.org/linux-foundation-announces-operational-launch-of-x402-foundation-to-standardize-internet-native-payments-for-ai-agents-and-applications/",
				checked: "2026-11-14",
			},
			{
				title: "AWS WAF announces AI traffic monetization",
				publisher: "AWS, What's New",
				href: "https://aws.amazon.com/about-aws/whats-new/2026/06/aws-waf-ai-traffic-monetization/",
				checked: "2026-11-14",
			},
			{
				title: "Monetization Gateway beta: charge AI agents for consumption with HTTP 402",
				publisher: "Cloudflare blog",
				href: "https://blog.cloudflare.com/monetization-gateway-beta/",
				checked: "2026-11-14",
			},
			{ title: "Machine Payments Protocol", publisher: "MPP", href: S.mpp, checked: "2026-11-15" },
			{ title: "Frequently asked questions", publisher: "MPP", href: "https://mpp.dev/faq", checked: "2026-11-15" },
			{
				title: 'The "Payment" HTTP Authentication Scheme',
				publisher: "IETF, individual Internet-Draft",
				href: "https://datatracker.ietf.org/doc/draft-httpauth-payment/",
				checked: "2026-11-15",
			},
			{
				title: "Agentic Payments, Agents SDK",
				publisher: "Cloudflare docs",
				href: "https://developers.cloudflare.com/agents/tools/payments/",
				checked: "2026-11-14",
			},
		],
	},
	{
		name: "SPUR Content Telemetry",
		items: [
			{
				title: "SPUR Content Telemetry 1.0",
				publisher: "SPUR Coalition, on GitHub",
				href: S.spur,
				checked: "2026-11-14",
			},
			{
				title: "From Retrieval to Citation: How AskNews Makes Publisher Usage Traceable",
				publisher: "AskNews blog",
				href: "https://asknews.app/en/blog-articles/spur-telemetry-publisher-usage-and-revenue",
				checked: "2026-11-14",
			},
		],
	},
	{
		name: "Others mentioned",
		items: [
			{ title: "Supertab Connect", publisher: "Supertab", href: "https://www.supertab.co/", checked: "2026-11-13" },
			{
				title: "Daily Kos's RSL file",
				publisher: "Daily Kos",
				href: "https://www.dailykos.com/license.xml",
				checked: "2026-11-13",
			},
			{
				title: "Tokens",
				publisher: "TollBit docs",
				href: "https://docs.tollbit.com/docs/tokens",
				checked: "2026-11-14",
			},
			{
				title: "IPTC Photo Metadata Standard",
				publisher: "IPTC",
				href: "https://iptc.org/std/photometadata/specification/IPTC-PhotoMetadata",
				checked: "2026-11-15",
			},
			{
				title: "ODRL Information Model 2.2",
				publisher: "W3C",
				href: "https://www.w3.org/TR/odrl-model/",
				checked: "2026-11-15",
			},
			{
				title: "Stakeholder consultation on AI and copyright compliance",
				publisher: "European Commission",
				href: "https://digital-strategy.ec.europa.eu/en/faqs/stakeholder-consultation-ai-and-copyright-compliance",
				checked: "2026-11-15",
			},
		],
	},
	{
		name: "Contracts: the search-only contract",
		items: [
			{
				title: "Search Only Terms Contract",
				publisher: "Movement for an Open Web",
				href: S.socw,
				checked: "2026-11-14",
			},
		],
	},
];
