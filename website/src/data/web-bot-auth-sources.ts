import { sourceChecked } from "../lib/resource-markup";

const CHECKED = "2026-11-16";
const src = sourceChecked(CHECKED);
export const SOURCES = [
	{
		name: "The draft and the standard",
		items: [
			src(
				"HTTP Message Signatures for automated traffic, draft-ietf-webbotauth-httpsig-protocol-01",
				"IETF webbotauth working group",
				"https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.txt",
			),
			src("RFC 9421: HTTP Message Signatures", "IETF", "https://www.rfc-editor.org/rfc/rfc9421"),
			src(
				"Call for adoption of draft-meunier-webbotauth-httpsig-protocol, and the chairs' decision",
				"IETF web-bot-auth mailing list",
				"https://mailarchive.ietf.org/arch/msg/web-bot-auth/IHIsC9v_WDK_fv2SalA4KeMl8GI/",
			),
			src(
				"HTTP Message Signatures for automated traffic, draft-ietf-webbotauth-httpsig-protocol-00",
				"IETF webbotauth working group",
				"https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-00.txt",
			),
		],
	},
	{
		name: "FORA",
		items: [
			src("Authentication", "FORA documentation", "/protocol/authentication/"),
			src("Licensing terms", "FORA documentation", "/protocol/licensing-terms/"),
			src("Signed URL verification", "FORA documentation", "/components/edge-function/signed-url-verification/"),
			src("Identity Service", "FORA documentation", "/components/identity/overview/"),
			src("fora.proto reference: RegisterRequest, RegisterResponse", "FORA documentation", "/reference/proto-fora/"),
			src("Exchange manifest", "FORA documentation", "/protocol/exchange-manifest/"),
			src("Bot detection", "FORA documentation", "/components/edge-function/bot-detection/"),
		],
	},
	{
		name: "Signers",
		items: [
			src(
				"Web Bot Auth (bot verification)",
				"Cloudflare docs",
				"https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/",
			),
			src(
				"Authenticate requests with Web Bot Auth (experimental)",
				"Google for Developers",
				"https://developers.google.com/crawling/docs/crawlers-fetchers/web-bot-auth",
			),
			src("Overview of OpenAI crawlers", "OpenAI", "https://developers.openai.com/api/docs/bots"),
			{
				title: "Does Anthropic crawl data from the web, and how can site owners block the crawler?",
				publisher: "Anthropic",
				where: "Claude help center, article 8896518",
				checked: CHECKED,
			},
			src("Perplexity crawlers", "Perplexity docs", "https://docs.perplexity.ai/docs/resources/perplexity-crawlers"),
			src(
				"ChatGPT Work's Cloud browser allowlisting",
				"OpenAI Help Center",
				"https://help.openai.com/en/articles/11845367-chatgpt-works-cloud-browser-allowlisting",
			),
			src(
				"Automatic request headers",
				"Cloudflare Browser Run docs",
				"https://developers.cloudflare.com/browser-run/reference/automatic-request-headers/",
			),
			src("Bots directory", "Cloudflare Radar", "https://radar.cloudflare.com/bots/directory"),
			src("Exa crawler", "Exa", "https://crawler.exa.ai/"),
			src("Web Bot Auth", "Browserbase docs", "https://docs.browserbase.com/platform/identity/web-bot-auth"),
			src(
				"Web Bot Auth for AgentCore Browser",
				"AWS docs",
				"https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-web-bot-auth.html",
			),
			{
				title: "How do Anthropic-hosted browsers identify themselves?",
				publisher: "Anthropic",
				where: "Claude help center, article 18234133",
				checked: CHECKED,
			},
			src(
				"SAIL, draft-kelley-webbotauth-sail-00",
				"IETF, individual Internet-Draft",
				"https://datatracker.ietf.org/doc/draft-kelley-webbotauth-sail/",
			),
			src("Verified bots", "Cloudflare docs", "https://developers.cloudflare.com/bots/concepts/bot/verified-bots/"),
		],
	},
	{
		name: "Numbers and verifiers",
		items: [
			src(
				"The State of Agentic AI Trust Report, Q3 2026",
				"Arkose Labs",
				"https://www.arkoselabs.com/agentic-ai-trust-report-q3-2026",
			),
			src(
				"AWS WAF Bot Control rule group",
				"AWS docs",
				"https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-bot.html",
			),
			src(
				"Help ensure cloud browser access to your site",
				"OpenAI for developers",
				"https://developers.openai.com/commerce/agent-access",
			),
			src("Bot authentication", "DataDome docs", "https://docs.datadome.co/docs/bot-authentication"),
			src(
				"Bots and agents should identify themselves via Web Bot Auth",
				"Shopify developer changelog",
				"https://shopify.dev/changelog/bots-and-agents-should-identify-themselves-via-web-bot-auth",
			),
		],
	},
	{
		name: "Allow lists and registries",
		items: [
			src(
				"Hosted Key Directories for Web Bot Auth, draft-singh-webbotauth-hosted-directories-00",
				"IETF, individual Internet-Draft",
				"https://datatracker.ietf.org/doc/draft-singh-webbotauth-hosted-directories/",
			),
			src(
				"AI Crawler and Agent access policies",
				"Cloudflare docs",
				"https://developers.cloudflare.com/bots/additional-configurations/block-ai-bots/",
			),
			src(
				"Signature Agent Card and registry, draft-meunier-webbotauth-registry-04",
				"IETF, individual Internet-Draft",
				"https://www.ietf.org/archive/id/draft-meunier-webbotauth-registry-04.txt",
			),
		],
	},
	{
		name: "The debate",
		items: [
			src(
				"WebBotAuth Direction",
				"the working group's chairs, IETF web-bot-auth mailing list",
				"https://mailarchive.ietf.org/arch/msg/web-bot-auth/gxkMGMC75Sm1LO9WPvZbPKYhNAc/",
			),
			src("Minutes, IETF 126 webbotauth session", "IETF", "https://datatracker.ietf.org/doc/minutes-126-webbotauth/"),
			src(
				"Re: Harms",
				"Mark Nottingham, IETF web-bot-auth mailing list",
				"https://mailarchive.ietf.org/arch/msg/web-bot-auth/5wm6ZdVbl-hb48_GE7XCnJaRICE/",
			),
			src(
				"The Free and Open Web Is Under Attack at the IETF",
				"EFF",
				"https://www.eff.org/deeplinks/2026/06/free-and-open-web-under-attack-ietf",
			),
			src(
				"Re: Harms",
				"Mirja Kühlewind, IETF web-bot-auth mailing list",
				"https://mailarchive.ietf.org/arch/msg/web-bot-auth/M7Gpx_Vow1pCJ65vt2MAvPsqtPI/",
			),
			src("Moving past bots vs. humans", "Cloudflare blog", "https://blog.cloudflare.com/past-bots-and-humans/"),
			src(
				"New York becomes first state to ban bots that scrape news sites",
				"Bloomberg Government",
				"https://news.bgov.com/bloomberg-government-news/new-york-becomes-first-state-to-ban-bots-that-scrape-news-sites",
			),
			src(
				"NY State Senate passes stealth crawler bill",
				"News/Media Alliance",
				"https://www.newsmediaalliance.org/ny-state-senate-stealth-crawler-bill-passage/",
			),
			src(
				"EFF joins 18 civil rights organizations calling on Governor Hochul to reject stealth crawler bill",
				"EFF",
				"https://www.eff.org/deeplinks/2026/08/eff-joins-18-civil-rights-organizations-calling-governor-hochul-reject-stealth",
			),
		],
	},
	{
		name: "Identity and authorization",
		items: [src("RFC 6749: The OAuth 2.0 Authorization Framework", "IETF", "https://www.rfc-editor.org/rfc/rfc6749")],
	},
];
