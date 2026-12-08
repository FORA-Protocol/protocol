import { link as a, cites as h, sourceChecked } from "../lib/resource-markup";

export const HREF = "/resources/agent-identity/";
export const IMG = "/resources/agent-identity";
export const WBA = "/resources/web-bot-auth/";

/** The hero badge: the topic, linking to the companion page. */
export const BADGE = `Resources · Identity · ${a(WBA, "Web Bot Auth")}`;

export const MASTERCARD =
	"https://developer.mastercard.com/merchant-cloud/documentation/tutorials-and-guides/agentic-commerce-guide/21/";

export const QUESTIONS = [
	[
		"Who is it?",
		h(
			`${a(WBA, "Web Bot Auth")}: a signature checked against a key on the agent's own website. For the big crawlers, IP lists and reverse DNS [1, 2]`,
		),
		h("On each request from an agent that signs. Your CDN or bot vendor can check it [3]"),
	],
	[
		"Whom does it act for?",
		h("A sign-in: Sign in with ChatGPT, World ID, or your own login through OAuth [5, 6, 7]"),
		h("When a reader's assistant opens the reader's account with you [5]"),
	],
	[
		"What may it do?",
		h("An OAuth token and its scopes; on FORA, the license [7, 8, 11]"),
		"When you offer an API or an MCP server, or sell licenses",
	],
	[
		"Who pays?",
		h("Card networks: Visa's Trusted Agent Protocol and Mastercard Agent Pay [15, 16]"),
		h("While an agent browses and when it pays; you or your CDN can check [15, 16]"),
	],
];

export const NEED = [
	{
		title: "You sell pages or licenses to AI companies.",
		text: "Web Bot Auth tells you which website the buyer signs for, and the license says what it may do.",
	},
	{
		title: "Your subscribers' assistants read for them.",
		text: "OAuth, through your own sign-in, so each reader approves what the assistant may do.",
	},
	{
		title: "Agents pay you by card.",
		text: h("Visa's and Mastercard's agent programs, which your CDN can check [16]."),
	},
];

export const CREDENTIALS = [
	[
		"What it tells you",
		"Who it is and what it may do",
		h("What it may do, for whom, and often who it is [8, 17]"),
		h("Which website it signs for [1]"),
	],
	["Who issues it", "You, at sign-up", h("A sign-in server, which can be yours [7]"), h("The agent, itself [1]")],
	[
		"If it's stolen",
		h("The thief is the agent [18]"),
		h("The same, unless the token is bound to a key [20]"),
		h("The thief is the agent until the key is removed and each site's copy expires [1]"),
	],
	[
		"Before the first request",
		"A sign-up",
		h("Registering the app, or an app ID that is a web address, and often a person's approval [7, 21]"),
		h("Nothing by the standard. Some verifiers, Cloudflare among them, ask an agent to register its keys first [1, 3]"),
	],
	[
		"Rotation",
		"Again at every site",
		h("At each sign-in server, or once if the app publishes its keys [21, 22]"),
		h("Once, in the agent's own key directory [1]"),
	],
];

export const MCP_STEPS = [
	{
		text: h("The assistant calls your MCP server without a token. Your server refuses and says where to get one [7]."),
	},
	{
		text: h(
			"The assistant goes to the sign-in server, which can be the one behind your subscriber login, and asks for what it needs, such as reading articles [7].",
		),
	},
	{ text: h("The reader signs in there and approves [7].") },
	{ text: h("The sign-in server gives the assistant a token that works only at your server [7].") },
	{ text: h("The assistant sends the token with every request [7].") },
];

export const OTHER = [
	[
		"User agents and IP lists",
		h("Little: anyone can type a user agent, and cloud IP addresses belong to the platform [1]"),
		"On every request",
		h("Yes, for crawlers that don't sign. Google still tells sites to use them [2]"),
	],
	[
		"Okta Cross App Access, Microsoft Entra Agent ID",
		h("An agent acting for an employee, managed in the company's directory [9, 10]"),
		"A corporate customer's agents using an API you run for it",
		"If you sell data or APIs to companies",
	],
	[
		"Client certificates (mTLS)",
		h("The client holds a certificate [30]"),
		h('Between known partners. A user without one gets "an inscrutable and unskippable error" [30]'),
		"No",
	],
	[
		"Decentralized identifiers (DIDs), did:web",
		h(
			'The controller of an identifier controls it "without requiring permission from any other party" [31]. did:web keeps the keys on a website, as Web Bot Auth does [32]',
		),
		"Identity and credential programs",
		"Not for bot traffic",
	],
	[
		"Verifiable credentials",
		h('Claims an issuer signs about someone, "such as a driver\'s license or an education certificate" [33]'),
		"Credential programs; a registry could vouch for an agent's operator this way",
		"Not for bot traffic",
	],
	[
		"AAuth",
		h("Identity and permission together, on the same kind of signature [34]"),
		h("Individual IETF drafts, not adopted by a working group [34]"),
		"Worth watching",
	],
];

export const FORA_ANSWERS = [
	{
		title: "Who it is.",
		text: h("Every FORA request is signed with Web Bot Auth, with a key the agent's own domain publishes [12]."),
	},
	{
		title: "Whom it acts for.",
		text: h(
			"The buyer is the agent's own account. An agent can label the end customer it buys for, and FORA keeps the label for attribution only [12].",
		),
	},
	{
		title: "What it may do.",
		text: h(
			'The license. The Exchange signs each offer, and the agent signs the offer it accepts, with the same keys as its requests [12]. The terms are those "the parties agree to when the agent accepts the offer" [11].',
		),
	},
	{
		title: "Who pays.",
		text: "The agent's account, billed by the Exchange's operator, which pays you under its own rules.",
	},
];

export const FAQ = [
	{
		q: "How should I treat ChatGPT's agent when it acts for my subscriber?",
		a: h(
			"As two things. Its signature tells you it's ChatGPT's agent [13]. Whether it may read your subscriber's articles takes the subscriber's own sign-in, through your login or Sign in with ChatGPT [5, 7].",
		),
	},
	{
		q: "Is OAuth a rival to Web Bot Auth?",
		a: h(
			'No. OAuth carries permission, and Web Bot Auth carries identity. The Web Bot Auth registry draft even accepts an app\'s OAuth self-description as a valid "Signature Agent Card" [4].',
		),
	},
	{
		q: "Which of these can my CDN check?",
		a: h(
			'Cloudflare and AWS WAF check Web Bot Auth signatures; Akamai, HUMAN and Vercel check those of ChatGPT\'s cloud browser [3, 13, 14]. Mastercard says its registry can be checked "through your edge provider" [16].',
		),
	},
];

// The SourceList, numbered as the copy numbers it. Generated from the page
// copy's source list.
const CHECKED = "2026-11-16";
const src = sourceChecked(CHECKED);
export const SOURCES = [
	{
		name: "Web Bot Auth",
		items: [
			src(
				"HTTP Message Signatures for automated traffic, draft-ietf-webbotauth-httpsig-protocol-01",
				"IETF webbotauth working group",
				"https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.txt",
			),
			src(
				"Authenticate requests with Web Bot Auth (experimental)",
				"Google for Developers",
				"https://developers.google.com/crawling/docs/crawlers-fetchers/web-bot-auth",
			),
			src(
				"Web Bot Auth (bot verification)",
				"Cloudflare docs",
				"https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/",
			),
			src(
				"Signature Agent Card and registry, draft-meunier-webbotauth-registry-04",
				"IETF, individual Internet-Draft",
				"https://www.ietf.org/archive/id/draft-meunier-webbotauth-registry-04.txt",
			),
		],
	},
	{
		name: "Sign-in and permission",
		items: [
			src(
				"Integrate Sign in with ChatGPT",
				"OpenAI for developers",
				"https://developers.openai.com/commerce/guides/integrate-sign-in-with-chatgpt",
			),
			src("Agent Pass quickstart", "World", "https://docs.world.org/agent-pass/quickstart"),
			src(
				"Authorization, revision 2026-07-28",
				"Model Context Protocol",
				"https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization",
			),
			src("RFC 6749: The OAuth 2.0 Authorization Framework", "IETF", "https://www.rfc-editor.org/rfc/rfc6749"),
			src("Cross App Access", "Okta developer docs", "https://developer.okta.com/docs/concepts/xaa/"),
			src(
				"What is Microsoft Entra Agent ID?",
				"Microsoft Learn",
				"https://learn.microsoft.com/en-us/entra/agent-id/what-is-microsoft-entra-agent-id",
			),
		],
	},
	{
		name: "FORA and verifiers",
		items: [
			src("Licensing terms", "FORA documentation", "/protocol/licensing-terms/"),
			src("Authentication", "FORA documentation", "/protocol/authentication/"),
			src(
				"Help ensure cloud browser access to your site",
				"OpenAI for developers",
				"https://developers.openai.com/commerce/agent-access",
			),
			src(
				"AWS WAF Bot Control rule group",
				"AWS docs",
				"https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-bot.html",
			),
		],
	},
	{
		name: "Payments",
		items: [
			src(
				"Trusted Agent Protocol specifications",
				"Visa Developer",
				"https://developer.visa.com/docs/trusted-agent-protocol/trusted-agent-protocol-specifications",
			),
			src(
				"Agentic commerce guide",
				"Mastercard Developers",
				"https://developer.mastercard.com/merchant-cloud/documentation/tutorials-and-guides/agentic-commerce-guide/21/",
			),
		],
	},
	{
		name: "Tokens",
		items: [
			src(
				"RFC 9068: JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens",
				"IETF",
				"https://www.rfc-editor.org/rfc/rfc9068",
			),
			src(
				"RFC 6750: The OAuth 2.0 Authorization Framework: Bearer Token Usage",
				"IETF",
				"https://www.rfc-editor.org/rfc/rfc6750",
			),
			src("RFC 9700: Best Current Practice for OAuth 2.0 Security", "IETF", "https://www.rfc-editor.org/rfc/rfc9700"),
			src(
				"RFC 9449: OAuth 2.0 Demonstrating Proof of Possession (DPoP)",
				"IETF",
				"https://www.rfc-editor.org/rfc/rfc9449",
			),
			src(
				"Client registration, revision 2026-07-28",
				"Model Context Protocol",
				"https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration",
			),
			src(
				"RFC 7523: JWT Profile for OAuth 2.0 Client Authentication and Authorization Grants",
				"IETF",
				"https://www.rfc-editor.org/rfc/rfc7523",
			),
			src("Introduction", "Eclipse Biscuit documentation", "https://doc.biscuitsec.org/getting-started/introduction"),
		],
	},
	{
		name: "People and privacy",
		items: [
			src("ID tokens and identity", "World", "https://docs.world.org/agent-pass/id-tokens-and-identity"),
			src("Use World ID with your agent", "World", "https://docs.world.org/agent-pass/use-world-id-with-your-agent"),
			src(
				"Hosted Key Directories for Web Bot Auth, draft-singh-webbotauth-hosted-directories-00",
				"IETF, individual Internet-Draft",
				"https://datatracker.ietf.org/doc/draft-singh-webbotauth-hosted-directories/",
			),
			src(
				"Anonymous credentials: rate-limiting bots and agents without compromising privacy",
				"Cloudflare blog",
				"https://blog.cloudflare.com/private-rate-limiting/",
			),
			src("Private Access Tokens challenge", "Apple Developer", "https://developer.apple.com/news/?id=huqjyh7k"),
			src(
				"WebBotAuth Direction",
				"the working group's chairs, IETF web-bot-auth mailing list",
				"https://mailarchive.ietf.org/arch/msg/web-bot-auth/gxkMGMC75Sm1LO9WPvZbPKYhNAc/",
			),
		],
	},
	{
		name: "Other schemes",
		items: [
			src(
				"Forget IPs: using cryptography to verify bot and agent traffic",
				"Cloudflare blog",
				"https://blog.cloudflare.com/web-bot-auth/",
			),
			src("Decentralized Identifiers (DIDs) v1.0", "W3C Recommendation", "https://www.w3.org/TR/did-1.0/"),
			src(
				"did:web Method Specification",
				"W3C Credentials Community Group",
				"https://w3c-ccg.github.io/did-method-web/",
			),
			src("Verifiable Credentials Data Model v2.0", "W3C Recommendation", "https://www.w3.org/TR/vc-data-model-2.0/"),
			src(
				"AAuth, draft-hardt-oauth-aauth-protocol",
				"IETF, individual Internet-Draft",
				"https://datatracker.ietf.org/doc/draft-hardt-oauth-aauth-protocol/",
			),
		],
	},
];

export const MORE = [
	{ href: WBA, text: "Web Bot Auth: how an AI agent proves who it is" },
	{ href: "/resources/standards-map/", text: "The standards map" },
	{ href: "/resources/content-marketplaces/", text: "Content marketplaces and FORA" },
];
