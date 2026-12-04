import { link as a, cite } from "../lib/resource-markup";

export const HREF = "/resources/standards-map/";
export const IMG = "/resources/standards-map";

// The standards' own pages, linked from the table's first column.
export const S = {
	robots: "https://www.rfc-editor.org/rfc/rfc9309",
	aipref: "https://datatracker.ietf.org/wg/aipref/about/",
	tdmrep: "https://www.w3.org/community/reports/tdmrep/CG-FINAL-tdmrep-20240510/",
	rsl: "https://rslstandard.org/rsl",
	comp: "https://github.com/IABTechLab/CoMP",
	llms: "https://llmstxt.org/",
	wba: "https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/",
	mcp: "https://modelcontextprotocol.io/specification/2026-07-28",
	c2pa: "https://c2pa.org/",
	x402: "https://www.x402.org/",
	mpp: "https://mpp.dev/",
	spur: "https://github.com/SPUR-Coalition/telemetry",
	socw: "https://m4ow.uk/socw/",
};

export const STANDARDS = [
	{
		name: "robots.txt",
		href: S.robots,
		job: "<b>Declare terms:</b> allow or block, per crawler",
		status: `IETF standard, RFC 9309 (2022). Its rules "are not a form of access authorization" ${cite(1)}`,
		users: `On sites using TollBit, 30% of AI bot scrapes in Q4 2025 ignored it (TollBit's own data) ${cite(2)}`,
	},
	{
		name: "AIPREF",
		href: S.aipref,
		job: "<b>Declare terms:</b> a preference about AI training and AI use",
		status: `IETF working-group draft -08 (September 2026), without group consensus yet; the <code>robots.txt</code> training token is an individual draft ${cite(4, 5)}`,
		users: `Anthropic has recognized the training token since October 30, 2026; Microsoft from February 1, 2027; Google intends to in early 2027; OpenAI "will honor" it ${cite(6, 7, 8, 9)}`,
	},
	{
		name: "TDMRep",
		href: S.tdmrep,
		job: "<b>Declare terms:</b> reserve text-and-data-mining rights",
		status: `W3C Community Group final report (2024), "not a W3C Standard" ${cite(11)}`,
		users: `More than 50 adopters on the group's own list, among them Hachette Livre, Elsevier, Springer Nature, Wiley and Radio France ${cite(12)}`,
	},
	{
		name: "RSL",
		href: S.rsl,
		job: "<b>Declare terms:</b> state license terms and prices; it also specifies a license server (OLP)",
		status: `RSL 1.0, a Recommendation of RSL's Technical Steering Committee, December 2025 ${cite(14, 15)}`,
		users: `More than 3,000 supporters, says ILC; one AI company licensed through ILC, Yahoo Scout ${cite(16)}`,
	},
	{
		name: "IAB Tech Lab CoMP",
		href: S.comp,
		job: "<b>Declare terms:</b> describe content, its price and where its license is, for a marketplace API",
		status: `IAB Tech Lab, final V1, April 2026 ${cite(21)}`,
		users: `FORA carries CoMP: its fields travel whole on each FORA offer ${cite(22)}`,
	},
	{
		name: "llms.txt",
		href: S.llms,
		job: "<b>Help discovery:</b> a curated index for AI readers",
		status: `A proposal by Jeremy Howard, v2 August 2026; no standards body ${cite(31)}`,
		users: `"thousands of sites publish an llms.txt file", by its author's count ${cite(31)}`,
	},
	{
		name: "Web Bot Auth",
		href: S.wba,
		job: "<b>Identify the caller:</b> a signature on each agent request",
		status: `IETF working-group draft, October 2026 ${cite(32)}`,
		users: `ChatGPT Work's cloud browser signs with it ${cite(33)}. Cloudflare verifies, and FORA agents sign, under two different earlier drafts ${cite(23, 34)}`,
	},
	{
		name: "MCP",
		href: S.mcp,
		job: "<b>Connect:</b> how an agent calls a tool or a seller",
		status: `The Agentic AI Foundation, under the Linux Foundation; revision of July 28, 2026 ${cite(35, 36)}`,
		users: `Cashmere, AskNews and Newstex sell content through MCP servers; FORA's Identity Service is one ${cite(22, 37, 38, 39)}`,
	},
	{
		name: "C2PA",
		href: S.c2pa,
		job: "<b>Prove origin:</b> who made this, and has it changed",
		status: `C2PA 2.5 (October 2026), a Linux Foundation project; ISO 22144 at committee draft ${cite(41, 42, 43)}`,
		users: `Steering-committee members include Adobe, BBC, Google, Meta, Microsoft and OpenAI ${cite(44)}`,
	},
	{
		name: "FORA",
		fora: true,
		job: "<b>Declare terms, transact</b> and <b>report:</b> a signed offer per term, the buyer's signed acceptance, a signed link, and the buyer's usage report",
		status: `The open protocol this site describes. Apache-2.0, release v1.2.1, with FORA Server, an open-source implementation ${cite(22, 24)}`,
		users: 'Any company can run its own marketplace on it. See <a href="#about">About FORA</a>',
	},
	{
		name: "x402",
		href: S.x402,
		job: "<b>Settle,</b> which moves money: payment over HTTP 402",
		status: `x402 Foundation, under the Linux Foundation; 40 members by July 2026, Visa, Mastercard and American Express among them ${cite(48)}`,
		users: `In AWS WAF on CloudFront since June 2026; in Cloudflare's Monetization Gateway, a closed beta since September 30, 2026 ${cite(49, 50)}`,
	},
	{
		name: "MPP",
		href: S.mpp,
		job: "<b>Settle,</b> which moves money: payment over HTTP 402, per charge, session or subscription",
		status: `Co-authored by Tempo and Stripe; its core scheme is an individual Internet-Draft ${cite(52, 53)}`,
		users: `Cloudflare's Agents SDK names it as one of its two payment protocols; AWS called MPP support "coming soon" in June 2026 ${cite(49, 54)}`,
	},
	{
		name: "SPUR Content Telemetry",
		href: S.spur,
		job: "<b>Report:</b> what an AI system did with content after the fetch",
		status: `SPUR Coalition, 1.0, September 2026 ${cite(55)}`,
		users: `AskNews says it weights its publisher pool by its events ${cite(56)}`,
	},
];

export const KEY_FACTS = [
	{
		value: "30%",
		text: `of AI bot scrapes ignored robots.txt on sites using TollBit, in Q4 2025, by TollBit's own data ${cite(2)}`,
	},
	{ value: "3,000+", text: `RSL supporters, by ILC's count ${cite(16)}` },
	{ value: "4", text: `AI companies committed to honor AIPREF's training refusal ${cite(6, 7, 8, 9)}` },
	{ value: "1", text: `AI company paying under an RSL-based license: Yahoo Scout ${cite(16)}` },
];

export const STANDING = [
	{
		title: "Blocking is a request, and a growing share of AI bot scrapes ignore it.",
		text: `On sites using TollBit, the share that bypassed robots.txt rose from 3.3% in Q4 2024 to 12.9% in Q1 2025, then to 30% ${cite(2, 10)}. AIPREF says so of itself: a receiver "has a choice whether to follow those preferences" ${cite(4)}.`,
	},
	{
		title: "Declaring has thousands of supporters, four committed AI companies and one buyer.",
		text: `The four commitments promise to honor a refusal, and carry no payment. Yahoo Scout pays under ILC's blanket license, announced on November 12, 2026 ${cite(16)}. No AI company is known to pay under a publisher's own RSL terms.`,
	},
	{
		title: "Transacting and settling are available in a few places.",
		text: `FORA transacts on every Exchange that runs it. x402 settles in AWS WAF and Cloudflare's closed beta, MPP in Cloudflare's Agents SDK. Supertab sells an RSL license server, and no AI company is named as buying through it ${cite(25, 49, 50, 54, 57)}.`,
	},
];

export const TODO = [
	{
		title: "Write down what training, grounding and display are each worth to you.",
		text: "Grounding means an AI answer uses your page as its source. None of these standards can tell you that.",
	},
	{
		title: "Generate your rules.",
		text: `The ${a("/resources/ai-crawlers/#generator", "AI rules generator")} writes robots.txt groups for AI crawlers, AIPREF's training refusal, the line that attaches the search-only contract, and TDMRep's header and tag.`,
	},
	{
		title: "Adopt the search-only contract, with your legal team.",
		text: `Set your fee in your site's terms and point robots.txt at the contract: ${a("/getting-started/search-only-contract/", "the steps")}.`,
	},
	{
		title: "Publish RSL if you have license terms to state.",
		text: `Behind FORA's edge function, keep it at <code>/rsl.txt</code>, which the edge passes through to every client ${cite(27)}.`,
	},
	{
		title: "See what an agent would be offered.",
		text: `Paste one of your pages on ${a("/publishers/", "For Publishers")}. No account needed.`,
	},
];

export const LEGAL = [
	{
		title: "Formed by conduct.",
		text: `Under the contract, "agreement is formed through conduct, simply by accessing" the site ${cite(63)}.`,
	},
	{
		title: "Law.",
		text: `Under the law of England and Wales, the fee is "a contractual debt which becomes immediately due" ${cite(63)}. Whether it holds where you publish is a question for your lawyer.`,
	},
];

export const DIFFER = [
	{
		title: "A price and a credit together.",
		text: `In RSL, a license asks for money or for credit, not both. Its schema (RSL 1.0, Appendix A) allows one payment element with one type, and <code>attribution</code> is one of the types ${cite(14)}. CoMP keeps citation in a field of its own, beside the price ${cite(20)}. A FORA term can charge per access and require credit ${cite(28)}.`,
	},
	{
		title: "Caps.",
		text: `FORA states a cap as a metric, a limit and a window: ten seats a month, say. The buyer agrees to it; the Exchange doesn't meter it ${cite(28)}. RSL's schema has no cap element (Appendix A) ${cite(14)}. CoMP has a yes-or-no field that says a crawl limit exists ${cite(20)}.`,
	},
	{
		title: "A menu for one asset.",
		text: `A FORA resource carries up to 32 terms, and each one a buyer may see is its own signed offer ${cite(28)}. RSL allows several licenses for the same content, but tells processors to "evaluate all applicable licensing terms together" ${cite(14)}. A CoMP response carries one package with one price ${cite(20)}.`,
	},
	{
		title: "Saying what you want first.",
		text: `CoMP lets an AI system state its intended use ${cite(20)}. FORA lets a buyer state the uses, places and kind of user it accepts, and an Exchange may return only the offers that fit ${cite(28)}.`,
	},
];

export const EXPLORER = [
	{ title: "Price and credit.", text: 'Pick "AI answers, pay per crawl": RSL loses the credit, CoMP keeps it.' },
	{ title: "Caps and reports.", text: 'Pick "Annual AI access deal": the cap is in neither file.' },
	{
		title: "A shared license.",
		text: 'Pick "Collective blanket license": neither RSL nor CoMP can pin the document\'s version.',
	},
];

export const ENGINEERS = [
	{
		title: "Pairs that compose.",
		text: `RSL adds a <code>License:</code> line to robots.txt; AIPREF's training token is a robots.txt group ${cite(5, 14)}. x402's "exact" flows "map directly onto MPP's charge intent", and MPP can charge for MCP tool calls ${cite(52)}. MCP defines no price or license: each seller adds its own ${cite(35)}.`,
	},
];

export const FAQ = [
	{
		q: "Do I have to choose between RSL and FORA?",
		a: "No. FORA doesn't replace RSL or CoMP. RSL publishes your terms in a file anyone can read. FORA sells under the terms you set in the publisher console, one signed offer at a time.",
	},
	{
		q: "Is TDMRep enough to reserve AI training in the EU?",
		a: `TDMRep is a machine-readable form of the reservation the EU's copyright directive recognizes. In the TDMRep report's summary of Article 4, mining is allowed unless "expressly reserved by their rightsholders in an appropriate manner, such as machine-readable means" ${cite(11)}. Whether yours meets the test is a question for your lawyer.`,
	},
	{
		q: "What isn't on the map?",
		a: `IPTC's photo metadata has a data-mining property inside the image file ${cite(60)}. ODRL is the policy language TDMRep uses ${cite(11, 61)}. The European Commission's consultation lists Liccium's TDM·AI among opt-out protocols. The Commission hasn't published its list of generally agreed ones ${cite(62)}.`,
	},
];

// The SourceList, numbered in order of first citation: an entry's position,
// counted across the groups, is the N in cite(N).
