import { cite, statusTag } from "../lib/resource-markup";
import { a } from "./content-marketplaces-shared";

export const MAP = [
	{
		name: "1. Bot paywalls at your CDN",
		rows: [
			{
				player: "TollBit",
				cells: [
					`A license to one page: summary, full display or custom; no training ${cite(26, 27)}`,
					`Few buyers named, none confirmed as paying ${cite(28, 29)}. TNL Mediagene reports "initial revenue from AI buyers"; TollBit's CEO says nearly 20% of nearly 7,000 sites have earned (April 2026, unaudited) ${cite(25, 30)}`,
					`The buyer pays a fee on top of your rate; its size isn't published ${cite(27)}. Shows bot traffic ${cite(31)}`,
					"You",
					`Per page, rate set per 1,000 ${cite(27)}`,
					`DNS records, a CDN rule and firewall allow rules; all your logs shared; the bot list kept by hand ${cite(32, 33)}`,
					`Runs beside FORA's edge in a CDN rule order you write ${cite(32)}. Its rates shown to FORA agents: ${statusTag("design")}`,
				],
			},
			{
				player: "Cloudflare",
				cells: [
					`Pay Per Crawl ${statusTag("closed-beta")}: each successful crawl ${cite(34)}. Pay Per Use ${statusTag("beta")}: a use the buyer defines ${cite(35)}`,
					`Pay Per Use: Ceramic.ai and You.com in pilots ${cite(35, 36)}. No Pay Per Crawl buyer named; no amounts published`,
					`Fee not published. Shows bot traffic ${cite(37)}`,
					`Pay Per Crawl: you ${cite(38)}. Pay Per Use: the buyer ${cite(35)}`,
					"Per crawl; per reported use",
					`Cloudflare's nameservers or Cloudflare-managed DNS ${cite(39)}, beta admission ${cite(34)}, security rules reconciled ${cite(40)}, a new Stripe Connect account ${cite(41)}`,
					`FORA's edge runs as a Worker after Cloudflare's rules ${cite(1, 3)}`,
				],
			},
			{
				player: "AWS WAF",
				cells: [
					`Access to requests a rule matches; no license ${cite(42)}`,
					"No buyer or publisher named",
					`To a USDC wallet or a Stripe account; AWS lists each settlement ${cite(43)}`,
					"You",
					`Per request, in USDC ${cite(43)}`,
					`CloudFront, firewall rules per price, a wallet or Stripe account, your own log pipeline ${cite(43, 44)}`,
					`FORA's edge runs on CloudFront after AWS WAF ${cite(1, 3)}`,
				],
			},
			{
				player: "Fastly, Akamai",
				cells: [
					`Bot detection; the sale goes to TollBit, Skyfire or Supertab ${cite(45)}`,
					`Through partners. Akamai reports 2.5 million Skyfire transactions by one unnamed data provider ${cite(46)}`,
					"The partner's",
					"The partner",
					"The partner's",
					"Bot management plus the partner's rule",
					`FORA's edge runs on Fastly, not on Akamai ${cite(1, 2)}`,
				],
			},
			{
				player: "MonetizationOS",
				cells: [
					`Access plans for readers and bots ${cite(47)}`,
					"No public case of a bot paying",
					"—",
					"You",
					"A plan or meter",
					"A proxy on your CDN",
					"Runs in series with FORA's edge",
				],
			},
		],
	},
	{
		name: "2. Agent-payment rails",
		rows: [
			{
				player: "Skyfire (KYAPay)",
				cells: [
					`Signed identity and payment passes, charged after delivery ${cite(59, 60)}`,
					`No AI company named. 81 services listed, one news site at $0.01 a use ${cite(61)}`,
					`Settles in up to about 51 hours ${cite(60)}`,
					"The seller",
					"The seller's price per service",
					"Register a seller service; check and charge passes",
					"Could fund an agent's account at a FORA Exchange; FORA ships no adapter",
				],
			},
			{
				player: "x402, MPP",
				cells: [
					`Payment for one request ${cite(62, 63)}`,
					"No AI company named as a buyer of publisher content",
					"Settles per request",
					"The seller",
					"Per request",
					"A payment handler or gateway at your edge",
					"Could carry the payment for a FORA sale; FORA ships no adapter",
				],
			},
			{
				player: "Supertab Connect",
				cells: [
					"RSL licenses through a license server",
					"No licensee named",
					"—",
					"You",
					"Per crawl, call, document, text token and more",
					`A CDN SDK or WordPress plugin, and a <code>License:</code> line ${cite(64)}`,
					"Its RSL file can sit beside FORA's terms",
				],
			},
		],
	},
	{
		name: "3. Retrieval marketplaces",
		rows: [
			{
				player: "Dappier",
				cells: [
					`Search over your corpus as a "data model" ${cite(65)}`,
					"Agents prepay credit through ZeroClick. No AI company named",
					"—",
					"You",
					`Per query, $0.003 to $0.02 ${cite(65)}`,
					"An RSS feed or a script tag",
					"Runs beside FORA, from its own copy of your content",
				],
			},
			{
				player: "Cashmere",
				cells: [
					"Search results over your catalog, which it hosts",
					`Perplexity, named by Cashmere and press ${cite(66, 67)}. No payment confirmed by a buyer or publisher`,
					"—",
					`You, per collection ${cite(68)}`,
					"Per million text tokens",
					"Upload titles by API, S3 or SFTP",
					"Runs beside FORA, from its own copy of your content",
				],
			},
			{
				player: "Valyu",
				cells: [
					"Cited passages from your archive",
					"Buyers prepay",
					`Payouts promised "monthly above a threshold"; none shown ${cite(69)}`,
					`Valyu: Wiley's health and life sciences journals at $12 per 1,000 results ${cite(70)}`,
					"Per result",
					"Hand over files",
					"Runs beside FORA, from its own copy of your archive",
				],
			},
			{
				player: "AskNews",
				cells: [
					'Search over "synthetic" versions of your articles',
					"Buyers on published plans. No publisher confirms a payout",
					`Said in 2025 that 50% of its revenue goes to publishers ${cite(71)}`,
					"AskNews",
					"Credits and text tokens",
					"It crawls you or reads your feed; its crawler's user agent and IP ranges aren't published",
					"Runs beside FORA, from its own copy of your content",
				],
			},
			{
				player: "Snowflake (CKE)",
				cells: [
					"A search service over your text, inside Snowflake",
					`Buyers pay through Snowflake, or on terms struck with you directly. "six-figure deals" with financial institutions (Snowflake, via Digiday) ${cite(72)}`,
					`By subscription; no usage-based billing ${cite(73)}`,
					"You",
					"Subscription",
					"Build the service in a Snowflake account",
					"Runs beside FORA: CKE sells inside Snowflake, FORA at your site",
				],
			},
			{
				player: "Dow Jones Factiva",
				cells: [
					`Your articles, relicensed to companies for AI use ${cite(74)}`,
					`"~20 GenAI deals" with companies, none named (Dow Jones) ${cite(75)}`,
					"Royalties to publishers by agreement",
					"Dow Jones",
					"A subscription per project, metered in text tokens",
					"Sign an agreement",
					"Runs beside FORA, from its own copy of your articles",
				],
			},
			{
				player: "Newstex, xpay",
				cells: [
					`Newstex: "one full licensed story body" per call ${cite(76)}. xpay: search over your feed ${cite(77)}`,
					`Newstex's story route: 3 calls by 1 payer in 30 days, by x402 Bazaar's count ${cite(76)}. xpay names no buyer`,
					`xpay keeps 5% ${cite(77)}`,
					"Newstex; at xpay, you",
					`Per call: Newstex $0.01 a search, $0.10 a story; xpay $0.01 to $1.00 a query ${cite(76, 77)}`,
					`xpay: paste an RSS feed. "Your site, CDN, and DNS stay completely untouched", so nothing is enforced at your site ${cite(77)}`,
					"Runs beside FORA, from its own copy of your feed",
				],
			},
		],
	},
	{
		name: "4. Answer engines that pay a share",
		rows: [
			{
				player: "ProRata, Gist",
				cells: [
					"Use of your content in Gist answers",
					`ProRata itself; no payout published. Its Gist Ads network ended 2026-09-01; Gist Answers still runs ${cite(79)}`,
					`Monthly above $1,000, with monthly statements per article and an audit right ${cite(80)}`,
					"ProRata",
					`A share of 50% of net revenue, split per answer by attribution ${cite(80)}`,
					`A script tag or WordPress plugin; your feed open to its crawler, whose user agent and IP ranges aren't published ${cite(81)}`,
					`Runs beside FORA on one site; its MSA is non-exclusive ${cite(80)}`,
				],
			},
			{
				player: "Perplexity",
				cells: [
					"Use in Perplexity's products",
					`Perplexity itself. Of Comet Plus, its head of publisher partnerships said "Real cash payments starting immediately" (Digiday, 2025) ${cite(82)}. Comet Plus is on none of Perplexity's pricing pages`,
					"—",
					"Perplexity",
					`Comet Plus: a subscription pool by visits, citations and agent actions ${cite(83)}`,
					`A contract; its two crawlers allowed by user agent and published IP ranges. Nothing metered at your site ${cite(84)}`,
					`Runs beside FORA on one site; you choose what each of its crawlers gets at FORA's edge ${cite(3)}`,
				],
			},
			{
				player: "Index by Parallel",
				cells: [
					"Use in Parallel's agents' work",
					`Its home page marks monetization "Coming Soon" ${cite(85)}`,
					"Terms private",
					"Parallel",
					"Each source's estimated contribution to the answer",
					"A partnership agreement",
					`FORA's edge refuses its crawler on licensed paths unless you allow it ${cite(3)}`,
				],
			},
		],
	},
	{
		name: "5. AI companies buying directly",
		rows: [
			{
				player: "Google",
				cells: [
					`News AI pilot: "enhanced content" for AI features ${cite(9)}. AI contribution pilot: content that "contributes significantly" to an AI answer ${cite(11)}. In the EU, previews (ENP) ${cite(12)}`,
					`Google itself: "more than 400 publications" in the News AI pilot (Google); about 100 publishers in the contribution pilot (The Information, via TNW) ${cite(9, 13)}`,
					`Contribution pilot: Google decides the amount and shows one monthly number in Search Console ${cite(11)}`,
					"Google",
					"Not public",
					`A verified Search Console property, the program terms, payment details; Googlebot kept unblocked and unmetered ${cite(12)}`,
					`FORA's edge passes Googlebot free; Google's AI uses stay under Google's own controls ${cite(3)}`,
				],
			},
			{
				player: "Microsoft PCM",
				cells: [
					"Grounding and display in Copilot and partners' products",
					`Copilot; Microsoft is "beginning to onboard" Yahoo. No payment confirmed by a primary source ${cite(14)}`,
					"Pricing, unit and fee not public",
					"Not public; pilot contracts negotiated one by one",
					"Not public",
					"A contract; nothing documented on your site",
					"Runs beside FORA on one site, if your PCM contract allows it",
				],
			},
			{
				player: "Direct deals",
				cells: [
					"Display, archive access, often training",
					`Named buyers: OpenAI, Google, Meta, Amazon, Microsoft, Mistral, Anthropic ${cite(15, 16)}. Reddit filed $203.0 million in aggregate deals ${cite(10)}`,
					"Private contracts",
					"Negotiated",
					"Mostly a flat annual fee",
					"A contract; a feed or a crawl",
					`The buyer can buy through FORA under a deal term ${cite(5)}`,
				],
			},
		],
	},
	{
		name: "6. Training data",
		rows: [
			{
				player: "Created by Humans",
				cells: [
					"AI rights to books, bundled per deal",
					"No deal confirmed",
					`Its CEO: "we take a 20 % fee" ${cite(87)}`,
					`Negotiated by CbH; you can opt out within 7 days ${cite(88)}`,
					"Per deal",
					"Claim your books by ISBN",
					"Runs beside FORA, from its own copy of your books",
				],
			},
			{
				player: "Defined.ai, Protege, Wirestock, Troveo",
				cells: [
					"Datasets for training",
					`By their own figures: Protege "Tens of Millions", Wirestock "over $15 million" paid; Troveo gives two different totals ${cite(89, 90, 91, 92)}`,
					"—",
					"Negotiated",
					"Per deal",
					"Hand over your archive",
					`Runs beside FORA, from its own copy. Where a vendor holds an exclusive training grant, you can show a FORA training term only to that buyer ${cite(5)}`,
				],
			},
		],
	},
	{
		name: "7. Collectives and rights agencies",
		rows: [
			{
				player: "ILC, CLA, DPCMO, Kopinor",
				cells: [
					"A collective license across members",
					`ILC: Yahoo Scout, its first licensee ${cite(21)}. Kopinor: NOK 45 million a year from the National Library of Norway ${cite(20)}`,
					"Split by each scheme's rule",
					"The collective",
					"A pool",
					"Join and accept the terms",
					`A pool on FORA: see ${a("/resources/transparent-collective/", "A fair licensing collective")}`,
				],
			},
			{
				player: "CCC",
				cells: [
					`Rights only, no copy: annual licenses (a pool) and AI Summarization, one summary per order ${cite(22, 23)}`,
					`Buyers pay CCC; no AI payment is public. One of nine titles probed sold AI Summarization, at 19.10 USD a summary ${cite(24)}`,
					"—",
					"CCC for annual licenses; you, per order",
					"Per organization a year; per summary",
					"An agreement, a title list and a fee table in CCC's portal; nothing at your site",
					"A CCC order maps to a FORA term; CCC documents no buyer API",
				],
			},
		],
	},
	{
		name: "8. Court settlements (past use)",
		rows: [
			{
				player: "Bartz v. Anthropic",
				cells: [
					`Release of claims for past copying of 440,490 claimed books ${cite(93)}`,
					`Anthropic, into a $1.5 billion fund the court approved ${cite(93)}`,
					`About $3,000 a work, by the court's estimate; first payments "on or before November 15, 2026" ${cite(93, 94)}`,
					"The court",
					"Per work",
					"A claim through the administrator",
					"Neither: a one-time remedy, not a license",
				],
			},
		],
	},
	{
		name: "Changed or closed",
		rows: [
			{
				player: "ScalePost",
				cells: [
					`Was a licensing marketplace; now measures AI visibility ${cite(95)}`,
					"No content sale shown",
					"—",
					"—",
					"—",
					"CDN logs",
					"Reads logs; runs beside FORA's edge",
				],
			},
			{
				player: "Human Native",
				cells: [
					`Was a training-data marketplace ${cite(96)}`,
					`Closed: its site is now one letter, "Human Native is joining Cloudflare" ${cite(97)}. Cloudflare holds 75% or more ${cite(98)}`,
					"—",
					"—",
					"—",
					"—",
					"—",
				],
			},
		],
	},
];
