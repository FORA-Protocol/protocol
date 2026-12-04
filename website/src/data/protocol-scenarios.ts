// The two worked scenarios of /protocol/ (an article and a track), step by step: who calls
// whom, what the call says, and the example payload, coloured as the page shows it.
import { required } from "../lib/required";

// Per-step JSON payloads
// Syntax colors for the example payloads
const K = "color:#9cdcfe"; // key
const S = "color:#7ec8a0"; // string
const N = "color:#d4a56a"; // number
const B = "color:#a5a5b8"; // brace
const C = "color:#a5a5b8;font-style:italic"; // comment
const SIG = "color:#9aaeff"; // signature (accent)

const k = (v: string) => `<span style="${K}">"${v}"</span>`;
const s = (v: string) => `<span style="${S}">"${v}"</span>`;
const n = (v: string) => `<span style="${N}">${v}</span>`;
const b = (v: string) => `<span style="${B}">${v}</span>`;
const c = (v: string) => `<span style="${C}">${v}</span>`;

export interface ScenarioStep {
	from: string;
	to: string;
	exFrom: boolean;
	exTo: boolean;
	desc: string;
	link: string;
	linkText: string;
	/** The payload, as HTML. */
	json: string;
}

export interface Scenario {
	title: string;
	/** The scenario's opening paragraph, as HTML. */
	story: string;
	steps: (ScenarioStep & { phase: string })[];
}

const SCENARIOS_BY_STEP: { title: string; story: string; steps: ScenarioStep[] }[] = [
	{
		title: "Web article access",
		story:
			"An AI research assistant needs a news article for a user query. It tries to fetch the URL directly but hits the provider\u2019s edge function, which returns a 403 whose headers point at the publisher\u2019s FORA manifest and the Exchange that sells the article. The agent discovers the article is available for $0.05, commits to the offer, receives a time-limited signed URL, fetches the full article from the provider\u2019s CDN, and reports how many tokens it consumed.",
		steps: [
			{
				from: "Agent",
				to: "Edge",
				exFrom: false,
				exTo: false,
				desc: "403 with discovery headers",
				link: "/protocol/discovery-paths/#edge-discovery-headers",
				linkText: "Discovery Paths →",
				json: `${c("// Agent hits publisher URL, gets 403")}\n${c("// X-Content-Rules → the publisher manifest")}\n${c("// X-FORA-Exchange → an Exchange it lists")}\n\n${b("{")}\n  ${k("status")}: ${n("403")},\n  ${k("X-Content-Rules")}: ${s("https://news.example/.well-known/fora.json")},\n  ${k("X-FORA-Exchange")}: ${s("exchange.example.com")}\n${b("}")}`,
			},
			{
				from: "Agent",
				to: "Exchange",
				exFrom: false,
				exTo: true,
				desc: "DiscoverResources request",
				link: "/protocol/transaction-flow/",
				linkText: "Transaction Flow →",
				json: `${c("// POST DiscoverResources")}\n\n${b("{")}\n  ${k("requester")}: ${b("{")}\n    ${k("domain")}: ${s("agent.thistlecomb.example")}\n  ${b("}")},\n  ${k("uris")}: [${s("https://news.example/article")}],\n  ${k("acceptable_restrictions")}: [${b("{")} ${k("axis")}: ${s("FUNCTION")}, ${k("values")}: [${s("ai-input")}] ${b("}")}]\n${b("}")}`,
			},
			{
				from: "Exchange",
				to: "Agent",
				exFrom: true,
				exTo: false,
				desc: "Signed offers with pricing",
				link: "/protocol/transaction-flow/",
				linkText: "Offer Response →",
				json: `${c("// ResourceResponse")}\n\n${b("{")}\n  ${k("offer_id")}: ${s("offer-4921")},\n  ${k("pricing")}: ${b("{")}\n    ${k("rate")}: ${n("0.05")},\n    ${k("unit_cost")}: ${n("0.000015")}\n  ${b("}")},\n  ${k("signature")}: <span style="${SIG}">"ed25519:a4c9..."</span>\n${b("}")}`,
			},
			{
				from: "Agent",
				to: "Exchange",
				exFrom: false,
				exTo: true,
				desc: "ExecuteTransaction",
				link: "/protocol/transaction-flow/#rpc-2-executetransaction",
				linkText: "ExecuteTransaction →",
				json: `${c("// Commit to offer (full signed Offer reflected back)")}\n\n${b("{")}\n  ${k("offer")}: ${b("{")}\n    ${k("offer_id")}: ${s("offer-4921")},\n    ${k("pricing")}: ${b("{")} ${k("rate")}: ${s("0.05")} ${b("}")},\n    ${k("signature")}: <span style="${SIG}">"ed25519:a4c9..."</span>\n  ${b("}")}\n${b("}")}`,
			},
			{
				from: "Exchange",
				to: "Billing",
				exFrom: true,
				exTo: false,
				desc: "Billing authorization",
				link: "/getting-started/how-money-flows/",
				linkText: "How Money Flows →",
				json: `${c("// Billing adapter (Stripe, x402, etc)")}\n\n${b("{")}\n  ${k("billing_id")}: ${s("bill-93a7f2")},\n  ${k("amount")}: ${n("0.05")},\n  ${k("status")}: ${s("AUTHORIZED")}\n${b("}")}`,
			},
			{
				from: "Exchange",
				to: "Agent",
				exFrom: true,
				exTo: false,
				desc: "Signed URL + billing_id",
				link: "/protocol/content-attestation/",
				linkText: "Content Attestation →",
				json: `${c("// TransactionResponse")}\n\n${b("{")}\n  ${k("transaction_id")}: ${s("txn-93a7f2")},\n  ${k("billing_id")}: ${s("bill-93a7f2")},\n  ${k("url")}: ${s("https://cdn.news.example/...?sig=...")},\n  ${k("content_hash")}: ${s("sha256:a1b2...")}\n${b("}")}`,
			},
			{
				from: "Agent",
				to: "Provider",
				exFrom: false,
				exTo: false,
				desc: "Fetch article via signed URL",
				link: "/protocol/transaction-flow/",
				linkText: "Signed URL Delivery →",
				json: `${c("// CDN verifies signed URL natively")}\n${c("// 5-min TTL, identity-bound")}\n\n${b("{")}\n  ${k("status")}: ${n("200")},\n  ${k("content_type")}: ${s("text/html")},\n  ${k("content_hash")}: ${s("sha256:a1b2...")} ${c("✓ match")}\n${b("}")}`,
			},
			{
				from: "Agent",
				to: "Exchange",
				exFrom: false,
				exTo: true,
				desc: "ReportUsage",
				link: "/protocol/transaction-flow/#rpc-3-reportusage",
				linkText: "ReportUsage →",
				json: `${c("// Post-usage report")}\n\n${b("{")}\n  ${k("transaction_id")}: ${s("txn-93a7f2")},\n  ${k("function")}: ${s("AI_INPUT")},\n  ${k("consumed_quantity")}: ${n("3247")},\n  ${k("consumed_unit")}: ${s("tokens")}\n${b("}")}`,
			},
		],
	},
	{
		title: "Music sample licensing",
		story:
			"An AI music production tool needs a funk sample for a user\u2019s track. A song has two separate rights: the master recording (owned by the label or distributor) and the composition (owned by the songwriter\u2019s publisher). Traditionally, clearing both requires weeks of emails and lawyers. With FORA, the Broker queries two Exchanges \u2014 one for masters, one for compositions \u2014 and returns both offers in one response. The agent licenses both for $0.03 total, fetches the audio file and the MIDI notation, and reports usage to each rights holder.",
		steps: [
			{
				from: "Agent",
				to: "Broker",
				exFrom: false,
				exTo: false,
				desc: 'Search: "funk loop 120bpm clearable for AI"',
				link: "/protocol/discovery-paths/",
				linkText: "Discovery Paths →",
				json: `${c("// AI music tool needs a sample")}\n${c("// Two rights needed: master + composition")}\n\n${b("{")}\n  ${k("query")}: ${s("funk loop 120bpm clearable")},\n  ${k("search_filters")}: ${b("{")}\n    ${k("music.genre")}: ${s("funk")},\n    ${k("music.bpm_range")}: ${s("115-125")}\n  ${b("}")},\n  ${k("supported_profiles")}: [${s("fora-music-v1")}]\n${b("}")}`,
			},
			{
				from: "Broker",
				to: "Exchanges",
				exFrom: false,
				exTo: true,
				desc: "Fan-out: label catalog + publishing catalog",
				link: "/protocol/transaction-flow/",
				linkText: "Transaction Flow →",
				json: `${c("// Broker queries two Exchanges:")}\n${c("// Exchange A = label/distributor (masters)")}\n${c("// Exchange B = publisher (compositions)")}\n\n${c("// → Exchange A (label catalog)")}\n${b("{")}\n  ${k("uris")}: [${s("isrc:USRC11700001")}],\n  ${k("acceptable_restrictions")}: [${b("{")} ${k("axis")}: ${s("FUNCTION")}, ${k("values")}: [${s("ai-input")}] ${b("}")}]\n${b("}")}\n\n${c("// → Exchange B (publisher catalog)")}\n${b("{")}\n  ${k("uris")}: [${s("iswc:T-070.237.108-8")}],\n  ${k("acceptable_restrictions")}: [${b("{")} ${k("axis")}: ${s("FUNCTION")}, ${k("values")}: [${s("ai-input")}] ${b("}")}]\n${b("}")}`,
			},
			{
				from: "Exchanges",
				to: "Broker",
				exFrom: true,
				exTo: false,
				desc: "Two offers: master recording + composition",
				link: "/protocol/transaction-flow/",
				linkText: "Multi-Exchange Offers →",
				json: `${c("// Exchange A: master recording")}\n${b("{")}\n  ${k("offer_id")}: ${s("offer-master-4401")},\n  ${k("title")}: ${s("Get Up (Loop)")},\n  ${k("pricing")}: ${b("{")}\n    ${k("model")}: ${s("PER_UNIT")},\n    ${k("rate")}: ${n("0.02")},\n    ${k("unit")}: ${s("accesses")}\n  ${b("}")},\n  ${k("identity")}: ${b("{")}\n    ${k("canonical_url")}: ${s("isrc:USRC11700001")}\n  ${b("}")}\n${b("}")}\n\n${c("// Exchange B: composition")}\n${b("{")}\n  ${k("offer_id")}: ${s("offer-comp-8820")},\n  ${k("title")}: ${s("Get Up (Composition)")},\n  ${k("pricing")}: ${b("{")}\n    ${k("model")}: ${s("PER_UNIT")},\n    ${k("rate")}: ${n("0.01")},\n    ${k("unit")}: ${s("accesses")}\n  ${b("}")},\n  ${k("identity")}: ${b("{")}\n    ${k("canonical_url")}: ${s("iswc:T-070.237.108-8")}\n  ${b("}")}\n${b("}")}`,
			},
			{
				from: "Broker",
				to: "Agent",
				exFrom: false,
				exTo: false,
				desc: "Linked offers: $0.02 master + $0.01 composition",
				link: "/protocol/transaction-flow/",
				linkText: "Offer Selection →",
				json: `${c("// Broker presents both as a bundle")}\n${c("// Agent sees total cost: $0.03")}\n\n${b("{")}\n  ${k("offers")}: [\n    ${b("{")}\n      ${k("title")}: ${s("Master: Get Up (Loop)")},\n      ${k("rate")}: ${n("0.02")},\n      ${k("exchange")}: ${s("label-exchange.example")}\n    ${b("}")},\n    ${b("{")}\n      ${k("title")}: ${s("Composition: Get Up")},\n      ${k("rate")}: ${n("0.01")},\n      ${k("exchange")}: ${s("publishing-exchange.example")}\n    ${b("}")}\n  ],\n  ${k("total")}: ${n("0.03")}\n${b("}")}`,
			},
			{
				from: "Agent",
				to: "Exchange A",
				exFrom: false,
				exTo: true,
				desc: "ExecuteTransaction for master recording",
				link: "/protocol/transaction-flow/#rpc-2-executetransaction",
				linkText: "ExecuteTransaction →",
				json: `${c("// Transaction 1: master recording")}\n\n${b("{")}\n  ${k("offer_id")}: ${s("offer-master-4401")},\n  ${k("transaction_id")}: ${s("txn-master-a1")},\n  ${k("cost")}: ${b("{")}\n    ${k("amount")}: ${n("0.02")},\n    ${k("currency")}: ${s("USD")}\n  ${b("}")}\n${b("}")}`,
			},
			{
				from: "Agent",
				to: "Exchange B",
				exFrom: false,
				exTo: true,
				desc: "ExecuteTransaction for composition",
				link: "/protocol/transaction-flow/#rpc-2-executetransaction",
				linkText: "ExecuteTransaction →",
				json: `${c("// Transaction 2: composition rights")}\n\n${b("{")}\n  ${k("offer_id")}: ${s("offer-comp-8820")},\n  ${k("transaction_id")}: ${s("txn-comp-b2")},\n  ${k("cost")}: ${b("{")}\n    ${k("amount")}: ${n("0.01")},\n    ${k("currency")}: ${s("USD")}\n  ${b("}")}\n${b("}")}`,
			},
			{
				from: "Agent",
				to: "CDN",
				exFrom: false,
				exTo: false,
				desc: "Fetch audio (master) + notation (composition)",
				link: "/protocol/content-attestation/",
				linkText: "Content Attestation →",
				json: `${c("// Two signed URLs, two fetches")}\n\n${c("// Master: audio/wav from label CDN")}\n${b("{")}\n  ${k("url")}: ${s("https://cdn.label.example/...")},\n  ${k("content_type")}: ${s("audio/wav")},\n  ${k("content_hash")}: ${s("sha256:f1a2...")} ${c("✓")}\n${b("}")}\n\n${c("// Composition: MIDI from publisher")}\n${b("{")}\n  ${k("url")}: ${s("https://cdn.publisher.example/...")},\n  ${k("content_type")}: ${s("audio/midi")},\n  ${k("content_hash")}: ${s("sha256:b3c4...")} ${c("✓")}\n${b("}")}`,
			},
			{
				from: "Agent",
				to: "Exchanges",
				exFrom: false,
				exTo: true,
				desc: "ReportUsage to both Exchanges",
				link: "/protocol/transaction-flow/#rpc-3-reportusage",
				linkText: "ReportUsage →",
				json: `${c("// Usage report to each Exchange")}\n\n${c("// → Exchange A (master)")}\n${b("{")}\n  ${k("transaction_id")}: ${s("txn-master-a1")},\n  ${k("function")}: ${s("AI_INPUT")},\n  ${k("consumed_unit")}: ${s("seconds")},\n  ${k("consumed_quantity")}: ${n("8")}\n${b("}")}\n\n${c("// → Exchange B (composition)")}\n${b("{")}\n  ${k("transaction_id")}: ${s("txn-comp-b2")},\n  ${k("function")}: ${s("AI_INPUT")},\n  ${k("consumed_unit")}: ${s("bars")},\n  ${k("consumed_quantity")}: ${n("4")}\n${b("}")}`,
			},
		],
	},
];

// Each step belongs to one of the six protocol steps (Discover, Query,
// Transact, Deliver, Report, Dispute), as the home page and the docs name them.
const PHASES = [
	["Discover", "Query", "Query", "Transact", "Transact", "Transact", "Deliver", "Report"],
	["Discover", "Query", "Query", "Query", "Transact", "Transact", "Deliver", "Report"],
];

/** The scenarios, each step tagged with the protocol step it belongs to. */
export const SCENARIOS: Scenario[] = SCENARIOS_BY_STEP.map((scenario, i) => ({
	...scenario,
	steps: scenario.steps.map((step, j) => ({
		...step,
		phase: required(PHASES[i]?.[j], `the phase of step ${j + 1} of scenario ${i + 1}`),
	})),
}));
