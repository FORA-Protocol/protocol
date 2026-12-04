// The data of the architecture diagram (ArchitectureDiagram.astro): the four roles, the
// setup calls and the sale's steps, and where each call's arrow sits on the grid.
import { required } from "../../lib/required";

export type PartyId = "agent" | "broker" | "exchange" | "provider";

export interface Party {
	id: PartyId;
	name: string;
	role?: string;
	optional?: boolean;
	job: string;
	server: { label: string; optional?: boolean }[];
}

export interface Row {
	from: PartyId;
	to: PartyId;
	name: string;
	qualifier?: string;
	text: string;
	wire?: string;
	relay?: boolean;
	optional?: boolean;
}

export const PARTIES: Party[] = [
	{
		id: "agent",
		name: "Agent",
		role: "the Requester",
		job: "AI software that finds, buys and uses resources, with an SDK or over MCP.",
		server: [{ label: "Identity Service", optional: true }],
	},
	{
		id: "broker",
		name: "Broker",
		role: "optional",
		optional: true,
		job: "Finds the Exchanges, ranks offers and holds the agent to its spending limit.",
		server: [{ label: "Broker" }],
	},
	{
		id: "exchange",
		name: "Exchange",
		job: "Holds the catalog, signs offers, records each sale and issues signed URLs.",
		server: [
			{ label: "Exchange" },
			{ label: "Catalog importer", optional: true },
			{ label: "Publisher console", optional: true },
		],
	},
	{
		id: "provider",
		name: "Provider",
		role: "the publisher",
		job: "Owns the content and sets the terms. Its CDN turns away AI bots without a signed URL on licensed paths.",
		server: [{ label: "Edge function" }],
	},
];

// Before any sale.
const SETUP: Row[] = [
	{
		from: "provider",
		to: "exchange",
		name: "Set up",
		text: "The provider sets its terms and installs the edge function. The Exchange builds the catalog.",
	},
	{
		from: "agent",
		to: "exchange",
		name: "Register",
		text: "Opens an account, which a paid purchase needs.",
		wire: "Register",
	},
];

// One sale.
const STEPS: Row[] = [
	{
		from: "agent",
		to: "provider",
		name: "Discover",
		text: "Reads the provider’s discovery file, which names its Exchanges.",
		wire: "/.well-known/fora.json",
		relay: true,
	},
	{
		from: "agent",
		to: "exchange",
		name: "Query",
		text: "Asks for offers and gets signed offers back.",
		wire: "DiscoverResources",
		relay: true,
	},
	{
		from: "agent",
		to: "exchange",
		name: "Transact",
		text: "Buys an offer. The Exchange issues a signed URL.",
		wire: "ExecuteTransaction",
		relay: true,
	},
	{
		from: "agent",
		to: "provider",
		name: "Deliver",
		text: "Fetches the content with the signed URL, which the edge function on the provider’s CDN checks first.",
	},
	{
		from: "agent",
		to: "exchange",
		name: "Report",
		text: "Reports what it used.",
		wire: "ReportUsage",
	},
	{
		from: "agent",
		to: "exchange",
		name: "Dispute",
		qualifier: "if needed",
		text: "Disputes a purchase, citing its usage report.",
		wire: "DisputeTransaction",
		optional: true,
	},
];

export const RELAY = "The Broker can make this call instead of the agent.";

const order: PartyId[] = PARTIES.map((p) => p.id);
const col = (id: PartyId) => order.indexOf(id) + 1;
export const nameOf = (id: PartyId) =>
	required(
		PARTIES.find((p) => p.id === id),
		`party ${id}`,
	).name;
const BROKER = col("broker");
const EXCHANGE = col("exchange");

// Where a row sits on the grid: party n (1-based) is grid column n. The arrow
// runs from the centre of the caller's column to the centre of the answering
// party's, so it is inset by half a column at each end of its area; percentages
// on a grid item resolve against its grid area, which is why the inset is a
// fraction of it.
//
// Where the arrow passes a role's line without stopping, the line is broken so
// the arrow does not read as calling that role. A line that also runs behind
// the row's text is broken from the text down to the arrow, so no stub of it
// is left between the two; one in the open gets a short gap around the arrow.
// On the Broker's line, a call the Broker can make gets a ring instead.
export type PlacedRow = Row & { rtl: boolean; passes: { at: number; underText: boolean }[]; style: string };

function place(row: Row) {
	const a = col(row.from);
	const b = col(row.to);
	const lo = Math.min(a, b);
	const hi = Math.max(a, b);
	const span = hi - lo + 1;
	const rtl = b < a;
	const at = (k: number) => (100 * (k - a)) / (b - a);
	const vars = [`--arrow-cols: ${lo} / ${hi + 1}`, `--arrow-inset: ${100 / (span * 2)}%`];
	const passes: { at: number; underText: boolean }[] = [];
	for (let k = lo + 1; k < hi; k++) {
		if (row.relay && k === BROKER) continue;
		passes.push({ at: at(k), underText: !rtl && k < EXCHANGE });
	}
	if (row.relay) vars.push(`--relay-at: ${at(BROKER)}%`);
	return { rtl, passes, style: vars.join("; ") };
}

export const setup: PlacedRow[] = SETUP.map((r) => ({ ...r, ...place(r) }));
export const steps: PlacedRow[] = STEPS.map((r) => ({ ...r, ...place(r) }));
