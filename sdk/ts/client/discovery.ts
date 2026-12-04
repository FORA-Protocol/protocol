// The discovery verbs: DiscoverResources on an Exchange, and Resolve on a Broker.

import {
	DiscoveryRequestSchema,
	DiscoveryResponseSchema,
	ResourceQuerySchema,
	ResourceResponseSchema,
} from "../../../gen/ts/wire/schemas.ts";
import type { DiscoveryResult, OfferGroupResult, Verifier } from "../core/verifier.ts";
import { fromWireOffer } from "../core/wire-canon.ts";
import { malformed } from "./errors.ts";
import type { DiscoveryRequest, ResourceQuery } from "./messages.ts";
import { call, type Resolved } from "./options.ts";
import { RawBody, type Request, rawObject } from "./raw.ts";
import { BROKER_SERVICE, EXCHANGE_SERVICE } from "./routed.ts";
import { isRecord, stampDiscovery } from "./stamp.ts";
import { parseMessage, validateRequest } from "./transport.ts";

/**
 * discover issues DiscoverResources and returns one group per requested URI, each
 * carrying the fail-closed {verified, rejected} split.
 *
 * EVERY returned offer is verified against the exchange offer-signing key before it is
 * handed back. Neither an unverifiable nor a doctored offer is silently dropped — it
 * lands in `rejected` with a reason. A URI the responder GROUPED and left empty keeps its
 * group, carrying the typed reason, so a refusal is an answer rather than an absence.
 *
 * The query is CLONED before `ver` and the requester are filled in, so the message the
 * caller built stays untouched — it crossed a module boundary as an argument, not as a
 * buffer. Both are filled only when EMPTY: a value the caller set is theirs.
 *
 * `exchange` is NOT among them: the caller MUST set it to the bare host of the Exchange
 * being queried, because the contract requires every addressed request to name its
 * recipient. It is left to the caller rather than derived from the base URL on purpose —
 * the point of the field is to state whom the SENDER meant, and a value the transport
 * filled in from the address it was already dialling would restate the dial target
 * instead of checking it.
 */
export async function discover(r: Resolved, baseURL: string, query: Request<ResourceQuery>): Promise<DiscoveryResult> {
	const op = "discover";
	let sent: Record<string, unknown>;
	let message: unknown;
	if (query instanceof RawBody) {
		// Only to attribute a flat answer to the URI asked about; never checked.
		sent = rawObject(query) ?? {};
		message = query;
	} else {
		sent = stampDiscovery(op, query, r.opts.requester);
		validateRequest(op, sent, ResourceQuerySchema, r.opts.validation ?? "strict");
		message = sent;
	}
	const raw = await call(
		r,
		{
			op: op,
			baseURL: baseURL,
			service: EXCHANGE_SERVICE,
			method: "DiscoverResources",
			guarded: false,
			response: "fora.v1.ResourceResponse",
		},
		message,
	);
	const msg = parseMessage<Record<string, unknown>>(op, raw, ResourceResponseSchema);
	return {
		// The offers are read from the RAW answer, not the parsed one. A schema parse is
		// the GATE — it proves the answer is well formed and that its field names are
		// canonical — but it also NORMALIZES: Zod fills every declared default, which adds
		// keys the signer never covered and would make a genuine offer fail verification.
		// A signature covers what the responder sent.
		groups: await discoveredGroups(r.verifier, sent, isRecord(raw) ? raw : {}),
		exchange: typeof msg.exchange === "string" ? msg.exchange : "",
		...(isRecord(msg.rate_limit) ? { rateLimit: msg.rate_limit } : {}),
	};
}

/**
 * discoveredGroups folds a ResourceResponse's two offer representations into the per-URI
 * form.
 *
 * The message carries a grouped list AND a flat one, and the contract says a responder
 * populating groups SHOULD leave the flat list empty "to avoid ambiguity" — but a real
 * Exchange populates both, the flat list mirroring the grouped offers as a single-URI
 * convenience. So the two are read as ALTERNATIVES, never concatenated: concatenating
 * would double every offer against such a server, and deduplicating would silently accept
 * a responder whose two lists disagree, which is precisely the ambiguity the contract
 * forbids.
 *
 * Groups win when present. The flat fallback becomes a single group; it carries no URI of
 * its own, so it takes the query's only URI when the query named exactly one, and none
 * otherwise — the SDK does not invent an attribution the wire did not make.
 */
async function discoveredGroups(
	verifier: Verifier,
	query: Record<string, unknown>,
	msg: Record<string, unknown>,
): Promise<OfferGroupResult[]> {
	const groups = msg.offer_groups;
	if (Array.isArray(groups) && groups.length > 0) {
		return verifier.sortGroups(groups.map(canonicalizeGroupOffers));
	}
	const flat = msg.offers;
	if (!Array.isArray(flat) || flat.length === 0) return [];
	const uris = query.uris;
	const uri = Array.isArray(uris) && uris.length === 1 && typeof uris[0] === "string" ? uris[0] : "";
	return [{ uri, result: await verifier.sort(canonicalize(flat)), restrictionFilters: [] }];
}

/**
 * canonicalize inverts the wire emission of each offer before it is verified.
 *
 * A FORA Exchange serves proto-JSON with EmitUnpopulated, so a wire offer carries
 * zero-valued scalars, empty repeateds, null messages and *_UNSPECIFIED enums that the
 * SIGNED form does not — the signature covers the omit-unpopulated rendering. Verifying
 * the wire object as-is would fail every genuine offer, which is a fail-closed direction
 * but the wrong answer. fromWireOffer is the schema-aware inversion, byte-parity-pinned
 * against the Go oracle; a field newer than its pinned schema is kept verbatim, so an
 * offer this SDK cannot reconstruct still verifies FALSE rather than being waved through.
 *
 * The verified value is therefore the CANONICAL offer, which is what execute reflects
 * back: the Exchange verifies the presented bytes and re-renders them canonically either
 * way, so reflecting the canonical form is the same statement with none of the wire
 * emission's noise.
 */
function canonicalize(offers: unknown[]): unknown[] {
	return offers.map((offer) => (isRecord(offer) ? fromWireOffer(offer) : offer));
}

/** canonicalizeGroupOffers applies the inversion to one group's offers, leaving the
 * group's own URI and typed reasons untouched. */
function canonicalizeGroupOffers(group: unknown): unknown {
	if (!isRecord(group)) return group;
	const offers = group.offers;
	if (!Array.isArray(offers)) return group;
	return { ...group, offers: canonicalize(offers) };
}

/**
 * resolve runs discovery through the Broker, which fans out to the Exchanges it knows and
 * returns one group per requested URI.
 *
 * Every returned offer is verified through the SAME fail-closed Verifier discover uses —
 * not a second verification path. Broker-relayed offers are precisely the case that rule
 * exists for: the Broker forwards offers it did not mint, and an unverified relay can
 * steer an agent's selection with doctored terms that only fail later, at the purchase.
 *
 * A resolve that finds nothing is a SUCCESSFUL answer carrying a typed reason, not a
 * failure: the whole-call reason lands on the result and the per-URI ones on each group.
 *
 * It carries no idempotency key. Pure discovery buys nothing and changes nothing, so
 * there is nothing for a server to deduplicate — the request message has no such field.
 */
export async function brokerResolve(
	r: Resolved,
	baseURL: string,
	request: Request<DiscoveryRequest>,
): Promise<DiscoveryResult> {
	const op = "resolve";
	let message: unknown = request;
	if (!(request instanceof RawBody)) {
		const sent = stampDiscovery(op, request, r.opts.requester);
		// Refused locally rather than sent: a Broker resolves the calling agent from the
		// requester and declines a request that names none, so this is a verdict the
		// client already knows, and naming the remedy beats relaying "requester required"
		// from a round trip away. execute refuses the same way.
		if (sent.requester === undefined) {
			throw malformed(op, new Error("no requester configured; a Broker resolves who is asking"));
		}
		validateRequest(op, sent, DiscoveryRequestSchema, r.opts.validation ?? "strict");
		message = sent;
	}
	const raw = await call(
		r,
		{
			op: op,
			baseURL: baseURL,
			service: BROKER_SERVICE,
			method: "Resolve",
			guarded: false,
			response: "fora.v1.DiscoveryResponse",
		},
		message,
	);
	const msg = parseMessage<Record<string, unknown>>(op, raw, DiscoveryResponseSchema);
	// Read from the RAW answer for the same reason discover does: a parse normalizes, and
	// a signature covers what the responder sent.
	const groups = isRecord(raw) ? raw.offer_groups : undefined;
	const absence = msg.absence_reason;
	return {
		groups: await r.verifier.sortGroups(Array.isArray(groups) ? groups.map(canonicalizeGroupOffers) : []),
		...(typeof absence === "string" ? { absenceReason: absence } : {}),
		// A DiscoveryResponse names no single Exchange and carries no rate-limit signal —
		// each offer carries its own issuing domain instead.
		exchange: "",
	};
}
