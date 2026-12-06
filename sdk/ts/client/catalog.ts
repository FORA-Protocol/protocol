// The publisher's verbs: CatalogService.

import {
	PushResourcesRequestSchema,
	PushResourcesResponseSchema,
	RefreshCatalogRequestSchema,
	RefreshCatalogResponseSchema,
	RemoveResourcesRequestSchema,
	RemoveResourcesResponseSchema,
} from "../../../gen/ts/wire/schemas.ts";
import type {
	PushResourcesRequest,
	PushResourcesResponse,
	RefreshCatalogRequest,
	RefreshCatalogResponse,
	RemoveResourcesRequest,
	RemoveResourcesResponse,
	Request,
} from "./messages.ts";
import { type ClientOptions, call, type Resolved, resolve } from "./options.ts";
import { CATALOG_SERVICE } from "./routed.ts";
import { requireRecipient, stampVer, stringField } from "./stamp.ts";
import { parseMessage, validateRequest } from "./transport.ts";

/** The publisher-facing Catalog client. */
export interface CatalogClient {
	pushResources(request: Request<PushResourcesRequest>): Promise<PushResourcesResponse>;
	removeResources(request: Request<RemoveResourcesRequest>): Promise<RemoveResourcesResponse>;
	refreshCatalog(request: Request<RefreshCatalogRequest>): Promise<RefreshCatalogResponse>;
}

type Schema = { safeParse: (v: unknown) => { success: boolean; data?: unknown } };

/** A catalog verb: its name, the schemas of its request and answer, and the answer's message name. */
interface CatalogVerb {
	op: string;
	method: string;
	requestSchema: Schema;
	/** The fully-qualified request message, whose cross-field rules are checked. */
	requestName: string;
	responseSchema: Schema;
	response: string;
}

const PUSH_RESOURCES: CatalogVerb = {
	op: "push resources",
	method: "PushResources",
	requestSchema: PushResourcesRequestSchema,
	requestName: "fora.v1.PushResourcesRequest",
	responseSchema: PushResourcesResponseSchema,
	response: "fora.v1.PushResourcesResponse",
};
const REMOVE_RESOURCES: CatalogVerb = {
	op: "remove resources",
	method: "RemoveResources",
	requestSchema: RemoveResourcesRequestSchema,
	requestName: "fora.v1.RemoveResourcesRequest",
	responseSchema: RemoveResourcesResponseSchema,
	response: "fora.v1.RemoveResourcesResponse",
};
const REFRESH_CATALOG: CatalogVerb = {
	op: "refresh catalog",
	method: "RefreshCatalog",
	requestSchema: RefreshCatalogRequestSchema,
	requestName: "fora.v1.RefreshCatalogRequest",
	responseSchema: RefreshCatalogResponseSchema,
	response: "fora.v1.RefreshCatalogResponse",
};

/**
 * createCatalogClient builds a client against an Exchange's CATALOG endpoint — the
 * publisher role's face: push, remove and refresh the catalog entries a publisher, or a
 * contributor it authorised, supplies.
 *
 * A SEPARATE constructor, as the Broker's is, and for a related reason: the address is a
 * different one. An Exchange advertises CatalogService at its manifest's
 * `catalog_endpoint`, distinct from the ExchangeService endpoint the agent client dials,
 * and the caller is a different party holding a different key — a publisher's or a
 * contributor's, identified by the request signature, never an agent's. Hanging the catalog verbs on the agent client would
 * carry every agent-only holder into a client that uses none of them, and point one of
 * the two roles at the wrong address.
 *
 * The publisher chose the Exchange, so the origin is configuration and the leg runs on
 * the plain send — the posture of the agent client's home Exchange, not of its
 * offer-derived leg. It takes the same options; `signer` is what a real push needs (an
 * Exchange refuses an unsigned catalog call), and the agent-only ones — the requester,
 * the agent key, the offer-key resolver, the endpoint resolver, the guarded send — are
 * inert here rather than errors, so one option set can build every face.
 */
export function createCatalogClient(baseURL: string, options: ClientOptions = {}): CatalogClient {
	const r = resolve(options);
	return {
		pushResources: (request) => catalogCall(r, baseURL, PUSH_RESOURCES, request),
		removeResources: (request) => catalogCall(r, baseURL, REMOVE_RESOURCES, request),
		refreshCatalog: (request) => catalogCall(r, baseURL, REFRESH_CATALOG, request),
	};
}

/**
 * catalogCall is the one shape all three catalog verbs share. The request is CLONED
 * before `ver` is stamped (fill-when-empty; the caller's value is theirs); no
 * idempotency key is stamped, because the messages carry none — a catalog push is an
 * upsert and naturally idempotent, so a key there would be ceremony. `exchange` is the
 * caller's to set, the bare domain of the Exchange the call is meant for; a request
 * that names none, or names something that is not a bare domain, is refused before
 * anything is signed or sent — a refusal to send, the verdict a report with no
 * routable recipient gets, not a malformed message.
 */
export async function catalogCall<T>(
	r: Resolved,
	baseURL: string,
	verb: CatalogVerb,
	request: Record<string, unknown>,
): Promise<T> {
	const { op, method, requestSchema, requestName, responseSchema, response } = verb;
	const sent = stampVer(op, request);
	requireRecipient(op, stringField(sent, "exchange"));
	validateRequest(op, sent, requestSchema, requestName);
	const raw = await call(r, { op, baseURL, service: CATALOG_SERVICE, method, guarded: false, response }, sent);
	return parseMessage<T>(op, raw, responseSchema);
}
