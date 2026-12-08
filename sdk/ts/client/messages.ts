// The request and response types of the verbs, inferred from the generated schemas rather
// than restated. client/index.ts re-exports every one of them.

import type { z } from "zod";
import type {
	BrokerTransactionResponseSchema,
	DiscoveryRequestSchema,
	DisputeRequestSchema,
	DisputeResponseSchema,
	GetAccountStatusRequestSchema,
	GetAccountStatusResponseSchema,
	PushResourcesRequestSchema,
	PushResourcesResponseSchema,
	RefreshCatalogRequestSchema,
	RefreshCatalogResponseSchema,
	RegisterRequestSchema,
	RegisterResponseSchema,
	RemoveResourcesRequestSchema,
	RemoveResourcesResponseSchema,
	ResourceQuerySchema,
	TransactionResponseSchema,
	UsageReportResponseSchema,
	UsageReportSchema,
} from "../../../gen/ts/wire/schemas.ts";

/**
 * The response types, inferred from the generated schemas rather than restated.
 *
 * A verb returning `Record<string, unknown>` hands a caller no help exactly where it is
 * needed: `transaction_id`, `report_id` and the retrieval endpoint are the links of the
 * dispute chain, and every read of one was an unchecked index. Python's verbs return the
 * generated models, so the two faces were the same verb names over materially different
 * ergonomics.
 */
export type TransactionResponse = z.infer<typeof TransactionResponseSchema>;

/** The Broker's combined answer to a relayed purchase: one result item per request item
 * in request order (an Exchange's refusal of its whole sub-request rides on each affected
 * item as `refusal`), one outcome per Exchange contacted, and per-currency totals. */
export type BrokerTransactionResponse = z.infer<typeof BrokerTransactionResponseSchema>;

/** The answer to a usage report; carries the `report_id` a dispute is filed against. */
export type UsageReportResponse = z.infer<typeof UsageReportResponseSchema>;

/** The answer to a dispute. */
export type DisputeResponse = z.infer<typeof DisputeResponseSchema>;

/**
 * The request types a verb accepts, inferred from the generated schemas: the shape a
 * caller writes, with every defaulted field optional. Each verb also takes a plain record
 * (the same object, untyped). There is no `toWire`: an object of one of these types
 * already is the JSON the SDK sends.
 */
export type ResourceQuery = z.input<typeof ResourceQuerySchema>;

export type DiscoveryRequest = z.input<typeof DiscoveryRequestSchema>;

export type UsageReport = z.input<typeof UsageReportSchema>;

export type DisputeRequest = z.input<typeof DisputeRequestSchema>;

export type RegisterRequest = z.input<typeof RegisterRequestSchema>;

export type GetAccountStatusRequest = z.input<typeof GetAccountStatusRequestSchema>;

export type PushResourcesRequest = z.input<typeof PushResourcesRequestSchema>;

export type RemoveResourcesRequest = z.input<typeof RemoveResourcesRequestSchema>;

export type RefreshCatalogRequest = z.input<typeof RefreshCatalogRequestSchema>;

/** The answer to a registration: the account handle this Exchange minted, and the terms
 * revision it recorded against it. */
export type RegisterResponse = z.infer<typeof RegisterResponseSchema>;

/** The answer to an account-status read. An agent with no account at that Exchange is
 * answered `not_found` instead; an empty account handle from an older Exchange means the
 * same. */
export type GetAccountStatusResponse = z.infer<typeof GetAccountStatusResponseSchema>;

// ---------------------------------------------------------------------------
// The publisher's verbs: CatalogService
// ---------------------------------------------------------------------------

/** The answer to a catalog push: accepted/rejected counts and the warnings the accepted terms carry. */
export type PushResourcesResponse = z.infer<typeof PushResourcesResponseSchema>;

/** The answer to a catalog removal. */
export type RemoveResourcesResponse = z.infer<typeof RemoveResourcesResponseSchema>;

/** The answer to a catalog refresh request. */
export type RefreshCatalogResponse = z.infer<typeof RefreshCatalogResponseSchema>;

/** A request a verb accepts: its typed shape, or the same object as a plain record. */
export type Request<T> = T | Record<string, unknown>;
