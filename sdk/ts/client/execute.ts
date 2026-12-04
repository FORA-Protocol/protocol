// The purchase verbs: ExecuteTransaction on an Exchange, and on a Broker.

import {
	BrokerTransactionResponseSchema,
	TransactionRequestSchema,
	TransactionResponseSchema,
} from "../../../gen/ts/wire/schemas.ts";
import type { VerifiedOffer } from "../core/verifier.ts";
import type { BrokerTransactionResponse, TransactionResponse } from "./messages.ts";
import { type CallOptions, call, type Resolved } from "./options.ts";
import { buildTransaction, requireOneExchange, requireRequesterIsSigner, requireRoutable } from "./purchase.ts";
import { RawBody } from "./raw.ts";
import { BROKER_SERVICE, EXCHANGE_SERVICE } from "./routed.ts";
import { parseMessage, validateRequest } from "./transport.ts";

/**
 * execute commits to one VERIFIED offer, or several issued by ONE Exchange, and returns
 * the transaction response.
 *
 * It accepts ONLY VerifiedOffer values — the brand is module-private to the core, so
 * passing a rejected offer or a raw parsed one is a COMPILE error. A per-call idempotency
 * key is minted fresh unless one is pinned. execute builds the whole TransactionRequest,
 * so it also stamps `ver` from ProtocolVersion — the caller neither supplies nor
 * overrides it.
 *
 * Items-only wire shape: a single offer is the degenerate 1-element items list. Several
 * offers must all name the same Exchange: a direct purchase goes to one Exchange, and an
 * Exchange refuses a request carrying an item addressed to anyone else, so a mixed set is
 * refused locally as malformed. Buying across Exchanges in one call is
 * BrokerClient.execute.
 */
export async function execute(
	r: Resolved,
	baseURL: string,
	offer: VerifiedOffer | readonly VerifiedOffer[] | RawBody,
	opts: CallOptions,
): Promise<TransactionResponse> {
	const op = "execute";
	if (offer instanceof RawBody) {
		const raw = await call(
			r,
			{
				op: op,
				baseURL: baseURL,
				service: EXCHANGE_SERVICE,
				method: "ExecuteTransaction",
				guarded: false,
				response: "fora.v1.TransactionResponse",
			},
			offer,
		);
		return parseMessage<TransactionResponse>(op, raw, TransactionResponseSchema);
	}
	const offers: readonly VerifiedOffer[] = isOfferList(offer) ? offer : [offer];
	const request = await buildTransaction(r, op, offers, opts, { admit: requireOneExchange });
	validateRequest(op, request, TransactionRequestSchema, r.opts.validation ?? "strict");
	const raw = await call(
		r,
		{
			op: op,
			baseURL: baseURL,
			service: EXCHANGE_SERVICE,
			method: "ExecuteTransaction",
			guarded: false,
			response: "fora.v1.TransactionResponse",
		},
		request,
	);
	return parseMessage<TransactionResponse>(op, raw, TransactionResponseSchema);
}

/**
 * brokerExecute buys VERIFIED offers through the Broker in one call, however many
 * Exchanges issued them (BrokerService.ExecuteTransaction).
 *
 * The client builds the same TransactionRequest a direct purchase sends — every item with
 * the agent's detached AgentAcceptance, and one AgentRequestAcceptance over the complete
 * ordered set — and stamps `ver` and the configured requester. The Broker re-packages it:
 * it groups the items by each offer's exchange, sends one sub-request per Exchange signed
 * with its own key, and combines the answers. The acceptances travel in each sub-request
 * body, so every Exchange still verifies the agent's consent. The Broker forwards the
 * idempotency key unchanged to every Exchange, so a retry with the same key is answered
 * from each Exchange's stored result.
 *
 * Refused locally, with nothing sent: no signer (not_signable); no requester, or one with
 * an empty id or domain; no signatureAgent, one that names no usable host, or a
 * requester.domain that is not the host of the directory this client signs as; no offers,
 * an item that carries no offer, an offer that names no exchange, and an unsigned offer
 * (all malformed), each with a RefusalError cause naming its token; which one a request
 * with several faults gets is not part of the contract. The requester.domain check
 * mirrors the Broker's own (request_auth_failure SIGNATURE_INVALID).
 *
 * An Exchange that refused the Broker's whole sub-request is NOT an error here: the call
 * succeeds, and each affected item carries the refusal in `refusal` while the other
 * Exchanges' items come back unchanged. A refusal whose code is "unavailable" or
 * "deadline_exceeded" leaves the item's outcome unknown — the Exchange may have bought it
 * before the answer was lost — and `totals` does not count it; retry the same request with
 * the same idempotency key to settle it, through this Broker, another one or directly:
 * each Exchange scopes the key to the agent whatever the route. Only the Broker's own
 * refusals throw, and then nothing was bought.
 */
export async function brokerExecute(
	r: Resolved,
	baseURL: string,
	offers: readonly VerifiedOffer[] | RawBody,
	opts: CallOptions,
): Promise<BrokerTransactionResponse> {
	const op = "broker execute";
	if (offers instanceof RawBody) {
		const raw = await call(
			r,
			{
				op: op,
				baseURL: baseURL,
				service: BROKER_SERVICE,
				method: "ExecuteTransaction",
				guarded: false,
				response: "fora.v1.BrokerTransactionResponse",
			},
			offers,
		);
		return parseMessage<BrokerTransactionResponse>(op, raw, BrokerTransactionResponseSchema);
	}
	const request = await buildTransaction(r, op, offers, opts, {
		admit: requireRoutable,
		vet: requireRequesterIsSigner,
	});
	validateRequest(op, request, TransactionRequestSchema, r.opts.validation ?? "strict");
	const raw = await call(
		r,
		{
			op: op,
			baseURL: baseURL,
			service: BROKER_SERVICE,
			method: "ExecuteTransaction",
			guarded: false,
			response: "fora.v1.BrokerTransactionResponse",
		},
		request,
	);
	return parseMessage<BrokerTransactionResponse>(op, raw, BrokerTransactionResponseSchema);
}

function isOfferList(offer: VerifiedOffer | readonly VerifiedOffer[]): offer is readonly VerifiedOffer[] {
	return Array.isArray(offer);
}
