// What the verbs that route by the request's `exchange` share: the service names, and the send
// of a RawBody on such a verb.

import { call, type Resolved } from "./options.ts";
import { type RawBody, rawExchange } from "./raw.ts";
import { vetExchangeEndpoint } from "./route.ts";
import { parseMessage } from "./transport.ts";

export const EXCHANGE_SERVICE = "fora.v1.ExchangeService";

export const BROKER_SERVICE = "fora.v1.BrokerService";

export const CATALOG_SERVICE = "fora.v1.CatalogService";

/** A verb that routes by the request's `exchange`, as raw mode sends it. */
export interface RoutedVerb {
	op: string;
	method: string;
	/** The fully-qualified name of the message the answer is. */
	response: string;
	schema: { safeParse: (v: unknown) => { success: boolean; data?: unknown } };
}

/**
 * routedRaw sends a RawBody on a verb that routes by the request's `exchange`. The
 * recipient is still read from the body and resolved through that Exchange's own
 * manifest, over the guarded leg: where a signed request goes is not part of the message
 * raw mode leaves alone. A body naming no usable recipient is refused as not_sent.
 */
export async function routedRaw<T>(r: Resolved, verb: RoutedVerb, body: RawBody): Promise<T> {
	const { op, method, response, schema } = verb;
	const endpoint = await vetExchangeEndpoint(r.opts.endpointResolver, rawExchange(body), op);
	const raw = await call(
		r,
		{ op, baseURL: endpoint, service: EXCHANGE_SERVICE, method, guarded: true, response },
		body,
	);
	return parseMessage<T>(op, raw, schema);
}
