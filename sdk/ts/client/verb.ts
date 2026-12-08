// What every verb of the client shares: the description of one RPC, and the two steps that
// carry a built message through it. Not an entry point of the package.

import { type CallTarget, call, type Resolved } from "./options.ts";
import { parseMessage, validateRequest } from "./transport.ts";

/** A generated Zod schema, as far as the client reads one. */
export type Schema = { safeParse: (v: unknown) => { success: boolean; data?: unknown } };

/** One RPC: where it is addressed, how it is spelled on the wire and what holds its two messages. */
export interface Verb {
	/** The name an error carries for the call. */
	op: string;
	/** The service the call is addressed to (see routed.ts). */
	service: string;
	method: string;
	request: Schema;
	/** The fully-qualified request message, whose cross-field rules are checked. */
	requestName: string;
	response: Schema;
	/** The fully-qualified response message, which strict decoding validates. */
	responseName: string;
	/** Whether the call dials through the address guard (the Exchange's advertised endpoint) or
	 * the plain send (an address the operator chose). */
	guarded: boolean;
}

/**
 * callVerb checks `sent` against the verb's request schema and cross-field rules, then makes
 * the call to `baseURL`, and answers the raw, unparsed answer. A verb that reads offers out of
 * the answer, which a parse would normalise, reads them from this.
 */
export async function callVerb(r: Resolved, verb: Verb, baseURL: string, sent: unknown): Promise<unknown> {
	validateRequest(verb.op, sent, verb.request, verb.requestName);
	const target: CallTarget = {
		op: verb.op,
		baseURL,
		service: verb.service,
		method: verb.method,
		guarded: verb.guarded,
		response: verb.responseName,
	};
	return call(r, target, sent);
}

/** sendVerb is callVerb followed by the parse of the answer against the verb's response schema. */
export async function sendVerb<T>(r: Resolved, verb: Verb, baseURL: string, sent: unknown): Promise<T> {
	return parseMessage<T>(verb.op, await callVerb(r, verb, baseURL, sent), verb.response);
}
