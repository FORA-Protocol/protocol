// The verbs that follow a purchase: a usage report and a dispute, each sent to the Exchange that issued the offer.

import {
	DisputeRequestSchema,
	DisputeResponseSchema,
	UsageReportResponseSchema,
	UsageReportSchema,
} from "../../../gen/ts/wire/schemas.ts";
import type { DisputeRequest, DisputeResponse, Request, UsageReport, UsageReportResponse } from "./messages.ts";
import type { CallOptions, Resolved } from "./options.ts";
import { vetExchangeEndpoint } from "./route.ts";
import { EXCHANGE_SERVICE } from "./routed.ts";
import { stampEnvelope, stringField } from "./stamp.ts";
import { sendVerb, type Verb } from "./verb.ts";

const REPORT_USAGE: Verb = {
	op: "report usage",
	service: EXCHANGE_SERVICE,
	method: "ReportUsage",
	request: UsageReportSchema,
	requestName: "fora.v1.UsageReport",
	response: UsageReportResponseSchema,
	responseName: "fora.v1.UsageReportResponse",
	guarded: true,
};

const DISPUTE: Verb = {
	op: "dispute",
	service: EXCHANGE_SERVICE,
	method: "DisputeTransaction",
	request: DisputeRequestSchema,
	requestName: "fora.v1.DisputeRequest",
	response: DisputeResponseSchema,
	responseName: "fora.v1.DisputeResponse",
	guarded: true,
};

/**
 * reportUsage files a usage report with the Exchange that ISSUED the offer — never
 * through a Broker, and never to an address from configuration.
 *
 * The destination comes off the report itself: `exchange` carries the offer's signed
 * exchange domain, and the endpoint is then resolved from that Exchange's own well-known
 * manifest. Reading it off the message rather than taking it as an argument is what makes
 * the rule structural — there is no parameter a configured origin could be passed as, so
 * it cannot become the default by anyone's convenience.
 *
 * The report is CLONED before `ver` and the idempotency key are stamped, so the message
 * the caller built stays untouched. The key identifies the REPORT, not the attempt: a
 * fresh one is minted only when the caller supplied none, because an application that
 * mints its own key for its own dedup would otherwise have it silently discarded and see
 * every retry counted as a second report.
 */
export async function reportUsage(
	r: Resolved,
	report: Request<UsageReport>,
	opts: CallOptions,
): Promise<UsageReportResponse> {
	const op = REPORT_USAGE.op;
	const sent = stampEnvelope(op, report, opts);
	// The address is vetted BEFORE the schema: an unroutable recipient is a refusal to
	// send, which is a different verdict from a message the server would reject, and the
	// caller acts on them differently.
	const endpoint = await vetExchangeEndpoint(r.opts.endpointResolver, stringField(sent, "exchange"), op);
	return sendVerb(r, REPORT_USAGE, endpoint, sent);
}

/**
 * dispute files a dispute with the Exchange that issued the offer, over the same vetted
 * routing a usage report takes.
 *
 * The destination comes off the request, exactly as it does for a usage report. A
 * parameter is something a configured origin can be passed as; reading the destination
 * off the signed message leaves no such seam.
 *
 * The dispute chain is a structural invariant: an agent must have filed a usage report
 * and received a report_id before it can dispute, so `report_id` and `transaction_id`
 * both name links the Exchange already holds.
 */
export async function dispute(
	r: Resolved,
	request: Request<DisputeRequest>,
	opts: CallOptions,
): Promise<DisputeResponse> {
	const op = DISPUTE.op;
	const sent = stampEnvelope(op, request, opts);
	const endpoint = await vetExchangeEndpoint(r.opts.endpointResolver, stringField(sent, "exchange"), op);
	return sendVerb(r, DISPUTE, endpoint, sent);
}

// ---------------------------------------------------------------------------
// The account-setup verbs
//
// They route like a usage report, not like discovery. An account is per-Exchange,
// and which Exchange is the agent's choice PER CALL: a target routinely arrives at
// runtime — a denial names where to register — rather than from configuration. So
// the destination is read off the request's own `exchange` field and resolved
// through that Exchange's own manifest, over the guarded leg.
//
// Neither message carries an idempotency key, so neither verb takes CallOptions.
// ---------------------------------------------------------------------------
