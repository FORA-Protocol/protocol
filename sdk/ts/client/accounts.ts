// The agent's account verbs: register, and read the account status.
//
// They route like a usage report, not like discovery. An account is per-Exchange,
// and which Exchange is the agent's choice PER CALL: a target routinely arrives at
// runtime — a denial names where to register — rather than from configuration. So
// the destination is read off the request's own `exchange` field and resolved
// through that Exchange's own manifest, over the guarded leg.
//
// Neither message carries an idempotency key, so neither verb takes CallOptions.

import {
	GetAccountStatusRequestSchema,
	GetAccountStatusResponseSchema,
	RegisterRequestSchema,
	RegisterResponseSchema,
} from "../../../gen/ts/wire/schemas.ts";
import {
	ExchangeNotPermitted,
	ManifestNotExchange,
	ManifestUnusable,
	type RegistrationRequirements,
} from "../resolvers/index.ts";
import { registrationFailureDetail } from "../src/errordetail.ts";
import { checkRegistrationData } from "../src/regschema.ts";
import { ForaCallError, malformed, notSent } from "./errors.ts";
import type {
	GetAccountStatusRequest,
	GetAccountStatusResponse,
	RegisterRequest,
	RegisterResponse,
} from "./messages.ts";
import { call, type Resolved } from "./options.ts";
import { RawBody, type Request } from "./raw.ts";
import { isInvalidHostRefusal, vetExchangeEndpoint } from "./route.ts";
import { EXCHANGE_SERVICE, routedRaw } from "./routed.ts";
import { isRecord, requireRecipient, stampVer, stringField } from "./stamp.ts";
import { parseMessage, validateRequest } from "./transport.ts";

/** The ErrorDetail domain for a refusal THIS CLIENT computed, before anything was
 * sent. It names the failing surface, which here is the client's own tier: the
 * Exchange never saw the request, so naming it would attribute a local verdict to a
 * party that reached none. The naming rule the value follows — a Service suffix for
 * an RPC service that exists in the contract, a bare noun for a tier that does not —
 * is recorded on the Go oracle's edgeErrorDomain, beside EDGE_ERROR_DOMAIN's twin. */
const CLIENT_ERROR_DOMAIN = "fora.v1.Client";

/**
 * register creates the calling agent's account at the Exchange the request names.
 *
 * The caller's identity is the request SIGNATURE. Nothing in the message says who is
 * registering, and the business payload is not an identity claim.
 *
 * Four bounds on `registration_data` are checked before anything is signed, in the order
 * the contract fixes, because a limit that exists to stop work belongs before the work it
 * would stop — including before the manifest read.
 *
 * `terms_digest` is filled only when the caller left it ABSENT, from a freshly fetched
 * manifest, and the payload is pre-checked against the schema that manifest publishes. A
 * caller that sets the field is managing its own requirements and gets neither.
 *
 * A schema this SDK refuses never becomes a local veto: refusing locally and declining to
 * send would turn a rule about reading a third party's document into a denial of service
 * against the caller's own user, so an unusable schema is skipped and the Exchange
 * decides. A usable schema the payload fails is the pre-check working, and that request is
 * refused here with the offending members named.
 */
export async function register(r: Resolved, request: Request<RegisterRequest>): Promise<RegisterResponse> {
	const op = "register";
	if (request instanceof RawBody) {
		return routedRaw(
			r,
			{ op: op, method: "Register", response: "fora.v1.RegisterResponse", schema: RegisterResponseSchema },
			request,
		);
	}
	const sent = stampVer(op, request);
	requireRecipient(op, stringField(sent, "exchange"));
	// Narrowed rather than asserted. The bounds below are defined over an OBJECT, and
	// Object.keys on a string answers its character indices — so a cast let a string
	// payload be refused as "too many members", a verdict about a bound it never
	// reached and a member count it does not have. Go cannot express the state at all
	// (the field is a Struct) and Python narrows the same way, so this is the port
	// that had to say so.
	const verdict = checkRegistrationData(isRecord(sent.registration_data) ? sent.registration_data : null);
	if (verdict !== "accepted") {
		throw malformed(op, new Error(`registration_data: ${verdict}`));
	}
	if (sent.terms_digest === undefined || sent.terms_digest === null) {
		await applyRegistrationRequirements(r, op, sent);
	}
	const endpoint = await vetExchangeEndpoint(r.opts.endpointResolver, stringField(sent, "exchange"), op);
	validateRequest(op, sent, RegisterRequestSchema, r.opts.validation ?? "strict");
	const raw = await call(
		r,
		{
			op: op,
			baseURL: endpoint,
			service: EXCHANGE_SERVICE,
			method: "Register",
			guarded: true,
			response: "fora.v1.RegisterResponse",
		},
		sent,
	);
	return parseMessage(op, raw, RegisterResponseSchema);
}

/**
 * getAccountStatus reports whether the calling agent's account at the named Exchange is
 * active.
 *
 * The request carries no field identifying the caller — the Exchange resolves the account
 * from the verified signature — so `exchange` is the only thing that says which account is
 * being asked about. An agent with no account there yet is answered with the Connect code
 * `not_found`, thrown as a `ForaCallError` with that `code`; an Exchange built before that
 * rule answers with an empty `billing_ref` instead, which means the same.
 *
 * Safe to call in a loop. The request has no varying field, but every request signature
 * carries a fresh RFC 9421 nonce, so two calls to the same Exchange inside one wall-clock
 * second still sign different bytes and a peer screening replays on (key id, signature)
 * accepts both.
 */
export async function getAccountStatus(
	r: Resolved,
	request: Request<GetAccountStatusRequest>,
): Promise<GetAccountStatusResponse> {
	const op = "get account status";
	if (request instanceof RawBody) {
		return routedRaw(
			r,
			{
				op: op,
				method: "GetAccountStatus",
				response: "fora.v1.GetAccountStatusResponse",
				schema: GetAccountStatusResponseSchema,
			},
			request,
		);
	}
	const sent = stampVer(op, request);
	requireRecipient(op, stringField(sent, "exchange"));
	const endpoint = await vetExchangeEndpoint(r.opts.endpointResolver, stringField(sent, "exchange"), op);
	validateRequest(op, sent, GetAccountStatusRequestSchema, r.opts.validation ?? "strict");
	const raw = await call(
		r,
		{
			op: op,
			baseURL: endpoint,
			service: EXCHANGE_SERVICE,
			method: "GetAccountStatus",
			guarded: true,
			response: "fora.v1.GetAccountStatusResponse",
		},
		sent,
	);
	return parseMessage(op, raw, GetAccountStatusResponseSchema);
}

/**
 * applyRegistrationRequirements reads what the Exchange asks of a registration and applies
 * it to the request being built.
 *
 * A failed READ refuses the registration rather than sending without a digest. Guessing
 * here is not the cautious option: an Exchange that publishes a digest refuses a
 * registration that omits one, so sending anyway trades a local failure the caller can act
 * on for a remote one it cannot.
 */
async function applyRegistrationRequirements(r: Resolved, op: string, sent: Record<string, unknown>): Promise<void> {
	let reqs: RegistrationRequirements;
	try {
		reqs = await r.requirements.resolveRegistrationRequirements(stringField(sent, "exchange"));
	} catch (err) {
		// A value this deployment or the Exchange refused is FINAL; anything else is a
		// transport failure worth retrying. The same split the routing tier makes, and
		// the same causes: a value that is not a host will not become one on a later
		// attempt either, and a document that arrived unusable arrives unusable again.
		// The SDK's own reader throws all three itself — the middle two for the document
		// it was handed, and ManifestUnusable for a version it cannot classify — and an
		// INJECTED reader stricter than it reaches the same three. Only the invalid-host
		// refusal is normally out of reach here, because the verb's own recipient check
		// runs that rule first. Classifying any of them as retryable would have a caller
		// retry a verdict.
		if (
			err instanceof ExchangeNotPermitted ||
			err instanceof ManifestNotExchange ||
			err instanceof ManifestUnusable ||
			isInvalidHostRefusal(err)
		) {
			throw notSent(op, err);
		}
		throw new ForaCallError({ kind: "unreachable", op, cause: err });
	}
	if (reqs.termsDigest !== undefined) {
		sent.terms_digest = reqs.termsDigest;
	}
	// A null validator means "nothing to enforce", which is the behaviour the contract
	// requires both when the Exchange publishes no schema and when it publishes one this
	// SDK refused. One branch, deliberately.
	const fails = reqs.schema?.validate(sent.registration_data ?? {}) ?? [];
	if (fails.length > 0) {
		// An empty path addresses the whole object, which is how a missing required
		// member and every other whole-object failure is reported. Rendering a bare
		// ": ..." there would read as a member with no name.
		const named = fails.map((f) => (f.path ? `${f.path}: ${f.error}` : f.error)).join("; ");
		// The failures travel as a typed detail, not only as prose. An Exchange attaches
		// this same list when it refuses the same payload, so a consumer that renders one
		// refusal renders both, and nothing has to parse the members back out of a
		// sentence.
		throw new ForaCallError({
			kind: "malformed",
			op,
			cause: new Error(
				`registration_data does not match the schema ${stringField(sent, "exchange")} publishes: ${named}`,
			),
			detail: registrationFailureDetail(
				CLIENT_ERROR_DOMAIN,
				"registration_data does not match the published data_schema",
				"REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA",
				fails,
			),
		});
	}
}
