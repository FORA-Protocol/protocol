import { ErrorDetailSchema } from "../../../gen/ts/wire/schemas.ts";
import { ERROR_DETAIL_TYPE, type ErrorDetail, REASON_FIELDS } from "./errordetail-build.ts";
import { decodeErrorDetailValue } from "./errordetail-wire.ts";
import { snakeFromJsonName } from "./wire-names.ts";

export type {
	CatalogRejectionReason,
	DenialReason,
	DisputeFailureReason,
	DomainVerificationFailureReason,
	ErrorDetail,
	ReasonField,
	RegistrationFailureReason,
	RegistrationFieldError,
	RequestAuthFailureReason,
	RetrievalAuthFailureReason,
	TypedReason,
	UsageReportRejectionReason,
} from "./errordetail-build.ts";
export {
	catalogRejectionDetail,
	disputeFailureDetail,
	domainVerificationFailureDetail,
	ERROR_DETAIL_TYPE,
	REASON_FIELDS,
	reason,
	registrationFailureDetail,
	requestAuthFailureDetail,
	retrievalAuthFailureDetail,
	transactionDenialDetail,
	usageReportRejectionDetail,
} from "./errordetail-build.ts";

function isRecord(v: unknown): v is Record<string, unknown> {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Parse a canonical proto-JSON ErrorDetail object into the generated model. The
 * payload is the proto-JSON object (snake_case keys, enums as NAME strings). This
 * is the low-level decode the corpus replay exercises and the building block of
 * {@link errorDetailFrom}.
 */
export function parseErrorDetail(payload: unknown): ErrorDetail {
	return ErrorDetailSchema.parse(payload);
}

function detailsOf(err: unknown): unknown[] {
	if (Array.isArray(err)) return err;
	if (isRecord(err) && Array.isArray(err.details)) return err.details;
	return [];
}

// The one ErrorDetail member whose KEYS belong to whoever emitted it rather than to the
// proto: `metadata` is a map<string,string>, so a key inside it is data and must reach
// the caller byte-for-byte. Nothing else in the ErrorDetail subtree is a map or a
// Struct, which is what makes a single name enough; the conformance suite holds that
// fact so a future map field cannot quietly widen what the walk below rewrites.
const OPEN_MAP_MEMBERS = new Set(["metadata"]);

/**
 * Rewrite a lowerCamelCase proto-JSON object into the proto's own field names.
 *
 * Connect's error-detail `debug` projection is the one place a FORA payload arrives in
 * lowerCamelCase, and no server option changes it: connect-go renders it with its own
 * protojson codec at default options, inside a method on an unexported type, so the
 * snake_case codec a FORA deployment registers reaches the response BODY and not the
 * error beside it. The generated ErrorDetailSchema accepts snake_case only — which is
 * the FORA wire — and strips unknown keys, so without this the reason block is silently
 * dropped and a refusal the Exchange named precisely reads back as no reason at all.
 *
 * Values under an open map keep their keys verbatim: those are the emitter's, not the
 * proto's. The rewrite is textual and depends on protojson's spelling being invertible,
 * which the conformance suite proves for every field in the contract.
 */
/**
 * How deep a peer's error detail may nest.
 *
 * BOUNDED because the payload is a peer's and the reader runs on every non-2xx. Recursing
 * to the engine's own stack limit turns a nested object into a RangeError thrown out of a
 * library the caller never invoked, which is not one of the failures this package says it
 * throws. A real ErrorDetail nests two deep; the bound is the same 32 the protocol already
 * sets for a third party's JSON in AccountRegistration.data_schema, so one number covers
 * "how deep may a stranger's document be".
 */
const MAX_DETAIL_DEPTH = 32;

/** Thrown past MAX_DETAIL_DEPTH. Module-private: it never reaches a caller, because the
 * reader answers "no detail" instead. */
class TooDeep extends Error {}

/**
 * toProtoNames reads a lowerCamelCase proto-JSON payload, such as a `debug` projection,
 * under the proto field names, exactly as errorDetailFrom does before it parses one.
 * Returns undefined for a payload nested deeper than a peer's detail may be.
 */
export function toProtoNames(payload: unknown): unknown {
	try {
		return protoNames(payload);
	} catch (cause) {
		if (cause instanceof TooDeep) return undefined;
		throw cause;
	}
}

function protoNames(payload: unknown, budget = MAX_DETAIL_DEPTH): unknown {
	if (budget <= 0) throw new TooDeep();
	if (Array.isArray(payload)) return payload.map((v) => protoNames(v, budget - 1));
	if (!isRecord(payload)) return payload;
	const out: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(payload)) {
		const name = snakeFromJsonName(key);
		const member = OPEN_MAP_MEMBERS.has(name) ? value : protoNames(value, budget - 1);
		// defineProperty, not assignment: a key named "__proto__" would otherwise invoke
		// the prototype setter and set this object's prototype instead of a member on it.
		Object.defineProperty(out, name, {
			value: member,
			enumerable: true,
			writable: true,
			configurable: true,
		});
	}
	return out;
}

/**
 * Extract the first FORA ErrorDetail from a Connect error (or its details array).
 * `err` is either a Connect error object (carrying a `details` array) or the
 * details iterable itself. Each detail entry is the Connect wire form
 * `{ "type": "fora.v1.ErrorDetail", "value": ..., "debug": ... }`. Returns null when
 * `err` carries no ErrorDetail — the TS analog of the Go `(detail, false)`.
 *
 * The entry's `value` is read first. It is the binary ErrorDetail itself, base64
 * (standard or URL alphabet, padded or not), decoded by a table-driven reader pinned to
 * the shared error-detail-wire corpus; a `value` already decoded to an object is read as
 * it is. The `debug` projection is read ONLY when `value` is absent: it is a rendering
 * connect-go adds for JSON readers, and it may describe something other than the detail.
 * A `value` that is present but does not decode makes that entry unreadable — its
 * `debug` is not read in its place — and the scan moves on to the next entry, which is
 * what the Go client does with the same envelope.
 *
 * Both payload forms are read through protoNames, because `debug` arrives
 * lowerCamelCase. The decoded `value` and a snake_case object pass through it unchanged.
 */
export function errorDetailFrom(err: unknown): ErrorDetail | null {
	for (const entry of detailsOf(err)) {
		if (!isRecord(entry) || entry.type !== ERROR_DETAIL_TYPE) continue;
		const payload = payloadOf(entry);
		if (payload === undefined) continue;
		let normalized: unknown;
		try {
			normalized = protoNames(payload);
		} catch (cause) {
			// A detail entry that cannot be normalized is not an answer, and it came from a
			// peer that just refused the call. The scan continues: `details` is a list, and
			// an entry this reader cannot use says nothing about the next.
			if (cause instanceof TooDeep) continue;
			throw cause;
		}
		const parsed = ErrorDetailSchema.safeParse(normalized);
		if (parsed.success) return parsed.data;
	}
	return null;
}

/** The proto-JSON one details entry carries: its decoded `value`, or its `debug`
 * projection when it carries no `value`. Undefined when the entry has nothing readable. */
function payloadOf(entry: Record<string, unknown>): Record<string, unknown> | undefined {
	const value = entry.value;
	if (value !== undefined && value !== null) {
		if (typeof value === "string") return decodeErrorDetailValue(value, REASON_FIELDS);
		return isRecord(value) ? value : undefined;
	}
	const debug = entry.debug;
	return isRecord(debug) ? debug : undefined;
}
