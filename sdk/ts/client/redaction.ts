// The redaction of the delivery leg's failures (client/content.ts): a delivery URL's query is
// a credential, so a failure that names the URL is rebuilt without it before it reaches a
// caller, and a refused dial is answered with the failure class the three SDKs share.

import { RefusalError, refusalReason } from "../src/refusal.ts";
import { ForaCallError } from "./errors.ts";

// redact strips a credential out of a failure that names the URL it was dialing. For a
// delivery fetch that query IS the credential, and on a refused redirect it is the
// credential of a URL the FIRST HOP chose, so a message carrying it leaks even when this
// module's own wording is already redacted.
//
// It returns a fresh Error rather than wrapping, which is the point: attaching the original
// as a `cause` would put the URL straight back into anything that walks the chain. So the
// CLASS has to be read off the original before it is discarded — see dialFailure. The one
// thing carried over is the SDK's own refusal token (refusalReason): a guard refusal keeps
// it as a fresh RefusalError with the same redacted message, so a caller still reads
// scheme_refused or address_refused from the failure.
export function redact(cause: unknown): Error {
	const message = (cause instanceof Error ? cause.message : String(cause)).replace(
		/\bhttps?:\/\/\S+/gi,
		"<url redacted>",
	);
	const reason = refusalReason(cause);
	return reason === "" ? new Error(message) : new Error(message, { cause: new RefusalError(reason, message) });
}

// dialFailure is what a refusal of the DIAL answers, redacted.
//
// It carries NO reason. `reason` holds the peer's own refusal token, and a dial that was
// refused reached no peer — there is nothing for it to carry. This leg used to mint
// "ssrf_guard" here, which put the SDK's own verdict in a field documented across all
// three languages as the peer's; `not_canonical_wire_naming` says outright that it is the
// one place that happens. The shared corpus records `unreachable` for these rows, which is
// what Go and Python already answered.
//
// The kind does not tell a guard refusal from any other dial that failed. The SDK's own
// refusal token does: redact keeps the guard's RefusalError (address_refused,
// scheme_refused) in the cause chain, as Go and Python keep theirs, and refusalReason reads
// it. address_refused says the address check refused, not why: a host that did not resolve,
// for a moment or for good, carries it as a reserved address does.
export function dialFailure(op: string, cause: unknown): ForaCallError {
	return new ForaCallError({
		// A guard refusal is unreachable rather than not_sent, matching what Go answers for
		// the same condition: there it surfaces through the RoundTripper, so the client
		// reads it as a dial that did not happen. Both mean nothing was sent.
		kind: "unreachable",
		op,
		cause: redact(cause),
	});
}
