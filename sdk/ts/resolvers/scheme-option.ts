// The deprecated `scheme` option every face that builds a URL from a host still takes,
// and its refusal. Edge-safe. The option names no check that runs: nothing is dialled
// when it is refused, and no guard is involved, so its refusal is a plain RefusalError
// with a message that names the option, not a guard refusal (Go's refuseSchemeOption,
// Python's refuse_scheme_option).

import { RefusalError } from "../src/refusal.ts";
import { DirectoryUnavailable, type ResolverError } from "./errors.ts";
import { SCHEME_REFUSED, schemeGuardAllows } from "./ssrf.ts";

/** Report whether a deprecated `scheme` option is accepted: unset, empty, or "https" in
 * any letter case. */
export function schemeOptionAccepted(scheme: string | undefined): boolean {
	return scheme === undefined || scheme === "" || schemeGuardAllows(scheme);
}

/** The class of the error a face refuses a deprecated option with. */
type FaceRefusal = new (message: string, options?: { cause?: unknown }) => ResolverError;

/** Refuse a deprecated `scheme` option that schemeOptionAccepted does not accept, before
 * anything is dialled. It throws `refusal`, the face's own error (DirectoryUnavailable for
 * the readers, the error the face's allow list throws for the two well-known faces),
 * caused by the RefusalError whose token is scheme_refused. Mirrors Go's
 * refuseSchemeOption, and is the one copy every face calls. */
export function refuseSchemeOption(
	scheme: string | undefined,
	op: string,
	refusal: FaceRefusal = DirectoryUnavailable,
): void {
	if (schemeOptionAccepted(scheme)) return;
	const cause = new RefusalError(SCHEME_REFUSED, `the scheme option "${scheme}" is refused; the SDK dials https only`);
	throw new refusal(`${op}: ${cause.message}`, { cause });
}
