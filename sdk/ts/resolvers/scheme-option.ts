// The deprecated `scheme` option every face that builds a URL from a host still takes,
// the deprecated `port` option of the offer-directory fetch, and their refusals.
// Edge-safe. Neither option names a check that runs: nothing is dialled when one is
// refused, and no guard is involved, so its refusal is a plain RefusalError with a
// message that names the option, not a guard refusal (Go's refuseSchemeOption and
// refuseDirectoryOptions, Python's refuse_scheme_option and refuse_port_option).

import { RefusalError } from "../src/refusal.ts";
import { DirectoryUnavailable, type ResolverError } from "./errors.ts";
import { SCHEME_REFUSED, schemeGuardAllows } from "./ssrf.ts";

/** Report whether a deprecated `scheme` option is accepted: unset, empty, or "https" in
 * any letter case. */
function schemeOptionAccepted(scheme: string | undefined): boolean {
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

/** The reason token of refusePortOption's refusal (sdk/parity/reasons.json). */
const PORT_REFUSED = "port_refused";

/** Refuse a deprecated `port` option that names a port other than https's default, before
 * anything is dialled: unset, empty and "443" are accepted. The domain an offer names
 * carries its own port when it needs one. It throws DirectoryUnavailable, caused by the
 * RefusalError whose token is port_refused. Mirrors the port arm of Go's
 * refuseDirectoryOptions. */
export function refusePortOption(port: string | undefined, op: string): void {
	if (port === undefined || port === "" || port === "443") return;
	const cause = new RefusalError(PORT_REFUSED, `the port option "${port}" is refused; the domain carries its own port`);
	throw new DirectoryUnavailable(`${op}: ${cause.message}`, { cause });
}
