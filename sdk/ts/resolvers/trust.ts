// The TLS trust of the transports this SDK builds: the one parameter that names the roots
// (TrustOptions), the check that it names a certificate, the TLS settings a connector is
// built with, and the rule for sharing a transport between callers that name no roots.
// It decides what a server certificate must chain to and nothing else: the address guard
// (http.ts) sits above it on every guarded leg.

import type { buildConnector } from "undici";

/** The TLS trust of a transport this SDK builds. The roots sit UNDER the SSRF guard: the
 * guard still resolves and checks every address, and the roots only decide which server
 * certificate the pinned dial accepts. */
export interface TrustOptions {
	/** The roots a server certificate must chain to, in place of Node's default store.
	 * Node's `ca` option (tls.createSecureContext) replaces its default roots, the ones
	 * NODE_EXTRA_CA_CERTS adds included, so a certificate chaining only to Node's store
	 * is refused. Absent, Node's default store applies, which the runtime may extend with
	 * NODE_EXTRA_CA_CERTS; the SDK reads no environment variable for it. */
	ca?: TrustRoots;
}

/** One PEM certificate or a list of them, the form Node's `tls.connect` takes. Every
 * string holds at least one PEM certificate block, and a list holds at least one string.
 * A value that names no certificate is refused with a TypeError when the transport is
 * built: Node reads an empty string as "no `ca`" and falls back to its default store,
 * and reads an empty list, or a string with no certificate in it, as roots that trust
 * nothing, so either mistake would change what the transport trusts without a word. */
export type TrustRoots = string | readonly string[];

/** What starts a PEM certificate block. */
const PEM_CERTIFICATE = "-----BEGIN CERTIFICATE-----";

/** The trust options `opts` names, and nothing else of it: the roots, when it sets them. */
export function trustOf(opts: { ca?: TrustRoots }): TrustOptions {
	return opts.ca === undefined ? {} : { ca: opts.ca };
}

/** The TLS settings of a connector built for `trust`: its roots, or none (Node's store).
 * Refuses roots that name no certificate (see TrustRoots). */
export function tlsSettings(trust: TrustOptions): buildConnector.BuildOptions {
	const { ca } = trust;
	if (ca === undefined) return {};
	const roots: readonly string[] = typeof ca === "string" ? [ca] : ca;
	if (roots.length === 0 || roots.some((pem) => !pem.includes(PEM_CERTIFICATE))) {
		throw new TypeError("ca names no certificate: each value must hold a PEM certificate block");
	}
	return { ca: typeof ca === "string" ? ca : [...ca] };
}

/**
 * sharedUnlessRoots is the rule for a transport this SDK shares between callers, applied
 * to that leg's builder: a caller that names no roots shares one instance, built on first
 * use, and a caller that names roots gets one of its own, built now (so a bad `ca` is
 * refused at once) and held by that caller. An Agent holds a connection pool, so the shared one keeps its kept-alive
 * connections across callers. Each call returns how to get the instance.
 */
export function sharedUnlessRoots<T>(build: (trust: TrustOptions) => T): (trust: TrustOptions) => () => T {
	let shared: T | undefined;
	return (trust) => {
		if (trust.ca === undefined) return () => (shared ??= build({}));
		const own = build(trust);
		return () => own;
	};
}
