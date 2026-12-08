// Reading a directory reference: an https origin or a bare host, and nothing else. Edge-safe.
// Port of sdk/go/resolvers/wbahost.go's directoryBase.

import type { RefusalError } from "../src/refusal.ts";
import { malformedURLRefusal, schemeGuardAllows, schemeRefusal } from "./ssrf.ts";

/** A directory reference read: the https origin the directory is fetched from and its host. */
export interface DirectoryRef {
	/** `https://host[:port]`. */
	base: string;
	/** The WHATWG host, letter case and a default port folded. */
	host: string;
}

/** What a reference reads as: the directory it names, or the refusal that carries the
 * reason, a token of the shared vocabulary (a scheme but https is scheme_refused, a value
 * that does not parse is malformed_url) or a plain Error when the reference is well formed
 * and names no directory. */
export type DirectoryRefResult = { ok: true; ref: DirectoryRef } | { ok: false; refusal: Error | RefusalError };

/**
 * parseDirectoryRef reads `ref`, a directory reference: an https origin, or a bare host
 * (with an optional port), which is read as https. A key directory is fetched over https
 * alone, so any other scheme is refused with scheme_refused, once, on the parsed URL:
 * `data:` and `ftp:` forms included, whichever way they are spelled. A reference carrying
 * credentials, a path, a query or a fragment names no directory: the origin is the identity
 * of the signer, and a directory is always at its well-known path.
 */
export function parseDirectoryRef(ref: string): DirectoryRefResult {
	const withScheme = ref.includes("://") ? ref : `https://${ref}`;
	let url: URL;
	try {
		url = new URL(withScheme);
	} catch (err) {
		return { ok: false, refusal: malformedURLRefusal(`is not a directory reference: ${String(err)}`) };
	}
	const scheme = url.protocol.replace(/:$/, "");
	if (!schemeGuardAllows(scheme)) return { ok: false, refusal: schemeRefusal(scheme) };
	if (url.host === "") return { ok: false, refusal: new Error("a directory reference names no host") };
	if (url.username !== "" || url.password !== "") {
		return { ok: false, refusal: new Error("a directory reference carries credentials") };
	}
	if ((url.pathname !== "" && url.pathname !== "/") || url.search !== "" || url.hash !== "") {
		return {
			ok: false,
			refusal: new Error("a directory reference is an origin or a bare host, without a path, query or fragment"),
		};
	}
	return { ok: true, ref: { base: `https://${url.host}`, host: url.host } };
}

/** The directory `ref` names, or undefined when it names none (see parseDirectoryRef). */
export function directoryBase(ref: string): DirectoryRef | undefined {
	const read = parseDirectoryRef(ref);
	return read.ok ? read.ref : undefined;
}
