// Reading the documents the protocol defines, as a party publishes them.
//
// Four documents are served over plain HTTPS rather than answered over RPC: the
// well-known manifest (/.well-known/fora.json), the WBA key directory
// (/.well-known/http-message-signatures-directory), the key revocation list a directory
// points to, and the license document a License.uri names. This module is the one place
// each of them is fetched and decoded.
//
// Two faces read them, and they share everything up to the decision of how strict to be.
//
// - The public readers (readManifest, readWBADirectory, readRevocationList,
//   readLicenseDocument) check what a party publishes. Each refuses a document served
//   under the wrong media type, a body that fails the published strict JSON Schema of its
//   message or one of the cross-field rules, and, for a license document, bytes that do
//   not hash to uri_digest. Each resolves to the parsed generated model, or rejects; none
//   resolves to undefined. A conformance harness reads through these.
// - The resolvers (the endpoint resolver, the registration-requirements reader, the WBA
//   key resolver and the offer-directory fetch) read the same documents to route and to
//   verify. They call the lenient functions below, which skip the strict check: a reader
//   that must accept a newer protocol version cannot refuse a field it does not know.
//
// A key directory is read under the Web Bot Auth profile by both faces: it is fetched with
// no redirect and must be served as application/http-message-signatures-directory+json. Its
// response signature, present or not, is not read: every key it lists is used. A revocation
// list and the manifest may follow up to five redirects here, though profile 1.1 reads both
// with no redirect, as the Go SDK does; this SDK's expected failures of the document-fetch
// corpus record the difference.
//
// Every fetch goes through the transport the caller passes as `fetch`. This module is
// edge-safe and has no default: the edge entry (resolvers/edge.ts) exports these readers
// as they are. The Node entry (resolvers/index.ts) defaults the transport to
// createGuardedFetch, the one the resolvers use for an address another party chose: the
// dial-time SSRF guard refuses loopback, private and metadata addresses, and the scheme
// guard refuses anything but https. Nothing relaxes either; a `fetch` the caller passes
// is used as given and is the caller's responsibility. Whatever the transport, the read
// (fetchDocument in fetch.ts) caps a body at 1 MiB and refuses it past the cap; ends the
// whole read at 30 seconds; and follows at most five redirects, refusing a hop out of
// http(s), from https down to plaintext http, or carrying credentials.

import { strict as KEY_REVOCATION_LIST_STRICT } from "../../../gen/ts/strict/fora.v1.KeyRevocationList.ts";
import { strict as LICENSE_STRICT } from "../../../gen/ts/strict/fora.v1.License.ts";
import { strict as WBA_FILE_STRICT } from "../../../gen/ts/strict/fora.v1.WBAFile.ts";
import { strict as WELL_KNOWN_MANIFEST_STRICT } from "../../../gen/ts/strict/fora.v1.WellKnownManifest.ts";
import { parseWire } from "../../../gen/ts/wire/base.ts";
import {
	KeyRevocationListSchema,
	type LicenseSchema,
	WBAFileSchema,
	WellKnownManifestSchema,
} from "../../../gen/ts/wire/schemas.ts";
import { invalidHost } from "../src/host-ref.ts";
import { isBareDomain, isBareHost } from "../src/hosts.ts";
import { RefusalError } from "../src/refusal.ts";
import { checkStrictOf, StrictViolation } from "../src/strict-core.ts";
import { manifestVersionRefusal, WellKnownPath } from "../src/wire.ts";
import type { Document, DocumentKind, LicenseDocument } from "./documents-types.ts";
import { DirectoryUnavailable, ManifestVersionRefused, MediaTypeRefused } from "./errors.ts";
import { decodeUtf8, type Fetched, type FetchLike, fetchDocument } from "./fetch.ts";
import { verifyDigest } from "./license-digest.ts";
import type { ReadDocumentOptions } from "./read-options.ts";
import { decodeJwk } from "./wba-keys.ts";

export type { Document, DocumentKind, LicenseDocument } from "./documents-types.ts";
export { verifyDigest } from "./license-digest.ts";
export type { ReadDocumentOptions } from "./read-options.ts";

/** The media type /.well-known/fora.json is served under. */
export const MANIFEST_MEDIA_TYPE = "application/json";

/** The media type a Web Bot Auth key directory is served under (WG-00 §5.5). Any other
 * label, the JWK Set type application/jwk-set+json included, is refused. */
export const WBA_DIRECTORY_MEDIA_TYPE = "application/http-message-signatures-directory+json";

/** The single public well-known path a WBA identity directory is served at (Web
 * Bot Auth; the identity half of the identity/commercial split — the commercial
 * overlay stays in /.well-known/fora.json). The one shared copy across the whole SDK. */
export const WBA_DIRECTORY_PATH = "/.well-known/http-message-signatures-directory";

/** Build the full WBA identity-directory URL from a scheme and an already-joined
 * host: `${scheme}://${host}` + {@link WBA_DIRECTORY_PATH}. An empty scheme
 * defaults to https. A PURE string function — the host arrives ALREADY-JOINED (any
 * port-join / IPv6 bracketing is the caller's concern), there is NO env read and NO
 * scheme-in-host detection (those stay consumer glue). It mirrors the sdk/go
 * WBADirectoryURL oracle byte-for-byte, locked by the tri-replayed
 * wba-url-vectors.json corpus. */
export function wbaDirectoryURL(scheme: string, host: string): string {
	const s = scheme === "" ? "https" : scheme;
	return `${s}://${host}${WBA_DIRECTORY_PATH}`;
}

export type WellKnownManifest = ReturnType<typeof WellKnownManifestSchema.parse>;

export type WBAFile = ReturnType<typeof WBAFileSchema.parse>;

export type KeyRevocationList = ReturnType<typeof KeyRevocationListSchema.parse>;

export type License = ReturnType<typeof LicenseSchema.parse>;

/** The URL of `host`'s well-known manifest, which is always read over https. */
export function manifestURL(host: string): string {
	return `https://${host}${WellKnownPath}`;
}

/** GET a manifest and decode it, leniently: no media type, no strict check. Resolves to
 * the text, decoded as UTF-8 once (the registration-requirements reader slices a member
 * out of it to compile from the bytes as served), and its JSON value. A body that is not
 * JSON throws DirectoryUnavailable. No member is read here: each caller applies the
 * version gate first, under its own verdict. */
export async function fetchManifest(fetchFn: FetchLike, url: string): Promise<{ text: string; doc: unknown }> {
	const fetched = await fetchDocument(fetchFn, url);
	const text = decodeUtf8(fetched.body);
	try {
		return { text, doc: JSON.parse(text) };
	} catch (err) {
		throw new DirectoryUnavailable(`manifest decode ${url}`, { cause: err });
	}
}

/** GET `url`, with no redirect, and decode the body as a key set (wbaFileOf). The media type
 * must be WBA_DIRECTORY_MEDIA_TYPE. The file returned lists every key the directory lists that
 * the one JWK decoder accepts: a response signature, present or not, is not read. The one read
 * of a directory the WBA key resolver and the offer-directory fetch share, so the two never
 * drift. Every failure throws DirectoryUnavailable: a 404 as its subclass DocumentNotFound,
 * and any 3xx as its subclass RedirectRefused. */
export async function fetchWBAFile(fetchFn: FetchLike, url: string): Promise<WBAFile> {
	const fetched = await fetchDocument(fetchFn, url, { noRedirect: true });
	if (fetched.mediaType !== WBA_DIRECTORY_MEDIA_TYPE) {
		throw new DirectoryUnavailable(`wba directory ${url}`, {
			cause: new MediaTypeRefused(`${url} was served with ${JSON.stringify(fetched.mediaType ?? "")}`),
		});
	}
	return wbaFileOf(fetched);
}

/** A WBA directory decoded as a key set: its members other than `keys` as WBAFileSchema
 * decodes them, leniently (an unknown member is a newer minor version), and each key on its
 * own through the one JWK decoder (decodeJwk). A key that does not parse, such as one whose
 * `x` is not a string, or that the decoder refuses is left out, and the directory's other keys
 * still count. A body that is not a JSON object, a `keys` member that is not an array, or
 * another member that does not decode is not a key set: DirectoryUnavailable caused by the
 * document_unavailable refusal, so none of its keys counts. */
function wbaFileOf(fetched: Fetched): WBAFile {
	let members: unknown;
	try {
		members = JSON.parse(decodeUtf8(fetched.body));
	} catch (err) {
		throw notAKeySet(fetched, err);
	}
	if (typeof members !== "object" || members === null || Array.isArray(members)) {
		throw notAKeySet(fetched, "the body is not a JSON object");
	}
	const { keys, ...rest } = members as { keys?: unknown };
	if (keys !== undefined && keys !== null && !Array.isArray(keys)) {
		throw notAKeySet(fetched, "keys is not an array");
	}
	let file: WBAFile;
	try {
		file = WBAFileSchema.parse(rest);
	} catch (err) {
		throw notAKeySet(fetched, err);
	}
	const kept = (keys ?? []).flatMap((entry: unknown) => decodeJwk(entry)?.key ?? []);
	return { ...file, keys: kept };
}

/** The failure of a fetched directory that is not a key set. */
function notAKeySet(fetched: Fetched, why: unknown): DirectoryUnavailable {
	return new DirectoryUnavailable(`wba directory decode ${fetched.url}`, {
		cause: new RefusalError("document_unavailable", `decode: ${String(why)}`, { cause: why }),
	});
}

/** GET `url` and decode the body as a KeyRevocationList, leniently. Every failure throws
 * DirectoryUnavailable; the WBA resolver's revocation refresh contains it and keeps the
 * snapshot it holds. */
export async function fetchRevocationList(fetchFn: FetchLike, url: string): Promise<KeyRevocationList> {
	return lenient(await fetchDocument(fetchFn, url), KeyRevocationListSchema, "revocation list decode");
}

function lenient<T>(fetched: Fetched, schema: { parse(v: unknown): T }, what: string): T {
	try {
		return schema.parse(JSON.parse(decodeUtf8(fetched.body)));
	} catch (err) {
		throw new DirectoryUnavailable(`${what} ${fetched.url}`, { cause: err });
	}
}

// --- the checks a public reader applies ------------------------------------------------

export const MANIFEST: DocumentKind<WellKnownManifest> = {
	strict: WELL_KNOWN_MANIFEST_STRICT,
	schema: WellKnownManifestSchema,
	mediaType: MANIFEST_MEDIA_TYPE,
	versionGate: true,
};

export const WBA_DIRECTORY: DocumentKind<WBAFile> = {
	strict: WBA_FILE_STRICT,
	schema: WBAFileSchema,
	mediaType: WBA_DIRECTORY_MEDIA_TYPE,
	versionGate: false,
};

export const REVOCATION_LIST: DocumentKind<KeyRevocationList> = {
	strict: KEY_REVOCATION_LIST_STRICT,
	schema: KeyRevocationListSchema,
	mediaType: undefined,
	versionGate: false,
};

// ignoreBOM: false is the default, spelled out for the Workers runtime types.
const UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

/**
 * accept checks a fetched document as `kind` and parses it, or throws: the media type
 * the protocol names, if any; the body as JSON; the manifest's `ver`; the strict schema
 * and cross-field rules. The body is read only when served as this document, and the
 * manifest's other members only under a recognised `ver`, which decides what they mean.
 * Pure: the document-check corpus replays it with the bytes and the label it carries, so
 * the three languages answer one document with one verdict.
 */
export function accept<T>(kind: DocumentKind<T>, fetched: Fetched): Document<T> {
	if (kind.mediaType !== undefined && fetched.mediaType !== kind.mediaType) {
		const served = fetched.mediaType === undefined ? "no media type" : JSON.stringify(fetched.mediaType);
		throw new MediaTypeRefused(`${fetched.url} was served with ${served}, not "${kind.mediaType}"`);
	}
	let payload: unknown;
	try {
		payload = JSON.parse(UTF8.decode(fetched.body));
	} catch (err) {
		throw new DirectoryUnavailable(`decode ${fetched.url}`, {
			cause: new RefusalError("document_unavailable", `decode: ${String(err)}`, { cause: err }),
		});
	}
	if (kind.versionGate) {
		const ver = typeof payload === "object" && payload !== null ? (payload as { ver?: unknown }).ver : undefined;
		const refusal = manifestVersionRefusal(ver);
		if (refusal !== undefined) throw new ManifestVersionRefused(refusal.message, { cause: refusal });
	}
	checkStrictOf(payload, kind.strict);
	const parsed = parseWire<T>(kind.schema, payload);
	if (!parsed.success) {
		// A value the schema leaves to the parse, such as a timestamp that is not RFC 3339,
		// is the document breaking its message all the same. The model also names an enum
		// by its value name, so an enum written as its number, which the schema admits and
		// the Go reader accepts, is refused here.
		throw new StrictViolation(kind.strict.message, "the generated model refused the document");
	}
	return { message: parsed.data, mediaType: fetched.mediaType, url: fetched.url, body: fetched.body };
}

/**
 * readManifest fetches and checks `domain`'s /.well-known/fora.json.
 *
 * The media type must be application/json, the body JSON, `ver` a recognised major
 * version, and the document must pass the strict WellKnownManifest schema and
 * cross-field rules. The body is read only when served as this document, and other
 * members only under a recognised `ver`, which decides what they mean.
 *
 * Throws an invalid_host RefusalError when `domain` is not a host as the wire carries one
 * (isBareDomain; a port is allowed), before anything is dialled; DirectoryUnavailable when
 * the fetch fails or the body is not JSON (its subclass DocumentNotFound for a 404);
 * MediaTypeRefused; ManifestVersionRefused; and StrictViolation.
 */
export async function readManifest(domain: string, opts: ReadDocumentOptions): Promise<Document<WellKnownManifest>> {
	if (!isBareDomain(domain)) throw invalidHost(domain, "not a bare domain");
	const fetched = await fetchDocument(opts.fetch, manifestURL(domain));
	return accept(MANIFEST, fetched);
}

/**
 * readWBADirectory fetches and checks a WBA key directory. `urlOrDomain` is the
 * directory's full URL, or a bare host whose directory is read from
 * https://host/.well-known/http-message-signatures-directory.
 *
 * The directory is fetched with no redirect: a redirect fails the fetch. The media type
 * must be application/http-message-signatures-directory+json and the body must pass the
 * strict WBAFile schema and the cross-field rules. A response signature, present or not,
 * is not read. Key validity windows and revocation are not evaluated: that is the WBA key
 * resolver's job, and a directory listing an expired key is still a well-formed directory.
 * Throws an Error for a value that is neither a URL nor a bare host; DirectoryUnavailable
 * (its subclasses DocumentNotFound for a 404 and RedirectRefused for any 3xx);
 * MediaTypeRefused; and StrictViolation.
 */
export async function readWBADirectory(urlOrDomain: string, opts: ReadDocumentOptions): Promise<Document<WBAFile>> {
	let url = urlOrDomain;
	if (!urlOrDomain.includes("://")) {
		if (!isBareHost(urlOrDomain)) throw invalidHost(urlOrDomain, "neither a URL nor a bare host");
		url = wbaDirectoryURL("", urlOrDomain);
	}
	const fetched = await fetchDocument(opts.fetch, url, { noRedirect: true });
	return accept(WBA_DIRECTORY, fetched);
}

/**
 * readRevocationList fetches and checks the key revocation list at `url`, a directory's
 * revocation_url. The protocol names no media type for this document, so the label is
 * reported and not checked. The body must pass the strict KeyRevocationList schema and
 * the cross-field rules. Whether `url` is anchored to the directory's host is the caller's
 * question: the WBA key resolver skips a list that is not. Throws DirectoryUnavailable
 * (its subclass DocumentNotFound for a 404) and StrictViolation.
 */
export async function readRevocationList(url: string, opts: ReadDocumentOptions): Promise<Document<KeyRevocationList>> {
	return accept(REVOCATION_LIST, await fetchDocument(opts.fetch, url));
}

/**
 * readLicenseDocument fetches the document `license.uri` names and verifies it against
 * `license.uri_digest`.
 *
 * The license itself is checked first, against the strict License schema and its
 * cross-field rules, so a uri without a digest, or a digest whose method is not sha256,
 * sha384 or sha512, is refused before anything is dialled. The fetched bytes are then
 * hashed with the digest's method and compared with it. The protocol names no media type
 * for a license document, so the label is reported and not checked. A uri with a scheme
 * other than https, such as a data-labels identifier that is not a URL, is refused by the
 * scheme guard and reported as DirectoryUnavailable: it names a document, not a place to
 * fetch one.
 *
 * Throws an Error when the license carries no uri; StrictViolation; DirectoryUnavailable
 * (its subclass DocumentNotFound for a 404); and DigestMismatch.
 */
export async function readLicenseDocument(license: License, opts: ReadDocumentOptions): Promise<LicenseDocument> {
	if (license.uri === undefined || license.uri === "") {
		throw new Error("license carries no uri: there is no document to read");
	}
	// Through JSON, as it travels: a member set to undefined is an absent member.
	checkStrictOf(JSON.parse(JSON.stringify(license)), LICENSE_STRICT);
	const fetched = await fetchDocument(opts.fetch, license.uri);
	return verifyDigest(license.uri_digest ?? "", fetched);
}
