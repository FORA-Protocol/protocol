// Typed error surface for the fetching resolver faces. The Go oracle uses
// errors.Is-DISTINCT sentinels (ErrKeyRevoked / ErrKeyExpired /
// ErrDirectoryUnavailable / ErrNoEndpoint / ErrUnknownKey) so a composite
// resolver can HALT on a fail-closed verdict rather than fall through as if the
// key were merely unknown. The TS port preserves that distinctness as distinct
// thrown classes. The SDK's own RequestKeyResolver faces still signal a plain
// miss with the `undefined` return (never a throw); UnknownKey below is the
// catchable class of that same verdict for consumers and composite stacks that
// need the error-shaped face Go and Python expose.

import { RefusalError } from "../src/refusal.ts";

/** Base of every resolver verdict. */
export class ResolverError extends Error {}

/** No key is known for the requested keyid/thumbprint (fall-through miss) —
 * the class face of Go `ErrUnknownKey` / Python `UnknownKeyError`. The SDK's
 * own resolver faces signal this verdict with an `undefined` return; the class
 * exists for consumers and fail-closed composite stacks that surface the miss
 * as a catchable error, keeping the taxonomy identical across all three SDKs. */
export class UnknownKey extends ResolverError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "UnknownKey";
	}
}

/** A document could not be fetched, returned non-200, or failed to decode: the
 * WBA identity directory, a well-known JWKS or manifest, a revocation list, or a
 * license document. DISTINCT from unknown-key so a
 * fail-closed composite halts on an outage instead of falling through. Two of its
 * failures say which: DocumentNotFound and RedirectRefused extend it, so
 * `instanceof DirectoryUnavailable` still matches both. */
export class DirectoryUnavailable extends ResolverError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "DirectoryUnavailable";
	}
}

/** The failure of a document that could not be read: the server answered a status that has
 * no narrower verdict, or the body is not the document's shape. A DirectoryUnavailable caused
 * by the document_unavailable refusal, which is in turn caused by `cause` when there is one:
 * the one place that failure is built, as Go builds it in documentUnavailable. */
export function documentUnavailable(detail: string, cause?: unknown): DirectoryUnavailable {
	const refusal = new RefusalError("document_unavailable", detail, cause === undefined ? undefined : { cause });
	return new DirectoryUnavailable(detail, { cause: refusal });
}

/** The server answered a document read with 404 Not Found: it serves no document at
 * that address. Every document read throws it: the key directory, the manifest, the
 * revocation list and the license document alike. Extends DirectoryUnavailable, so a
 * caller that handles an unavailable document handles this too. It states what the
 * server answered and no more: a document a party has yet to publish answers the same
 * way, so whether the absence is final is the caller's decision. Peer of Go
 * `ErrDocumentNotFound` / Python `DocumentNotFoundError`. */
export class DocumentNotFound extends DirectoryUnavailable {
	/** The shared reason token (sdk/parity/reasons.json) this error reports. */
	readonly reasonToken = "document_not_found";
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "DocumentNotFound";
	}
}

/** A key directory answered with a redirect: any 3xx status, or a response the
 * transport marks `redirected`, except a redirect whose Location does not parse, which
 * fails as a DirectoryUnavailable caused by the malformed_url refusal. A directory
 * answers 200 itself, because its address is the origin its signer committed to and a
 * redirect would hand key lookup to another one. A VERDICT on what the party serves,
 * like MediaTypeRefused, and it extends DirectoryUnavailable because the directory still
 * could not be read; the message names the read, never the Location. Only a key
 * directory read refuses a redirect outright: a manifest or revocation list read follows
 * up to five, and a hop it will not follow is a plain DirectoryUnavailable. Peer of Go
 * `ErrRedirectRefused` / Python `RedirectRefusedError`. */
export class RedirectRefused extends DirectoryUnavailable {
	/** The shared reason token (sdk/parity/reasons.json) this error reports. */
	readonly reasonToken = "redirect_refused";
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "RedirectRefused";
	}
}

/** The thumbprint is present in the directory host's current revocation snapshot. */
export class KeyRevoked extends ResolverError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "KeyRevoked";
	}
}

/** The key exists but `now` falls outside its [not_before, not_after) window. */
export class KeyExpired extends ResolverError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "KeyExpired";
	}
}

/** The key resolved, but its directory declares a revocation_url on its own host whose
 * list has never been read (unreachable, or not served as a list), so revocation was NEVER
 * EVALUATED. DISTINCT from KeyRevoked ("evaluated and revoked"). Every resolver that
 * reads a directory throws it: no option turns the screening off. A revocation_url on
 * another host names no channel, since a list named anywhere else revokes nothing, so it
 * never causes this. Its cause is the RefusalError whose token is revocation_unevaluated. */
export class RevocationUnevaluated extends ResolverError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, { cause: new RefusalError("revocation_unevaluated", message), ...options });
		this.name = "RevocationUnevaluated";
	}
}

/** A well-known manifest was fetched and decoded, but advertises no endpoint.
 * DISTINCT from DirectoryUnavailable: the manifest is reachable, simply inert.
 * createWellKnownEndpointResolver also throws it, before anything is dialled, for a host
 * its allow overlay rejects. That is final, so the client reports it as not sent. */
export class NoEndpoint extends ResolverError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "NoEndpoint";
	}
}

/** A well-known manifest was read and advertises an endpoint this resolver will
 * not hand back: one on a host or port unrelated to the domain that served the
 * manifest, or one carrying userinfo.
 *
 * DISTINCT from NoEndpoint and from DirectoryUnavailable because it is a VERDICT
 * — the Exchange answered, and the answer is not usable. A caller that classifies
 * retryability reads this as final rather than as something to try again in a
 * moment. */
export class EndpointRefused extends ResolverError {
	/** The shared reason token (sdk/parity/reasons.json) this error reports. */
	readonly reasonToken = "endpoint_refused";
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "EndpointRefused";
	}
}

/** The deployment's allow overlay excluded this Exchange domain before anything was
 * dialled — the class face of Go `ErrExchangeNotPermitted` / Python
 * `ExchangeNotPermittedError`. It says nothing about whether the Exchange exists
 * or answers, only that this deployment declined to ask, so the remedy is a
 * configuration change rather than a retry. */
export class ExchangeNotPermitted extends ResolverError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "ExchangeNotPermitted";
	}
}

/** The document served at the domain's well-known path describes some other role
 * — the class face of Go `ErrManifestNotExchange` / Python
 * `ManifestNotExchangeError`. Registration requirements are an Exchange's to
 * publish, so a manifest claiming to be an agent, a broker or a publisher is
 * refused rather than read for members it has no business carrying. A manifest
 * naming no role at all is refused the same way: the field is required by the
 * contract, and reading silence as assent would make the check advisory. */
export class ManifestNotExchange extends ResolverError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "ManifestNotExchange";
	}
}

/** The document arrived and this reader cannot use it — the class face of Go
 * `ErrManifestUnusable` / Python `ManifestUnusableError`. A VERDICT and not a
 * failed read: the bytes were served, and the next attempt gets the same ones, so
 * a caller told to retry retries forever.
 *
 * The SDK's own requirements reader throws it for exactly ONE thing: a document
 * whose version it cannot classify. That is the contract's own first question about
 * this document, asked before any other member is read, and a layout no reader can
 * classify is not a disappointment about one member — it is the whole document being
 * unreadable for what a registration owes.
 *
 * The other two ways a manifest can disappoint that reader stay deliberate
 * non-errors: a member carrying a type the contract does not admit reads as ABSENT,
 * because the projection is shared with the endpoint and key faces, and a document
 * that does not parse at all is a transport failure.
 *
 * It is ALSO the word for a reader stricter than the SDK's own, which is why the
 * seam admits it at all: that seam is injectable, and a reader validating the whole
 * document — or applying a version rule narrower than this one — has to be able to
 * say its refusal is final.
 *
 * Deliberately NOT `ManifestVersionRefused`, which belongs to the endpoint seam. The
 * two vocabularies are disjoint: that one answers whether an endpoint may be dialled,
 * this one whether a document can be read for what a registration owes. */
export class ManifestUnusable extends ResolverError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "ManifestUnusable";
	}
}

/** A /.well-known/fora.json was fetched and parsed but carries a
 * WellKnownManifest.ver this resolver does not accept: an unrecognised major
 * version, a value that is not MAJOR.MINOR, or no version at all. The rule is
 * manifestVersionRefusal in src/wire.ts.
 *
 * Like EndpointRefused it is a VERDICT — final, not a transport failure to
 * retry — and it is never cached. The gate runs before any other member of the
 * document is read, for the reason stated once on WellKnownManifest.ver in the
 * proto. */
export class ManifestVersionRefused extends ResolverError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "ManifestVersionRefused";
	}
}

/** A document was served under a media type other than the one the protocol names
 * for it: application/json for /.well-known/fora.json and
 * application/http-message-signatures-directory+json for the WBA directory. A VERDICT
 * on what the party publishes, never worth retrying. The document readers throw it;
 * the WBA key resolver and the offer-directory fetch check the directory's label too and
 * report a wrong one as DirectoryUnavailable, carrying this as its cause. Peer of Go
 * `ErrMediaTypeRefused` / Python `MediaTypeRefusedError`. */
export class MediaTypeRefused extends ResolverError {
	/** The shared reason token (sdk/parity/reasons.json) this error reports. */
	readonly reasonToken = "media_type_refused";
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "MediaTypeRefused";
	}
}

/** The bytes served at License.uri do not hash to License.uri_digest. The digest is
 * covered by the offer signature, so a mismatch means the document changed after the
 * offer was signed, or the server answering is not the one the offer named. A
 * VERDICT, never retried. Peer of Go `ErrDigestMismatch` / Python
 * `DigestMismatchError`. */
export class DigestMismatch extends ResolverError {
	/** The shared reason token (sdk/parity/reasons.json) this error reports. */
	readonly reasonToken = "digest_mismatch";
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "DigestMismatch";
	}
}

/** A key directory whose response is not signed by every key it lists. No reader throws
 * it: a FORA verifier does not check a directory's response signature, so readWBADirectory
 * no longer does. It is kept so code that catches it still compiles. Peer of Go
 * `ErrDirectoryResponseUnsigned`.
 * @deprecated No reader throws it: a key directory's response signature is not checked. */
export class DirectoryResponseUnsigned extends ResolverError {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = "DirectoryResponseUnsigned";
	}
}
