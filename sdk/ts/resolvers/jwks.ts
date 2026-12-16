// The reads every key set shares: the one split of a JWK Set as served (splitKeySet), which
// the WBA directory read and the well-known KEY document's read both take, and the
// extraction of the KEY document's keys. The publisher's key set is the kid-carrying RFC 7517
// subset `{"keys":[{"kid","kty":"OKP","crv":"Ed25519","x":"<base64url>"}]}`, a JWK Set with
// no generated wrapper message.
//
// Each key is decided on its own, through the one JWK decoder the directory readers share
// (decodeJwk). A key that does not parse, that the decoder refuses, or that has no kid is
// skipped, survivors are keyed by kid, and the set's other keys still resolve.

import { documentUnavailable } from "./errors.ts";
import { decodeJwk } from "./wba-keys.ts";

/** Split a JWK Set as served: its members other than `keys`, for the reader to decode as its
 * message, and its keys raw, one at a time, for the reader to decide each key on its own, as
 * Go's decodeKeySet does. A body that is not a JSON object, or a `keys` member that is not an
 * array, is not a key set: documentUnavailable, so none of its keys counts. */
export function splitKeySet(body: string, url: string): { members: Record<string, unknown>; keys: unknown[] } {
	let doc: unknown;
	try {
		doc = JSON.parse(body);
	} catch (err) {
		throw documentUnavailable(`decode ${url}`, err);
	}
	if (typeof doc !== "object" || doc === null || Array.isArray(doc)) {
		throw documentUnavailable(`decode ${url}: the body is not a JSON object`);
	}
	const { keys, ...members } = doc as Record<string, unknown>;
	if (keys === undefined || keys === null) return { members, keys: [] };
	if (!Array.isArray(keys)) throw documentUnavailable(`decode ${url} keys: not an array`);
	return { members, keys };
}

/** The Ed25519 public keys of a JWK Set's keys (splitKeySet), keyed by kid, each key decided
 * on its own. */
export function ed25519KeysFromJwks(keys: readonly unknown[]): Map<string, Uint8Array> {
	const out = new Map<string, Uint8Array>();
	for (const entry of keys) {
		const decoded = decodeJwk(entry);
		if (decoded?.key.kid) out.set(decoded.key.kid, decoded.pub);
	}
	return out;
}
