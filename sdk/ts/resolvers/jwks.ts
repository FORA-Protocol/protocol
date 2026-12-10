// JWKS decode for the well-known KEY document. The publisher's key set is the
// kid-carrying RFC 7517 subset `{"keys":[{"kid","kty":"OKP","crv":"Ed25519","x":"<base64url>"}]}`,
// a JWK Set with no generated wrapper message.
//
// Each key is decided on its own: it is parsed as a JsonWebKey through the wire-policy
// seam and decoded through the one JWK decoder the directory readers share
// (wbaPublicKey). A key that does not parse, that the decoder refuses, or that has no kid
// is skipped, survivors are keyed by kid, and the set's other keys still resolve.

import { parseWire } from "../../../gen/ts/wire/base.ts";
import { JsonWebKeySchema } from "../../../gen/ts/wire/schemas.ts";
import { wbaPublicKey } from "./wba-keys.ts";

/** One key of the set as JsonWebKeySchema decodes it, the type wbaPublicKey is then
 * checked to accept. */
type DecodedJwk = ReturnType<typeof JsonWebKeySchema.parse>;

/** Extract the Ed25519 public keys (keyed by kid) from a parsed JWKS doc, each key
 * decided on its own. */
export function ed25519KeysFromJwks(doc: unknown): Map<string, Uint8Array> {
	const out = new Map<string, Uint8Array>();
	const keys = typeof doc === "object" && doc !== null ? (doc as { keys?: unknown }).keys : undefined;
	if (!Array.isArray(keys)) return out;
	for (const entry of keys) {
		const parsed = parseWire<DecodedJwk>(JsonWebKeySchema, entry);
		if (!parsed.success) continue;
		const pub = wbaPublicKey(parsed.data);
		if (pub && parsed.data.kid) out.set(parsed.data.kid, pub);
	}
	return out;
}
