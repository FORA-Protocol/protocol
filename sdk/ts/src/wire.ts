// Wire constants shared across the SDK — TS port of the sdk/go oracle
// (helpers/constants.go + core/requestid.go). Encoding is negotiated per hop via
// Content-Type: application/proto for binary, application/json for
// canonical proto-JSON. The Go layer splits RequestIDHeader across
// helpers/constants.go and core/requestid.go; the single TS module exposes them
// all once. Pinned to wire-constants-vectors.json.
//
// Also home to the pure receive-side rule for WellKnownManifest.ver, so the
// constant and the check that reads it sit together.

import * as generated from "../../../gen/ts/wire/version.ts";
import { RefusalError } from "./refusal.ts";

/** ContentTypeProto is the Content-Type for binary protobuf bodies. */
export const ContentTypeProto = "application/proto";
/** ContentTypeJSON is the Content-Type for canonical proto-JSON bodies. */
export const ContentTypeJSON = "application/json";
/** ConnectProtocolVersionHeader carries the Connect unary protocol version. */
export const ConnectProtocolVersionHeader = "Connect-Protocol-Version";
/** ConnectProtocolVersion is the only Connect protocol version FORA speaks. */
export const ConnectProtocolVersion = "1";
/**
 * ProtocolVersion is the FORA protocol version stamped on the `ver` field of
 * every FORA message — NOT the Connect transport version above. It re-exports
 * the constant buf generates (gen/ts/wire/version.ts) from the
 * (fora.v1.protocol_version) option of fora.proto, the one place the value is
 * written; receivers treat `ver` as advisory. The /.well-known/fora.json
 * document carries its own version in a separate namespace, which this constant
 * does NOT supply — that is WellKnownManifestVersion.
 */
export const ProtocolVersion = generated.ProtocolVersion;
/**
 * WellKnownManifestVersion is the version of the /.well-known/fora.json DOCUMENT
 * layout, stamped on WellKnownManifest.ver by every party that serves one. It
 * re-exports the constant buf generates from the
 * (fora.v1.well_known_manifest_version) option of fora.proto. A namespace
 * separate from ProtocolVersion and never derived from it: a change to the
 * manifest layout bumps both numbers, a protocol change that leaves the
 * manifest untouched bumps only ProtocolVersion. The receive-side check a
 * manifest reader applies is manifestVersionRefusal.
 */
export const WellKnownManifestVersion = generated.WellKnownManifestVersion;
/** RequestIDHeader correlates a request across services and the edge. */
export const RequestIDHeader = "X-Request-ID";
/**
 * SignatureAgentHeader carries the Web Bot Auth Signature-Agent dictionary: one member
 * per signature, <label>="https://<host>/.well-known/http-message-signatures-directory",
 * naming the key directory that signature's keyid is resolved in.
 */
export const SignatureAgentHeader = "Signature-Agent";
/** WBATag is the RFC 9421 tag parameter every Web Bot Auth request signature carries. */
export const WBATag = "web-bot-auth";
/** DirectoryResponseTag is the tag a key directory's response signature carries
 * (WG-01 Appendix B.1). */
export const DirectoryResponseTag = "http-message-signatures-directory";
/**
 * AcceptSignatureHeader is the RFC 9421 §5.1 field a verifier answers with when it
 * refuses a signature for a missing component or a form it does not accept, naming what
 * it requires (WG-01 §5.3). Its value for a FORA RPC is acceptSignature().
 */
export const AcceptSignatureHeader = "Accept-Signature";

/**
 * Header carrying the fetcher's raw Ed25519 public key on a PoP GET. Canonical
 * (Go) casing; HTTP field names are case-insensitive, so lookups lowercase it —
 * see `AGENT_KEY_HEADER` in `pop.ts`, which derives from this rather than
 * restating the string.
 */
export const AgentKeyHeader = "X-FORA-Agent-Key";

/**
 * Path of the discovery document on every Exchange host. The one bootstrap
 * coordinate: a client holding only a hostname fetches
 * `{scheme}://{host}${WellKnownPath}` to learn the endpoint and the keys, so the
 * three SDKs agreeing on it is the precondition for interop, not a tidiness
 * concern.
 * `WellKnownManifestVersion` versions the document's content; `WellKnownPath`
 * specifies where it is served.
 */
export const WellKnownPath = "/.well-known/fora.json";

/**
 * Edge discovery header pointing an agent the edge refused with 403 at the
 * publisher's manifest: the absolute URL of its `/.well-known/fora.json`. See
 * "Edge discovery headers" in fora.proto, and `parseDiscoveryHint`.
 */
export const ContentRulesHeader = "X-Content-Rules";

/**
 * Edge discovery header naming, on the same 403, one Exchange that sells the
 * content directly, as a bare domain in the form of Offer.exchange. An
 * optimisation over `ContentRulesHeader` and never authorization: the manifest
 * stays the authority on who sells.
 */
export const ExchangeHeader = "X-FORA-Exchange";

const ASCII_DIGITS = /^[0-9]+$/;

/** The MAJOR run of a MAJOR.MINOR string, or undefined when `ver` is not one.
 * Both runs must be non-empty ASCII digits joined by exactly one dot; a missing
 * minor, a patch component, a leading "v", surrounding whitespace or a non-digit
 * is not a version this rule recognises. */
function parseMajor(ver: string): string | undefined {
	const dot = ver.indexOf(".");
	if (dot < 0) return undefined;
	const major = ver.slice(0, dot);
	const minor = ver.slice(dot + 1);
	if (!ASCII_DIGITS.test(major) || !ASCII_DIGITS.test(minor)) return undefined;
	return major;
}

function refused(message: string): RefusalError {
	return new RefusalError("unsupported_manifest_version", message);
}

/**
 * The receive-side rule for WellKnownManifest.ver, as a pure verdict.
 *
 * Returns undefined when the document is accepted — its MAJOR equals the major
 * of WellKnownManifestVersion, whatever the MINOR. Otherwise returns a RefusalError with the token
 * unsupported_manifest_version whose message is the reason: an unrecognised major, a value that is not MAJOR.MINOR, or an absent member
 * (undefined, null, or any non-string is how a missing `ver` arrives from
 * JSON.parse). Absent is refused because a document with no version is one whose
 * layout the reader cannot classify. Why a minor is accepted, and why the gate
 * runs before any other member is read and fails closed, is stated once on
 * WellKnownManifest.ver in the proto.
 *
 * The message names the value found so an operator can tell a version mismatch
 * from a network failure, clipped to MAX_ECHOED_VER characters: the body is read
 * up to 1 MiB and a refusal is never cached, so an unclipped echo would let a
 * hostile origin size every error. The three SDK languages pin this verdict to a
 * shared corpus. The error a resolver throws for a refusal is
 * ManifestVersionRefused.
 */
export function manifestVersionRefusal(ver: unknown): RefusalError | undefined {
	const acceptMajor = parseMajor(WellKnownManifestVersion);
	if (acceptMajor === undefined) {
		throw new Error(`WellKnownManifestVersion is not MAJOR.MINOR: ${WellKnownManifestVersion}`);
	}
	if (typeof ver !== "string" || ver === "") {
		return refused(`ver is absent, accept major ${acceptMajor}`);
	}
	const major = parseMajor(ver);
	if (major === undefined) {
		return refused(`ver ${JSON.stringify(echoVer(ver))} is not MAJOR.MINOR, accept major ${acceptMajor}`);
	}
	if (major !== acceptMajor) {
		return refused(`ver ${JSON.stringify(echoVer(ver))} has major ${major}, accept major ${acceptMajor}`);
	}
	return undefined;
}

/** How much of a refused `ver` an error message repeats. Go and Python clip at
 * the same length, so an operator reading three SDKs' logs sees the same prefix. */
const MAX_ECHOED_VER = 64;

function echoVer(ver: string): string {
	return ver.length <= MAX_ECHOED_VER ? ver : `${ver.slice(0, MAX_ECHOED_VER)}...`;
}
