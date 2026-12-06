// sdk/ts framework-agnostic RFC 9421 single-signature SERVER-verify face under the Web
// Bot Auth profile — the verify sibling of core/sign-request.ts and the TS port of
// sdk/go/connectserver's verify path over helpers/verify.go. Where
// hono/middleware.ts::foraVerify is the edge delivery-proof path (self-verifying, no
// resolver) and core/verifier.ts is OFFER verify (JCS), this is the request-verify a
// Broker/Exchange built in TS wires behind its framework: it parses the inbound
// Signature-Input/Signature, enforces the profile and the FORA RPC covered set,
// resolves the keyid in the key directory the signature's own Signature-Agent member
// names through an INJECTED resolver (the SDK owns no keys), runs the two-phase replay
// check over an INJECTED store (the SDK owns no replay state), reads time through an
// INJECTED clock (the SDK owns no wall clock), and returns a VERDICT — never throws.
//
// The first signature in header order is the one judged; a request carrying several is
// the multisig sibling's (core/verify-multisig-request.ts). The reject reasons are the
// two the single-signature surface produces (connectserver classify.go
// RejectReason.String()): "signature" (the default — a bad signature, expiry, an
// unresolvable key, a tampered covered field, a missing component, a refused form) and
// "replay".

import { stdBase64 } from "../src/base64url.ts";
import { type ParsedSignature, parseSignatureHeaders } from "./multisig-parse.ts";
import { type RequestKeyResolver, readHeader, verifiableRequest, verifyParsedSignature } from "./verify-signature.ts";
import { acceptSignatureFor, type Refusal } from "./wba.ts";

export type { ParsedSignature } from "./multisig-parse.ts";
export {
	ed25519Verify,
	type RequestKeyResolver,
	readHeader,
	type SignatureChecks,
	type VerifiableRequest,
	type VerifiedSignature,
	verifiableRequest,
	verifyParsedSignature,
} from "./verify-signature.ts";
export {
	acceptSignature,
	type Checked,
	type ComponentParam,
	type CoveredComponent,
	ENTITLEMENT_COVERED,
	type Refusal,
} from "./wba.ts";

/**
 * The classified reject reason (connectserver classify.go RejectReason.String()).
 * SINGLE-SIG surface: "signature" (the default — authenticity/freshness/key/covered-set
 * and profile failures) and "replay".
 */
export type RejectReason = "signature" | "replay";

/**
 * The injected replay-nonce store (mirrors Go core.ReplayStore). The SDK ships NO
 * default — replay state lives entirely in the injected implementation.
 * `seenNonce` is the read-only first phase; `seenOrAdd` is the commit phase
 * (resolves true if the nonce was already present).
 */
export interface ReplayStore {
	seenNonce(nonce: string): Promise<boolean>;
	seenOrAdd(nonce: string): Promise<boolean>;
}

/**
 * The request headers a server-verify reads.
 *
 * Lowercased keys are the convention and the members below spell them that way, but
 * every name is matched case-insensitively and repeated spellings of one name are
 * JOINED before the base is rebuilt — the wire has one field per name however an
 * object spells it. Declared as a type alias rather than an interface because only a
 * type alias gets the implicit index signature that lets a value of this type reach
 * readHeader's `Record<string, string | undefined>` parameter; an interface is open to
 * declaration merging and TypeScript withholds it.
 *
 * Every member is optional so an ABSENT header is distinguishable from an empty one. A
 * request with no Signature-Input or Signature is unsigned and is answered with
 * Accept-Signature. A covered header the request does not carry cannot be
 * reconstructed, and defaulting it to "" would invent a value the signer may never have
 * bound; the oracle draws the same line by reading headers with Values rather than Get.
 * See docs/design-history.md, "A covered header the peer never receives is not bound".
 */
export type VerifyRequestHeaders = {
	"content-digest"?: string;
	"signature-input"?: string;
	signature?: string;
	authorization?: string;
	/** The Signature-Agent dictionary naming each signer's key directory. */
	"signature-agent"?: string;
	/**
	 * The entitlement-token header (mirrors Go entitlementHeaderLower). When present, the
	 * covered set MUST commit to it; omit/empty when the request carries no entitlement.
	 * Format-neutral — JWT/opaque token; coverage is enforced, contents are not.
	 */
	"x-entitlement-token"?: string;
};

/** Inputs for verifyRequestServer — the request material plus the injected boundary. */
export interface VerifyRequestServerInput {
	method: string;
	url: string;
	body: Uint8Array<ArrayBuffer>;
	headers: VerifyRequestHeaders;
	resolve: RequestKeyResolver;
	/** Omit to disable replay detection (verify-only), matching Go WithReplayStore-absent. */
	replayStore?: ReplayStore;
	/** Injected clock returning unix seconds — verify reads time ONLY through this. */
	now: () => number;
	/**
	 * The per-signature lifetime clamp in SECONDS (mirrors Go
	 * VerifyOptions.MaxSignatureAge). When > 0, a signature whose declared window
	 * (expires − created) EXCEEDS this is rejected as "signature"; the bound is
	 * inclusive (a window exactly equal to it is accepted). 0/undefined = unbounded.
	 */
	maxSignatureAge?: number;
}

/** The returned verdict: valid with what the signature proved, or invalid with the
 * classified reason. */
export interface VerifyVerdict {
	valid: boolean;
	reason?: RejectReason;
	/**
	 * The finer refusal behind reason "signature", for the two refusals Go
	 * helpers.VerifyRequest reports with a typed error and Python verify_request with the
	 * same reason token: "unsupported_alg", an alg other than ed25519, an empty alg
	 * included (Go ErrUnsupportedAlgorithm); "missing_component", a required component
	 * the signature does not cover (Go MissingComponentError). Unset for every other
	 * refusal, and for a replay.
	 */
	refusal?: "unsupported_alg" | "missing_component";
	/** The lowercase name of the component the signature omits, set when refusal is
	 * "missing_component" (Go MissingComponentError.Component); unset otherwise. */
	missingComponent?: string;
	/** The keyid of the verified signature. */
	keyid?: string;
	/** The https origin of the verified signer's key directory: the value of the
	 * Signature-Agent member the signature covers, the directory its keyid was resolved
	 * in. It is covered, so it is signed. */
	signatureAgent?: string;
	/**
	 * The Accept-Signature value (RFC 9421 §5.1, WG-00 §5.3) a refusal is answered with,
	 * naming the components and form the verifier requires. Set when the request carried
	 * no signature, a signature omitted a required component, its tag was missing or
	 * wrong, its Signature-Agent was in a form the profile refuses, or the member it
	 * covers is not an https origin; unset for every other refusal. A server sets it on
	 * its 401 as the AcceptSignatureHeader field.
	 */
	acceptSignature?: string;
}

// The replay nonce mirrors connectserver.replayNonce: keyid + NUL +
// STANDARD-base64(signature bytes), so neither part can forge the boundary and
// the value is independent of incidental wire whitespace.
function replayNonce(keyid: string, sigBytes: Uint8Array<ArrayBuffer>): string {
	return `${keyid}\u0000${stdBase64(sigBytes)}`;
}

/** finerRefusal is the part of a refusal the public verdict reports beside reason
 * "signature": the unsupported alg, or the missing component and its name. */
function finerRefusal(refusal: Refusal): Pick<VerifyVerdict, "refusal" | "missingComponent"> {
	if (refusal.kind === "unsupported_alg") return { refusal: "unsupported_alg" };
	if (refusal.kind === "missing_component") {
		return { refusal: "missing_component", missingComponent: refusal.component };
	}
	return {};
}

/** rejected maps a refusal onto the public verdict: reason "signature", the finer
 * refusal when there is one, and the Accept-Signature value when the refusal earns one. */
function rejected(refusal: Refusal): VerifyVerdict {
	const accept = acceptSignatureFor(refusal);
	return {
		valid: false,
		reason: "signature",
		...finerRefusal(refusal),
		...(accept !== undefined ? { acceptSignature: accept } : {}),
	};
}

/**
 * Verify an inbound FORA request's first signature; return a reason-tagged verdict.
 *
 * Mirrors the Go connectserver verify order: the profile and covered-set checks → the
 * created/expires window → content-digest → key resolution in the signature's own
 * directory → Ed25519 over the rebuilt base → two-phase replay. Every
 * authenticity/freshness/key/covered-set/form failure collapses to "signature" (the Go
 * default branch), with an unsupported alg or a missing component named in `refusal`
 * and `missingComponent`; a replayed signature is "replay". Keys resolve ONLY through
 * `resolve`; replay state lives ONLY in `replayStore` when supplied; time is read ONLY
 * through `now`.
 */
export async function verifyRequestServer(input: VerifyRequestServerInput): Promise<VerifyVerdict> {
	const parsed = parseSignatureHeaders(
		readHeader(input.headers, "signature-input"),
		readHeader(input.headers, "signature"),
	);
	if (!parsed.ok) return rejected(parsed.refusal);
	const sig = parsed.value[0] as ParsedSignature;
	const req = verifiableRequest(input.method, input.url, input.body, input.headers);
	const nowSec = Math.floor(input.now());
	const verified = await verifyParsedSignature(req, sig, parsed.value.length, {
		resolve: input.resolve,
		nowSec,
		maxSignatureAge: input.maxSignatureAge,
	});
	if (!verified.ok) return rejected(verified.refusal);

	if (input.replayStore) {
		// Two-phase (read-only Seen, then SeenOrAdd) mirrors connectserver.verify so a
		// part-way rejection never burns the nonce (single-sig: one signature).
		const nonce = replayNonce(sig.keyid, sig.signature);
		if (await input.replayStore.seenNonce(nonce)) return { valid: false, reason: "replay" };
		if (await input.replayStore.seenOrAdd(nonce)) return { valid: false, reason: "replay" };
	}

	return { valid: true, keyid: verified.value.keyid, signatureAgent: verified.value.directory };
}
