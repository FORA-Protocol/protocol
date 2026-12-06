// What a request verify face reads a request with and judges one of its signatures by:
// the header lookup and the per-signature chain. verify-request.ts
// (the first signature, with replay) and verify-multisig-request.ts (every signature)
// both compose it, and verify-request.ts publishes it.

import { utf8Bytes } from "../src/base64url.ts";
import { verifyEd25519 } from "../src/ed25519.ts";
import { ED25519_PUBLIC_KEY_BYTES } from "../src/ed25519-key.ts";
import { WBATag } from "../src/wire.ts";
import { algAccepted, type ParsedSignature } from "./multisig-parse.ts";
import { buildSignatureBase, ComponentUnavailable, contentDigest, requestComponentValue } from "./sign-request.ts";
import { type Checked, ENTITLEMENT_COVERED, REQUIRED_RPC_COMPONENTS, type Refusal, signatureDirectory } from "./wba.ts";

/** A created timestamp may not lead the verifier clock by more than this many seconds, in a
 * request signature, a proof of possession and a directory response alike (mirrors Go
 * helpers.maxFutureSkew = 300s). There is no option to raise it. */
export const MAX_FUTURE_SKEW_SEC = 300;

/** The longest window (expires − created) a verifier accepts, in seconds: 24 hours (mirrors
 * Go helpers.MaxAcceptedSignatureLifetime). Five minutes is the signer's limit, not the
 * verifier's default: another Web Bot Auth signer may choose a longer window and the draft
 * allows up to 24 hours, so 24 hours keeps that interop. A caller can only tighten it. */
export const MAX_ACCEPTED_SIGNATURE_LIFETIME_SEC = 24 * 60 * 60;

/** The most signatures a request may carry when the verifier sets no hop budget (mirrors Go
 * helpers.DefaultMaxSignatures). */
export const DEFAULT_MAX_SIGNATURES = 8;

/** A bound a caller may tighten but never relax: `requested` when it is a number above zero and
 * not above `ceiling`; `ceiling` for anything else (absent, zero, negative, NaN or Infinity
 * included, none of which is above zero and within a finite ceiling). */
export function tighten(requested: number | undefined, ceiling: number): number {
	return requested !== undefined && requested > 0 && requested <= ceiling ? requested : ceiling;
}

/** The hop budget a verifier applies: `requested` when it is a finite number of at least one
 * (an Exchange's published max_intermediary_hops), DEFAULT_MAX_SIGNATURES for anything else.
 * It is never unbounded. */
export function hopBudget(requested: number | undefined): number {
	return requested !== undefined && Number.isFinite(requested) && requested >= 1
		? Math.floor(requested)
		: DEFAULT_MAX_SIGNATURES;
}

/**
 * The injected verifying-key resolver (reference-implementation ADR-020 §4). Distinct from
 * core/verifier.ts::OfferKeyResolver, which is EXCHANGE-keyed for offer verify: a
 * request-verify resolver is keyed by the Signature-Input keyid and the https origin of
 * the key directory the signature's own covered Signature-Agent member names, so each
 * signature is resolved in its own signer's directory. Returns the raw 32-byte Ed25519
 * public key, or undefined when that directory publishes no such key.
 */
export interface RequestKeyResolver {
	resolve(
		keyid: string,
		directory: string,
	): Uint8Array<ArrayBuffer> | undefined | Promise<Uint8Array<ArrayBuffer> | undefined>;
}

/**
 * Read the request's value for `name`, or undefined when it carries no such field.
 *
 * The port of the oracle's covered-component read (`http.Header.Values` plus the
 * RFC 9421 join), and it makes two distinctions a plain property lookup erases.
 *
 * ABSENT is not EMPTY. undefined means the request carried no field line under this
 * name at all; "" means it carried one whose value is empty. The base is rebuilt
 * from the request that ARRIVED, so a covered name with nothing under it cannot be
 * reconstructed, while an empty one reconstructs to the empty value the signer
 * bound — which is the whole reason an empty covered header is put on the wire.
 *
 * Repeated spellings JOIN, they do not shadow. Header names are case-insensitive on
 * the wire and a JavaScript object's keys are not, so a caller's `Authorization` and
 * a signer's `authorization` are two field lines under ONE covered name. The oracle
 * joins them with ", " before rebuilding the base, so the covered value changes and
 * the signature no longer reproduces. Returning the first match instead would hand
 * back the signed value and accept whatever was slipped in beside it — the token
 * injection the covered set exists to prevent.
 *
 * Exported for the multisig sibling, which reads the same request the same way.
 * See docs/design-history.md, "A covered header the peer never receives is not bound".
 */
export function readHeader(headers: Record<string, string | undefined>, name: string): string | undefined {
	const lower = name.toLowerCase();
	const values: string[] = [];
	for (const [key, value] of Object.entries(headers)) {
		if (key.toLowerCase() === lower && value !== undefined) values.push(value);
	}
	if (values.length === 0) return undefined;
	return values.join(", ").trim();
}

/** The request a signature is verified against: its request line, its exact body, and
 * a header lookup that joins repeated field lines (see readHeader). */
export interface VerifiableRequest {
	method: string;
	url: string;
	body: Uint8Array<ArrayBuffer>;
	header(name: string): string | undefined;
}

/** verifiableRequest adapts the request material a verify face receives. */
export function verifiableRequest(
	method: string,
	url: string,
	body: Uint8Array<ArrayBuffer>,
	headers: Record<string, string | undefined>,
): VerifiableRequest {
	return { method, url, body, header: (name) => readHeader(headers, name) };
}

/** What one verified signature proved. */
export interface VerifiedSignature {
	keyid: string;
	/** The https origin of the key directory the signature's member names. */
	directory: string;
}

const refuse = (refusal: Refusal): { ok: false; refusal: Refusal } => ({ ok: false, refusal });
const SIGNATURE: Refusal = { kind: "signature" };

/** What a signature is checked against: where its key comes from, the verifier's clock in
 * unix seconds, and the longest declared lifetime accepted. `maxSignatureAge` (seconds,
 * mirrors Go VerifyOptions.MaxSignatureAge) tightens the bound: a window EXCEEDING it is
 * refused. Absent, not positive, not finite or above MAX_ACCEPTED_SIGNATURE_LIFETIME_SEC it
 * means that ceiling, 24 hours, which no option raises. */
export interface SignatureChecks {
	resolve: RequestKeyResolver;
	nowSec: number;
	maxSignatureAge?: number | undefined;
}

/**
 * verifyParsedSignature runs the full per-signature check shared by the single-sig and
 * multisig faces (mirrors Go verifySingleSignature, MINUS replay): alg (when present,
 * ed25519), the Web Bot Auth tag, the FORA RPC components, the signature's own
 * Signature-Agent member, entitlement coverage, the created/expires window,
 * content-digest, then the key the member's directory publishes and the Ed25519 check
 * over the rebuilt base. `sigCount` is the
 * number of signatures on the request: the legacy String form of Signature-Agent is
 * accepted only when it is one. `checks` supplies the key resolver, the clock and the
 * lifetime bound. NO replay — the caller owns that.
 */
export async function verifyParsedSignature(
	req: VerifiableRequest,
	sig: ParsedSignature,
	sigCount: number,
	{ resolve, nowSec, maxSignatureAge }: SignatureChecks,
): Promise<Checked<VerifiedSignature>> {
	const names = new Set(sig.covered.map((c) => c.name.toLowerCase()));
	const uncovered = coverageRefusal(sig, names);
	if (uncovered !== undefined) return refuse(uncovered);
	const directory = signatureDirectory(req.header("signature-agent"), sig, sigCount);
	if (!directory.ok) return directory;
	// Every field line under the name, joined: a reader taking the first line alone is
	// shadowed by an empty line put ahead of a real token, and the coverage rule never runs.
	const entitlement = req.header(ENTITLEMENT_COVERED);
	if (entitlement !== undefined && entitlement !== "" && !names.has(ENTITLEMENT_COVERED)) {
		return refuse({ kind: "missing_component", component: ENTITLEMENT_COVERED });
	}
	if (windowRefused(sig, nowSec, maxSignatureAge)) return refuse(SIGNATURE);
	if (names.has("content-digest")) {
		const digest = req.header("content-digest");
		if (digest === undefined || digest.trim() !== (await contentDigest(req.body))) return refuse(SIGNATURE);
	}
	const pub = await resolvedKey(resolve, sig, directory.value);
	if (pub === undefined) return refuse(SIGNATURE);
	const base = signatureBaseOf(req, sig);
	if (base === undefined) return refuse(SIGNATURE);
	if (!(await verifyEd25519(pub, sig.signature, utf8Bytes(base)))) return refuse(SIGNATURE);
	return { ok: true, value: { keyid: sig.keyid, directory: directory.value } };
}

/** The refusal for a signature whose algorithm, tag or covered set no FORA RPC carries, or undefined. */
function coverageRefusal(sig: ParsedSignature, names: ReadonlySet<string>): Refusal | undefined {
	if (!algAccepted(sig)) return { kind: "unsupported_alg" };
	if (sig.tag !== WBATag) return { kind: "tag" };
	for (const need of REQUIRED_RPC_COMPONENTS) {
		if (!names.has(need)) return { kind: "missing_component", component: need };
	}
	return undefined;
}

/** Whether the window a signature declares is refused: absent, past, from the future, or longer than the
 * age bound (`maxSignatureAge` in seconds, tightened to at most 24 hours). */
function windowRefused(sig: ParsedSignature, nowSec: number, maxSignatureAge: number | undefined): boolean {
	if (!sig.created || !sig.expires) return true;
	if (sig.expires < nowSec || sig.created > nowSec + MAX_FUTURE_SKEW_SEC) return true;
	return sig.expires - sig.created > tighten(maxSignatureAge, MAX_ACCEPTED_SIGNATURE_LIFETIME_SEC);
}

/** The 32-byte key the signature's directory publishes for its keyid, or undefined when the resolver throws
 * or answers anything else. */
async function resolvedKey(
	resolve: RequestKeyResolver,
	sig: ParsedSignature,
	directory: string,
): Promise<Uint8Array<ArrayBuffer> | undefined> {
	try {
		const pub = await resolve.resolve(sig.keyid, directory);
		return pub?.length === ED25519_PUBLIC_KEY_BYTES ? pub : undefined;
	} catch {
		return undefined;
	}
}

/** The signature base rebuilt from the request, or undefined when a covered component is unavailable. */
function signatureBaseOf(req: VerifiableRequest, sig: ParsedSignature): string | undefined {
	try {
		return buildSignatureBase(sig.covered, requestComponentValue(req), sig.rawInner);
	} catch (err) {
		if (err instanceof ComponentUnavailable) return undefined;
		throw err;
	}
}
