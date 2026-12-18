// The Web Bot Auth profile of RFC 9421 request signatures, as FORA pins it:
// draft-ietf-webbotauth-httpsig-protocol-01 ("WG-01"). The authentication page's
// "The Web Bot Auth Profile" is the normative statement, and its "Where FORA departs
// from WG-01" lists the departures; this module holds the pieces of it the signers and
// the verifiers share. TS port of sdk/go/helpers/wba.go.
//
//   - Signature-Agent is a structured-field Dictionary. The member for a signature is
//     <label>="https://<host>/.well-known/http-message-signatures-directory", the URL of
//     the signer's key directory, and the signature covers it as
//     "signature-agent";key="<label>". Each signature's keyid is resolved in the key
//     directory its own covered member names, and the signer's identity is that URL's
//     host.
//   - A verifier accepts exactly that well-known URL on an https origin, and also a bare
//     https origin, which it completes to the well-known URL (core/wbadir.ts
//     readKeyDirectory). Any other URL is refused. A member that carries parameters is
//     ignored (WG-01 §5.2.1), so a signature whose covered member carries any names no
//     directory and is refused.
//   - Every signature carries created, expires, keyid, alg="ed25519" and
//     tag="web-bot-auth"; a FORA signer adds a fresh nonce.
//   - A verifier also accepts the legacy sf-string form of Signature-Agent, covered as
//     plain "signature-agent", on a request carrying one signature, a member key that
//     differs from the label, no nonce, and no alg, when the Ed25519 key decides the
//     algorithm. An alg that is present must be ed25519. It refuses the bare unquoted
//     value the v1.0.8 SDKs sent.

import { RefusalError } from "../src/refusal.ts";
import { WBATag } from "../src/wire.ts";
import { parseDictionary, parseItem, type SfDictionary, type SfItem, type SfMember, serializeBareItem } from "./sfv.ts";
import {
	keyDirectoryUrl,
	memberRule,
	originRefusal,
	readKeyDirectory,
	refusalMessage,
	type SignatureAgentRefusal,
} from "./wbadir.ts";

export type { SignatureAgentRefusal } from "./wbadir.ts";

/** The longest window (expires − created), in seconds, a FORA signer gives a request
 * signature. A signature is never a long-lived credential. */
export const MAX_SIGNATURE_LIFETIME = 300;

/** Why a signing call refused, or why a Signature-Agent was not accepted. */
export type WebBotAuthErrorReason =
	| "signature_agent_required"
	| "signature_agent_not_origin"
	| "signature_agent_not_key_directory"
	| "signature_agent_form"
	| "signature_label"
	| "signature_lifetime"
	| "invalid_nonce";

/**
 * WebBotAuthError is a refusal to sign what no Web Bot Auth signature can carry: no
 * Signature-Agent value, a value that is not an https origin, an https origin followed by
 * anything but the well-known key directory path, a request whose Signature-Agent cannot
 * take another member, an unusable label, a window that is not
 * positive or longer than MAX_SIGNATURE_LIFETIME, or a nonce outside the base64url
 * alphabet. Nothing is signed when it is thrown. checkHttpsOrigin throws it too.
 */
export class WebBotAuthError extends RefusalError {
	declare readonly reason: WebBotAuthErrorReason;
	constructor(reason: WebBotAuthErrorReason, message: string) {
		super(reason, message);
		this.name = "WebBotAuthError";
	}
}

/**
 * checkHttpsOrigin returns when `s` is the ASCII serialization of an https origin, the
 * origin a Signature-Agent key directory is served from: "https://" followed by a
 * lowercase host (an IP literal allowed, an IPv6 one in brackets) and, only when it is
 * not 443, ":port". Anything else throws WebBotAuthError ("signature_agent_not_origin"):
 * another scheme, uppercase, a path (even "/"), a query, a fragment, credentials, a host
 * that ends in a dot (agent.example., another spelling of agent.example), or a non-ASCII
 * host, which an origin carries punycoded. The same rule as Go helpers.CheckHTTPSOrigin
 * and Python check_https_origin.
 */
export function checkHttpsOrigin(s: string): void {
	const why = originRefusal(s);
	if (why !== undefined) throw new WebBotAuthError("signature_agent_not_origin", refusalMessage(s, why));
}

/**
 * signerKeyDirectory reads the Signature-Agent value a signer is configured with, the bare
 * https origin of its key directory or that directory's well-known URL, and returns the
 * URL its member names (Go checkSignatureAgent). It throws WebBotAuthError for no value
 * ("signature_agent_required"), a value that is not an https origin
 * ("signature_agent_not_origin"), and an https origin followed by anything but the
 * well-known path ("signature_agent_not_key_directory").
 */
export function signerKeyDirectory(value: string): string {
	if (value === "") {
		throw new WebBotAuthError(
			"signature_agent_required",
			"a signature needs the signer's Signature-Agent key directory",
		);
	}
	const read = readKeyDirectory(value);
	if (!read.ok) throw new WebBotAuthError(read.reason, read.message);
	return keyDirectoryUrl(read.origin);
}

/** checkNonce refuses a nonce with a character outside the base64url alphabet, the same
 * rule as Go and Python: a quote would end the quoted parameter early, and the SDKs
 * would write different bytes. */
export function checkNonce(nonce: string): void {
	if (!/^[A-Za-z0-9_-]*$/.test(nonce)) {
		throw new WebBotAuthError("invalid_nonce", "nonce must use only base64url characters");
	}
}

/** validLabel reports whether label is a structured-field key (RFC 8941 §3.1.2):
 * lowercase letter or '*' first, then lowercase letters, digits, '_', '-', '.' or '*'. */
export function validLabel(label: string): boolean {
	return /^[a-z*][a-z0-9_.*-]*$/.test(label);
}

/** signatureAgentMember renders one Signature-Agent dictionary member for label. The
 * signers pass the key directory URL signerKeyDirectory returns, so it carries no
 * character a String would escape. */
export function signatureAgentMember(label: string, keyDirectory: string): string {
	return `${label}="${keyDirectory}"`;
}

// --- covered components ----------------------------------------------------------------

/** One RFC 9421 §2.1 parameter on a covered-component identifier: a String value, such
 * as the key="sig1" on "signature-agent";key="sig1", or `true` for a Boolean flag, such
 * as the req on "@authority";req. */
export interface ComponentParam {
	key: string;
	value: string | true;
}

/** One entry of a signature's covered-component set: a name and its parameters. */
export interface CoveredComponent {
	name: string;
	params: readonly ComponentParam[];
}

/** plain builds a covered component with no parameters. */
export function plain(name: string): CoveredComponent {
	return { name, params: [] };
}

/** keyed builds a covered component selecting the dictionary member `key` of `name`. */
export function keyed(name: string, key: string): CoveredComponent {
	return { name, params: [{ key: "key", value: key }] };
}

/** The value of the named String parameter on c, or undefined. */
export function componentParam(c: CoveredComponent, key: string): string | undefined {
	const p = c.params.find((x) => x.key === key);
	return typeof p?.value === "string" ? p.value : undefined;
}

/** renderComponent serializes a covered-component identifier as it appears in the
 * Signature-Input inner list and in a signature-base line: `"name";k="v";flag`. */
export function renderComponent(c: CoveredComponent): string {
	let out = serializeBareItem({ type: "string", value: c.name });
	for (const p of c.params) {
		out += p.value === true ? `;${p.key}` : `;${p.key}=${serializeBareItem({ type: "string", value: p.value })}`;
	}
	return out;
}

/** sameComponent reports whether a and b are one component: the same name, compared
 * case-insensitively, and the same parameters in the same order. */
export function sameComponent(a: CoveredComponent, b: CoveredComponent): boolean {
	if (a.name.toLowerCase() !== b.name.toLowerCase() || a.params.length !== b.params.length) return false;
	return a.params.every((p, i) => p.key === b.params[i]?.key && p.value === b.params[i]?.value);
}

/** coversComponent reports whether set contains c (see sameComponent). */
export function coversComponent(set: readonly CoveredComponent[], c: CoveredComponent): boolean {
	return set.some((s) => sameComponent(s, c));
}

/** The components a FORA RPC signature must cover beyond its own Signature-Agent member,
 * which is checked on its own. */
export const REQUIRED_RPC_COMPONENTS = ["@method", "@target-uri", "content-digest", "authorization"] as const;

// The covered set of a FORA RPC signature labelled label: the FORA RPC components and
// the signature's own Signature-Agent member.
export function rpcCovered(label: string): CoveredComponent[] {
	return [...REQUIRED_RPC_COMPONENTS.map(plain), keyed(SIGNATURE_AGENT, label)];
}

const SIGNATURE_AGENT = "signature-agent";

/** acceptSignature renders the Accept-Signature value a FORA verifier answers a refused
 * RPC signature with: the components a FORA RPC signature must cover, the dictionary
 * form of Signature-Agent, and the created, expires and tag parameters (RFC 9421 §5.1,
 * WG-01 §5.3). */
export function acceptSignature(): string {
	return `sig1=(${rpcCovered("sig1").map(renderComponent).join(" ")});created;expires;tag="${WBATag}"`;
}

// --- why a signature was refused -------------------------------------------------------

/**
 * Refusal is the internal verdict of one profile check, before it collapses to the
 * public reject reason; verifyRequestServer's verdict reports the finer kinds of it in
 * refusal and missingComponent. It carries what the Accept-Signature decision needs: a
 * missing component, a refused tag, a refused Signature-Agent member and a request with
 * no signature are answered with Accept-Signature; everything else is not. A refused
 * member's kind is its reason token (SignatureAgentRefusal), the token Go reports through
 * helpers.RefusalReason. "unsupported_alg" is a signature whose alg is other than
 * ed25519, an empty alg included; ed25519 is the only algorithm the SDK verifies (Go
 * helpers.ErrUnsupportedAlgorithm).
 */
export type Refusal =
	| { kind: "unsigned" }
	| { kind: "malformed" }
	| { kind: "missing_component"; component: string }
	| { kind: "tag" }
	| { kind: SignatureAgentRefusal }
	| { kind: "unsupported_alg" }
	| { kind: "signature" };

/** acceptSignatureFor returns the Accept-Signature value a verifier answers `r` with:
 * for every refusal the client can fix by signing again as the profile requires, which
 * is no signature, a missing component, the wrong tag, and a refused Signature-Agent
 * member (memberRule) (Go helpers.AcceptSignatureFor). It is undefined when the refusal
 * is of a well-formed signature that failed for another reason: a bad signature, an
 * unknown key, a stale window, a malformed header. */
export function acceptSignatureFor(r: Refusal): string | undefined {
	switch (r.kind) {
		case "missing_component":
		case "unsigned":
		case "tag":
			return acceptSignature();
		default:
			return memberRule(r.kind) ? acceptSignature() : undefined;
	}
}

// --- which directory a signature names -------------------------------------------------

/** The parts of one parsed signature the directory rule reads. */
export interface SignatureNaming {
	label: string;
	covered: readonly CoveredComponent[];
}

/** The outcome of a profile check: a value, or the refusal. */
export type Checked<T> = { ok: true; value: T } | { ok: false; refusal: Refusal };

const refuse = (refusal: Refusal): { ok: false; refusal: Refusal } => ({ ok: false, refusal });

/**
 * signatureDirectory returns the https origin of the key directory a signature names: the
 * Signature-Agent member it covers. A signature that covers an earlier one also covers
 * that signature's member (WG-01 §5.2.2), so the member followed is the one keyed to the
 * signature's own label (WG-01 §5.2.1); a signature covering exactly one member follows
 * that one, whatever its key, because the profile accepts a member key that differs from
 * the label. A signature covering several members, none keyed to its label, names no
 * directory. `agentHeader` is the request's Signature-Agent, every field line joined, or
 * undefined when absent; `sigCount` is the number of signatures on the request, because
 * the legacy String form, covered as plain "signature-agent", is accepted only when there
 * is one.
 */
export function signatureDirectory(
	agentHeader: string | undefined,
	sig: SignatureNaming,
	sigCount: number,
): Checked<string> {
	const covered = coveredAgentMembers(sig);
	if (covered === undefined) return refuse({ kind: "signature_agent_form" });
	const { keys, plainCount } = covered;
	if (plainCount === 0 && keys.length === 0) return refuse({ kind: "missing_component", component: SIGNATURE_AGENT });
	if (plainCount > 1 || (plainCount === 1 && keys.length > 0)) return refuse({ kind: "signature_agent_form" });
	if (plainCount === 1) return sigCount > 1 ? refuse({ kind: "signature_agent_form" }) : legacyDirectory(agentHeader);
	const key = keys.length === 1 ? keys[0] : keys.find((k) => k === sig.label);
	if (key === undefined) return refuse({ kind: "signature_agent_form" });
	if (agentHeader === undefined) return refuse({ kind: "missing_component", component: SIGNATURE_AGENT });
	const member = signatureAgentDictionary(agentHeader)?.get(key);
	if (member === undefined) return refuse({ kind: "signature_agent_form" });
	return directoryFromMember(member);
}

// coveredAgentMembers collects the Signature-Agent members a signature covers: the keys of the keyed
// ones, and how many are covered plain. A member of any other shape answers undefined.
function coveredAgentMembers(sig: SignatureNaming): { keys: string[]; plainCount: number } | undefined {
	const keys: string[] = [];
	let plainCount = 0;
	for (const c of sig.covered) {
		if (c.name.toLowerCase() !== SIGNATURE_AGENT) continue;
		const key = componentParam(c, "key");
		if (key !== undefined && key !== "" && c.params.length === 1) keys.push(key);
		else if (c.params.length === 0) plainCount += 1;
		else return undefined;
	}
	return { keys, plainCount };
}

/** signatureAgentDictionary parses a Signature-Agent value as a Dictionary. An empty
 * value is an empty dictionary; a value that is not a Dictionary is undefined. */
export function signatureAgentDictionary(value: string): SfDictionary | undefined {
	return value.trim() === "" ? new Map() : parseDictionary(value);
}

// directoryFromMember reads a Signature-Agent dictionary member as the origin of the key
// directory it names, by the member rule itemDirectory states. An inner list names no
// directory.
function directoryFromMember(m: SfMember): Checked<string> {
	return m.kind === "item" ? itemDirectory(m) : refuse({ kind: "signature_agent_form" });
}

// legacyDirectory reads a Signature-Agent carried in the legacy form, a single String
// covered as plain "signature-agent", which WG-01 §5.2.1 lets a verifier treat as a
// one-member dictionary, so the member rule applies (itemDirectory). The bare unquoted
// value the v1.0.8 SDKs sent parses as a Token, not a String, and is refused.
function legacyDirectory(agentHeader: string | undefined): Checked<string> {
	if (agentHeader === undefined) return refuse({ kind: "missing_component", component: SIGNATURE_AGENT });
	const item = parseItem(agentHeader);
	return item === undefined ? refuse({ kind: "signature_agent_form" }) : itemDirectory(item);
}

// itemDirectory is the WG-01 member rule, shared by a dictionary member and the legacy
// String, so both refuse a value with the same token. In order: an item that carries
// parameters is ignored (WG-01 §5.2.1), which leaves the signature covering it with no
// directory; an item that is not a String is refused; and a String must be a value
// readKeyDirectory accepts.
function itemDirectory(item: SfItem): Checked<string> {
	if (item.params.size > 0) return refuse({ kind: "signature_agent_ignored" });
	if (item.value.type !== "string") return refuse({ kind: "signature_agent_form" });
	const read = readKeyDirectory(item.value.value);
	return read.ok ? { ok: true, value: read.origin } : refuse({ kind: read.reason });
}
