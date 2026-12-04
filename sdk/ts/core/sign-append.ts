// Adding a signature to a request that already carries one (see sign-request.ts).

import { type ParsedSignature, parseSignatureHeaders } from "./multisig-parse.ts";
import { parseDictionary } from "./sfv.ts";
import {
	buildSignatureBase,
	checkSignOptions,
	contentDigest,
	ed25519Sign,
	headerLookup,
	requestComponentValue,
	rpcCovered,
	rpcParams,
	type SignedRequest,
	type SignRequestOptions,
	signatureInputInner,
} from "./sign-parts.ts";
import {
	type CoveredComponent,
	coversComponent,
	keyed,
	signatureAgentDictionary,
	signatureAgentMember,
	WebBotAuthError,
} from "./wba.ts";

/** A request's prior signature state: the Signature-Input, Signature and
 * Signature-Agent header values already on it, every field line joined (all "" or
 * absent for an unsigned request), and its Content-Digest, kept when present. */
export interface PriorSignatures {
	signatureInput: string;
	signature: string;
	signatureAgent?: string;
	contentDigest?: string;
}

// usedLabels collects every label already present on the request: the members of
// Signature-Input and Signature, and the keys of a Signature-Agent dictionary. A new
// signature takes a label none of them uses, so its Signature-Agent member cannot
// collide with another signature's. A value that does not parse contributes none.
function usedLabels(prev: PriorSignatures): Set<string> {
	const used = new Set<string>();
	for (const value of [prev.signatureInput, prev.signature, prev.signatureAgent ?? ""]) {
		if (value.trim() === "") continue;
		for (const key of parseDictionary(value)?.keys() ?? []) used.add(key);
	}
	return used;
}

// nextFreeLabel returns "sigN" for the smallest N >= 1 no label on the request uses.
function nextFreeLabel(used: Set<string>): string {
	for (let n = 1; ; n += 1) {
		if (!used.has(`sig${n}`)) return `sig${n}`;
	}
}

/**
 * coverEarlier extends own, the covered set of a new signature, to cover the earlier
 * signature prev under WG-00 §5.2.2: every component prev lists that own does not
 * already cover, then "signature";key=<prev> and "signature-input";key=<prev>. A party
 * may do this only when it forwards the request unchanged in every component prev
 * covers.
 */
export function coverEarlier(own: readonly CoveredComponent[], prev: ParsedSignature): CoveredComponent[] {
	const out = [...own];
	for (const c of prev.covered) {
		if (!coversComponent(out, c)) out.push(c);
	}
	out.push(keyed("signature", prev.label), keyed("signature-input", prev.label));
	return out;
}

const joined = (existing: string, member: string): string =>
	existing.trim() === "" ? member : `${existing}, ${member}`;

/**
 * appendSignature adds a signature to the request whose prior signature state is `prev`
 * WITHOUT disturbing any signature already on it — the TS port of Go
 * helpers.AppendSignature. It appends the new signature's member to the Signature-Agent
 * dictionary and its members to Signature-Input and Signature, and returns the appended
 * values. The new signature covers its own request components and its own member and,
 * only when opts.coverPrevious is set, the last earlier signature (see
 * SignRequestOptions.coverPrevious). A Content-Digest in `prev` is kept rather than
 * recomputed. Appending to an unsigned request produces a signature byte-for-byte
 * identical to signRequest with the same label.
 *
 * A request whose Signature-Agent is not a dictionary, such as an agent's legacy String
 * form, throws WebBotAuthError ("signature_agent_form"): a String cannot take a second
 * member, and rewriting it would break the earlier signature.
 */
export async function appendSignature(
	privKey: CryptoKey,
	prev: PriorSignatures,
	opts: SignRequestOptions,
): Promise<SignedRequest> {
	const used = usedLabels(prev);
	const label = opts.label ?? nextFreeLabel(used);
	checkSignOptions(opts, label);
	if (used.has(label)) {
		throw new WebBotAuthError(
			"signature_label",
			`signature label ${JSON.stringify(label)} is already in use on the request`,
		);
	}
	const existingAgent = prev.signatureAgent ?? "";
	if (signatureAgentDictionary(existingAgent) === undefined) {
		throw new WebBotAuthError(
			"signature_agent_form",
			"Signature-Agent is not a dictionary, so it cannot take another signature's member",
		);
	}
	let covered = rpcCovered(label);
	if (opts.coverPrevious === true && prev.signatureInput.trim() !== "") {
		const parsed = parseSignatureHeaders(prev.signatureInput, prev.signature);
		if (!parsed.ok) throw new Error("appendSignature: cannot cover the previous signature: it does not parse");
		covered = coverEarlier(covered, parsed.value[parsed.value.length - 1] as ParsedSignature);
	}
	const digestHeader =
		prev.contentDigest !== undefined && prev.contentDigest !== "" ? prev.contentDigest : await contentDigest(opts.body);
	const signatureAgent = joined(existingAgent, signatureAgentMember(label, opts.signatureAgent));
	const inner = signatureInputInner(rpcParams(opts, covered));
	const base = buildSignatureBase(
		covered,
		requestComponentValue({
			method: opts.method,
			url: opts.url,
			header: headerLookup({
				"content-digest": digestHeader,
				authorization: opts.authorization,
				"signature-agent": signatureAgent,
				"signature-input": prev.signatureInput,
				signature: prev.signature,
			}),
		}),
		inner,
	);
	return {
		contentDigest: digestHeader,
		signatureInput: joined(prev.signatureInput, `${label}=${inner}`),
		signature: joined(prev.signature, `${label}=:${await ed25519Sign(privKey, base)}:`),
		signatureBase: base,
		authorization: opts.authorization,
		signatureAgent,
	};
}
