// sdk/ts offer-acceptance sign/verify face — the AGENT-role acceptance surface,
// mirror of Go helpers.SignOfferAcceptance / VerifyOfferAcceptance and Python
// core.sign_offer_acceptance_jcs / verify_offer_acceptance_jcs.
//
// An agent signs a DETACHED, content-bound acceptance over an accepted Offer;
// the Exchange verifies it to bind the agent to the transaction. Unlike the
// transport RFC 9421 request signature, the acceptance is topology-independent:
// it stays valid no matter how many brokers relay the request, because it covers
// the offer signature + requester + idempotency, not the HTTP envelope.
//
// The signed bytes are JCS(protojson(AgentAcceptancePayload)) — snake_case,
// omit-unpopulated — the SAME primitive the offer signature uses, so every
// language reproduces the exact bytes. Ed25519 is deterministic (RFC 8032), so a
// given (payload, key) always yields the same signature; the parity suite pins
// the TS output byte-identical to the Go oracle.
//
// WebCrypto is the crypto primitive (the same one the L1 pop/verify faces use);
// the caller supplies the imported CryptoKey, exactly as core/sign.ts does.

import { renderAcceptance, renderRequestAcceptance, signPayload } from "./acceptance-render.ts";
import { hexToBytes } from "./hex.ts";
import { RefusalError } from "./refusal.ts";

/** The JOSE/JWA algorithm identifier advertised on AgentAcceptance.signature. Always EdDSA for Ed25519
 * (mirror helpers.AcceptanceSignatureAlgorithm). */
export const ACCEPTANCE_SIGNATURE_ALGORITHM = "EdDSA";

/** The acceptance binding fields. requesterId and requesterDomain are both required:
 * an acceptance names the requester it binds the agent's consent to, so an empty one is
 * refused (see requireNamedRequester). An empty offerSig is refused too — an empty anchor
 * would let the acceptance float free of any concrete offer. An empty idempotencyKey is
 * omitted from the canonical payload (proto omit-unpopulated). */
export interface AcceptanceInput {
	offerSig: string;
	requesterId: string;
	requesterDomain: string;
	idempotencyKey: string;
}

/**
 * requireNamedRequester refuses an acceptance whose canonical bytes would name an empty
 * requester. Requester.id and Requester.domain are both REQUIRED, and bytes naming an
 * empty requester bind the agent's consent to nobody. On a purchase a Broker relays, the
 * acceptance is the only agent signature the Exchange sees, and the Exchange resolves the
 * verification key from the requester domain. Both acceptances (offer and request) run
 * this before rendering, so neither signing nor verifying accepts such bytes (mirror Go
 * ErrAcceptanceRequesterEmpty / Python ValueError); the error is a RefusalError with the
 * token unnamed_requester.
 */
function requireNamedRequester(requesterId: string, requesterDomain: string): void {
	if (requesterId === "") {
		throw new RefusalError(
			"unnamed_requester",
			"fora/acceptance: acceptance names an empty requester: requesterId is empty",
		);
	}
	if (requesterDomain === "") {
		throw new RefusalError(
			"unnamed_requester",
			"fora/acceptance: acceptance names an empty requester: requesterDomain is empty",
		);
	}
}

/**
 * acceptancePayload reproduces the canonical signed bytes:
 * JCS(protojson(AgentAcceptancePayload)) with every empty string field omitted.
 * Throws on an empty offer signature and on an empty requesterId or requesterDomain
 * (fail-closed, mirror Go CanonicalAcceptanceBytes / Python jcs_acceptance_payload).
 */
export function acceptancePayload(input: AcceptanceInput): Uint8Array<ArrayBuffer> {
	return renderAcceptance(input, requireNamedRequester);
}

/**
 * signOfferAcceptance signs the canonical acceptance payload with the agent's
 * Ed25519 private key and returns the hex signature for AgentAcceptance.signature.
 */
export async function signOfferAcceptance(input: AcceptanceInput, privateKey: CryptoKey): Promise<string> {
	return signPayload(acceptancePayload(input), privateKey);
}

/** Whether `signatureHex` is `publicKey`'s Ed25519 signature over the payload `payloadOf` builds.
 * A payload that cannot be built, a signature that is not hex and a verification that throws
 * are each a refusal, never an exception. */
async function verifyHexSignature(
	payloadOf: () => Uint8Array<ArrayBuffer>,
	signatureHex: string,
	publicKey: CryptoKey,
): Promise<boolean> {
	let payload: Uint8Array<ArrayBuffer>;
	try {
		payload = payloadOf();
	} catch {
		return false;
	}
	const signature = hexToBytes(signatureHex);
	if (signature === undefined) return false;
	try {
		return await crypto.subtle.verify("Ed25519", publicKey, signature, payload);
	} catch {
		return false;
	}
}

/**
 * verifyOfferAcceptance verifies a hex acceptance signature over the canonical
 * payload with the agent's Ed25519 public key. Returns false (never throws) on a
 * bad binding, a bad key, an unsigned offer, or an empty requester — the last even
 * when the signature over those bytes verifies.
 */
export async function verifyOfferAcceptance(
	input: AcceptanceInput,
	signatureHex: string,
	publicKey: CryptoKey,
): Promise<boolean> {
	return verifyHexSignature(() => acceptancePayload(input), signatureHex, publicKey);
}

export interface RequestAcceptanceItemInput {
	offerSig: string;
	exchange: string;
}

export interface RequestAcceptanceInput {
	items: RequestAcceptanceItemInput[];
	requesterId: string;
	requesterDomain: string;
	idempotencyKey: string;
}

/** Canonical JCS(protojson(...)) bytes for the complete ordered execute set. Throws on
 * no items, an item with an empty offer signature or exchange, and an empty requesterId
 * or requesterDomain (the same requester rule as the offer acceptance). */
export function requestAcceptancePayload(input: RequestAcceptanceInput): Uint8Array<ArrayBuffer> {
	return renderRequestAcceptance(input, requireNamedRequester);
}

export async function signRequestAcceptance(input: RequestAcceptanceInput, privateKey: CryptoKey): Promise<string> {
	return signPayload(requestAcceptancePayload(input), privateKey);
}

export async function verifyRequestAcceptance(
	input: RequestAcceptanceInput,
	signatureHex: string,
	publicKey: CryptoKey,
): Promise<boolean> {
	return verifyHexSignature(() => requestAcceptancePayload(input), signatureHex, publicKey);
}
