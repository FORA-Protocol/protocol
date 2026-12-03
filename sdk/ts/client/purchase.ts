// Purchase building (TS port of the sdk/go oracle's connect/purchase.go): the
// TransactionRequest every purchase verb sends, and the local refusals that stop one
// before anything is signed or sent. The verbs that buy (execute and
// BrokerClient.execute) differ in which offers they admit and where the request goes,
// never in how the request is built, so the building and the checks live here once.
// Each refusal is malformed (no signer: not_signable) and its cause is a RefusalError
// naming its token, as the Go oracle's are; the purchase-refusal corpus records them.
import { isVerifiedOffer, type VerifiedOffer } from "../core/verifier.ts";
import { checkHttpsOrigin } from "../core/wba.ts";
import { ACCEPTANCE_SIGNATURE_ALGORITHM, signOfferAcceptance, signRequestAcceptance } from "../src/acceptance.ts";
import { checkAudience } from "../src/hosts.ts";
import { generateIdempotencyKey } from "../src/idempotency.ts";
import { RefusalError } from "../src/refusal.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { ForaCallError, malformed } from "./errors.ts";
import type { CallOptions, Resolved } from "./options.ts";
import { isRecord, stringField } from "./stamp.ts";

/** refused is a purchase's local refusal: malformed, nothing sent, the reason named by its
 * token from the conformance vocabulary (the Go oracle's tokens). */
function refused(op: string, reason: string, message: string, cause?: unknown): ForaCallError {
	return malformed(op, new RefusalError(reason, message, cause === undefined ? undefined : { cause }));
}

/** A verb's own rules: on the offers it accepts, run on their wire forms, and, for the
 * Broker, on the requester, given the configured Signature-Agent. */
interface PurchaseRules {
	admit: (op: string, offers: readonly Record<string, unknown>[]) => void;
	vet?: (op: string, requester: Record<string, unknown>, signatureAgent: string) => void;
}

/**
 * admitConfiguration runs the checks on the client's own configuration: a signer, a named
 * requester, and the verb's rule on the requester, which reads the requester and so runs
 * after it is checked.
 */
function admitConfiguration(
	r: Resolved,
	op: string,
	rules: PurchaseRules,
): { privKey: CryptoKey; requester: Record<string, unknown> } {
	if (r.opts.signer === undefined) {
		// not_signable, matching what fetch answers for the same missing holder: a caller
		// branching on the kind sees one condition under one class, whichever verb met it
		// first.
		throw new ForaCallError({
			kind: "not_signable",
			op,
			cause: new RefusalError(
				"no_signer",
				"no signer configured; a purchase carries a detached acceptance signed with the agent's own key",
			),
		});
	}
	if (r.opts.requester === undefined) {
		throw refused(op, "no_requester", "no requester configured; an Exchange resolves who is buying from it");
	}
	requireNamedRequester(op, r.opts.requester);
	rules.vet?.(op, r.opts.requester, r.opts.signatureAgent ?? "");
	return { privKey: r.opts.signer.privKey, requester: r.opts.requester };
}

/**
 * admitOffers runs every check on the offers of a purchase: the list is not empty, each
 * item carries an offer, the verb's own rule, and each offer carries a signature; the
 * checks that read an offer's fields run after the check that each item carries one. It
 * returns the offers' wire forms.
 *
 * An item carries an offer when it is a VerifiedOffer the core minted and its offer is an
 * object; anything else (the null an "off" sort or an unsafe() escape mints from no offer,
 * a value that is not an offer, or an item that is not a minted VerifiedOffer, such as a
 * spread, a structured clone or a prototype-keeping clone of one) carries none, the
 * counterpart of the Go oracle's zero VerifiedOffer.
 */
function admitOffers(op: string, offers: readonly VerifiedOffer[], rules: PurchaseRules): Record<string, unknown>[] {
	if (offers.length === 0) {
		throw refused(op, "no_offers", "no offers to buy");
	}
	const wires = offers.map((item, i) => {
		if (!isVerifiedOffer(item)) {
			throw refused(op, "no_offer", `item ${i} is not a VerifiedOffer the core minted`);
		}
		const wire = item.offer;
		if (!isRecord(wire)) {
			throw refused(
				op,
				"no_offer",
				`item ${i} carries no offer; a VerifiedOffer comes from Verifier.sort or RejectedOffer.unsafe, ` +
					"and one minted from no offer carries none",
			);
		}
		return wire;
	});
	rules.admit(op, wires);
	wires.forEach((wire, i) => {
		// An acceptance floating free of a concrete offer is meaningless, and an unsigned
		// offer is reachable here: verification "off" and RejectedOffer.unsafe() both mint
		// a VerifiedOffer without a signature check.
		if (typeof wire.signature !== "string" || wire.signature === "") {
			throw refused(op, "unsigned_offer", `cannot accept an unsigned offer (item ${i})`);
		}
	});
	return wires;
}

/**
 * buildTransaction assembles and signs the TransactionRequest for a purchase. The verbs
 * that buy — execute and BrokerClient.execute — differ in which offers they admit and
 * where the request goes, never in how the request is built, so the building lives here
 * once.
 *
 * Each item reflects its signed Offer back exactly as received at discovery and carries
 * the agent's detached acceptance of that one offer. The request-level acceptance over
 * the complete ordered item set is attached when every offer names its Exchange; an item
 * without one cannot appear in that payload, which requires a recipient per item.
 *
 * Every acceptance covers the offer, the requester and the idempotency key, so a retry
 * that pins the same key reproduces byte-identical acceptance bytes. That is the
 * deliberate-replay semantic, not an accident.
 *
 * The purchase verbs make all their own checks here, for every verb, so each check has
 * one implementation: on the configuration they read (admitConfiguration), then on the
 * offers (admitOffers). The call can still be refused locally afterwards without a
 * RefusalError: on a direct purchase, for example, the signer refuses a Signature-Agent
 * it cannot use when it signs the request, as for every signed call, with its
 * WebBotAuthError, whose reason names the token (a Broker purchase reads that value here
 * first, so it is refused with a RefusalError), and validateRequest refuses a built
 * request that fails its schema. Which check runs first is not part of the contract: an
 * input with several faults may be refused for any of them, unless one check needs
 * another's result.
 */
async function buildTransaction(
	r: Resolved,
	op: string,
	offers: readonly VerifiedOffer[],
	opts: CallOptions,
	rules: PurchaseRules,
): Promise<Record<string, unknown>> {
	const { privKey, requester } = admitConfiguration(r, op, rules);
	const wires = admitOffers(op, offers, rules);
	const requestItems = wires.map((wire) => ({
		offerSig: stringField(wire, "signature"),
		exchange: stringField(wire, "exchange"),
	}));
	// `??` would take an EMPTY pinned key as a value and send it, which fails the
	// message's own min(1). An empty string is the absence of a key, as Go and Python
	// both read it.
	const key =
		opts.idempotencyKey !== undefined && opts.idempotencyKey !== "" ? opts.idempotencyKey : generateIdempotencyKey();
	const requesterId = stringField(requester, "id");
	const requesterDomain = stringField(requester, "domain");
	let signatures: string[];
	let requestSignature: string | undefined;
	try {
		signatures = await Promise.all(
			requestItems.map((item) =>
				signOfferAcceptance(
					{
						offerSig: item.offerSig,
						requesterId,
						requesterDomain,
						idempotencyKey: key,
					},
					privKey,
				),
			),
		);
		if (requestItems.every((item) => item.exchange !== "")) {
			requestSignature = await signRequestAcceptance(
				{ items: requestItems, requesterId, requesterDomain, idempotencyKey: key },
				privKey,
			);
		}
	} catch (cause) {
		throw new ForaCallError({ kind: "not_signable", op, cause });
	}
	// The authoritative identity of each item is the reflected offer; the optional
	// top-level offer_id correlation scalar is left unset.
	return {
		ver: ProtocolVersion,
		idempotency_key: key,
		requester,
		items: wires.map((wire, i) => ({
			offer: wire,
			agent_acceptance: {
				signature: signatures[i],
				signature_algorithm: ACCEPTANCE_SIGNATURE_ALGORITHM,
			},
		})),
		...(requestSignature === undefined
			? {}
			: {
					agent_request_acceptance: {
						payload: {
							items: requestItems.map((item) => ({
								offer_sig: item.offerSig,
								exchange: item.exchange,
							})),
							requester_id: requesterId,
							requester_domain: requesterDomain,
							idempotency_key: key,
						},
						signature: requestSignature,
						signature_algorithm: ACCEPTANCE_SIGNATURE_ALGORITHM,
					},
				}),
	};
}

/** requireOneExchange refuses a direct purchase whose offers were issued by more than one
 * Exchange: that Exchange would refuse the item addressed to someone else. */
function requireOneExchange(op: string, offers: readonly Record<string, unknown>[]): void {
	const want = stringField(offers[0] ?? {}, "exchange");
	offers.forEach((wire, i) => {
		const got = stringField(wire, "exchange");
		if (got !== want) {
			throw refused(
				op,
				"mixed_exchanges",
				`item ${i} is issued by ${JSON.stringify(got)} and item 0 by ${JSON.stringify(want)}; ` +
					"a direct purchase goes to one Exchange (buy across Exchanges with BrokerClient.execute)",
			);
		}
	});
}

/** requireRoutable refuses a relayed purchase carrying an offer that names no Exchange: a
 * Broker routes each item to the Exchange its offer names. */
function requireRoutable(op: string, offers: readonly Record<string, unknown>[]): void {
	offers.forEach((wire, i) => {
		if (stringField(wire, "exchange") === "") {
			throw refused(
				op,
				"unaddressed_offer",
				`item ${i} names no exchange; a Broker routes each item to the Exchange its offer names`,
			);
		}
	});
}

/**
 * requireNamedRequester refuses a requester with an empty id or an empty domain as
 * malformed. Every acceptance a purchase carries names the requester, and the protocol
 * requires both fields, so the signer would refuse anyway; refusing here reports the
 * configuration fault as malformed rather than as a custody failure (not_signable).
 */
function requireNamedRequester(op: string, requester: Record<string, unknown>): void {
	for (const key of ["id", "domain"] as const) {
		if (stringField(requester, key) === "") {
			throw refused(
				op,
				"unnamed_requester",
				`requester.${key} is empty; a purchase's acceptances name the requester, ` +
					"and both requester.id and requester.domain are required",
			);
		}
	}
}

/**
 * requireRequesterIsSigner refuses a request whose requester.domain is not the host of the
 * WBA directory this client signs as. A Broker verifies the agent's signature against the
 * key it resolves from the covered Signature-Agent directory and requires
 * requester.domain to name that same directory, because every Exchange it relays to
 * resolves the agent's acceptance keys from requester.domain. It refuses a mismatch with
 * request_auth_failure SIGNATURE_INVALID; this client refuses it first, before sending.
 *
 * The comparison is the recipient-identity rule: exact, case-folded, an explicit :443
 * the same as no port. An unset Signature-Agent names no directory, so it fails too. The
 * value is read by checkHttpsOrigin, the signer's own reader, so a value the signer would
 * refuse is refused here, before sending, with its token.
 */
function requireRequesterIsSigner(op: string, requester: Record<string, unknown>, signatureAgent: string): void {
	if (signatureAgent === "") {
		throw refused(
			op,
			"signature_agent_required",
			"no signatureAgent configured; a Broker checks that requester.domain names the " +
				"directory the request is signed from",
		);
	}
	let host: string;
	let verdict: string;
	try {
		checkHttpsOrigin(signatureAgent); // the signer's own reader of the value
		host = signatureAgent.slice("https://".length);
		verdict = checkAudience(host, stringField(requester, "domain"));
	} catch (cause) {
		throw refused(
			op,
			"signature_agent_not_origin",
			"signature agent is not a value the signer accepts, or its host is not a bare domain",
			cause,
		);
	}
	if (verdict !== "accepted") {
		throw refused(
			op,
			"requester_not_signer",
			`requester.domain ${JSON.stringify(stringField(requester, "domain"))} is not ` +
				`${JSON.stringify(host)}, the host of the directory this client signs as; ` +
				"a Broker refuses the request (request_auth_failure SIGNATURE_INVALID)",
		);
	}
}

export { buildTransaction, requireOneExchange, requireRequesterIsSigner, requireRoutable };
