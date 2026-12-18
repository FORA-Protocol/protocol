// The FORA client: the six verbs an agent needs, over the Connect-unary JSON transport.
//
// TS port of sdk/go/connect (Client + BrokerClient). The transports differ — Go keeps
// full connect-go, this speaks the unary JSON form — but that is an implementation
// difference, not an API difference: the verbs carry the same names and the same
// contracts, and the fail-closed offer verification is the SAME Verifier the core ships,
// never a second verification path.
//
// It owns NO state. The signer, the keys, the dialing seam, the endpoint resolver and the
// verification policy are all injected.

import type { DiscoveryResult, VerifiedOffer } from "../core/verifier.ts";
import { WebBotAuthError } from "../core/wba.ts";
import { clockWindow } from "../core/window.ts";
import { secondsClock } from "../src/clock.ts";
import { getAccountStatus, register } from "./accounts.ts";
import type { Content } from "./content.ts";
import { brokerResolve, discover } from "./discovery.ts";
import { ForaCallError, malformed } from "./errors.ts";
import { brokerExecute, execute } from "./execute.ts";
import type {
	BrokerTransactionResponse,
	DiscoveryRequest,
	DisputeRequest,
	DisputeResponse,
	GetAccountStatusRequest,
	GetAccountStatusResponse,
	RegisterRequest,
	RegisterResponse,
	Request,
	ResourceQuery,
	TransactionResponse,
	UsageReport,
	UsageReportResponse,
} from "./messages.ts";
import { type CallOptions, type ClientOptions, type Resolved, resolve } from "./options.ts";
import { dispute, reportUsage } from "./reports.ts";

/** How long a delivery-fetch proof stays valid, in seconds.
 *
 * Short on purpose, and deliberately NOT the signed URL's own expiry, which can be hours:
 * the proof covers only the method and the URL, so for as long as the window is open
 * anyone who observes the request can repeat it. */
export const DEFAULT_PROOF_WINDOW_SEC = 30;

/** The agent-facing Exchange client. */
export interface Client {
	discover(query: Request<ResourceQuery>): Promise<DiscoveryResult>;
	/** Buy one offer, or several issued by ONE Exchange, in one request. The retrieval
	 * URLs in the answer are returned as the Exchange issued them; the delivery edge
	 * verifies them. */
	execute(offer: VerifiedOffer | readonly VerifiedOffer[], opts?: CallOptions): Promise<TransactionResponse>;
	reportUsage(report: Request<UsageReport>, opts?: CallOptions): Promise<UsageReportResponse>;
	dispute(request: Request<DisputeRequest>, opts?: CallOptions): Promise<DisputeResponse>;
	/** Create this agent's account at the Exchange the request names. Takes no
	 * CallOptions: the message carries no idempotency key, because registering again
	 * returns the same account handle. */
	register(request: Request<RegisterRequest>): Promise<RegisterResponse>;
	/** Read whether this agent's account at the named Exchange is active. No account
	 * there yet is answered `not_found` (a `ForaCallError` with that `code`); an older
	 * Exchange answers with an empty `billing_ref` instead, which means the same. */
	getAccountStatus(request: Request<GetAccountStatusRequest>): Promise<GetAccountStatusResponse>;
	/** Fetch what a delivery URL names, presenting the agent's proof of possession. The URL
	 * is taken as given; the delivery edge verifies it. */
	fetch(signedURL: string): Promise<Content>;
}

/** The Broker client. */
export interface BrokerClient {
	resolve(request: Request<DiscoveryRequest>): Promise<DiscoveryResult>;
	/** Buy offers from any number of Exchanges in one call; the Broker re-packages the
	 * purchase into one sub-request per Exchange (BrokerService.ExecuteTransaction). The
	 * retrieval URLs in the answer are returned as each Exchange issued them. */
	execute(offers: readonly VerifiedOffer[], opts?: CallOptions): Promise<BrokerTransactionResponse>;
}

/**
 * createClient builds a client against baseURL — the agent's HOME Exchange, the one its
 * account lives on.
 *
 * Discovery and purchase go to baseURL. A usage report or a dispute does NOT: those reach
 * the Exchange that ISSUED the offer, resolved per call from that Exchange's own
 * manifest, over a separately guarded transport.
 */
export function createClient(baseURL: string, options: ClientOptions = {}): Client {
	const r = resolve(options);
	return {
		discover: (query) => discover(r, baseURL, query),
		execute: (offer, opts) => execute(r, baseURL, offer, opts ?? {}),
		reportUsage: (report, opts) => reportUsage(r, report, opts ?? {}),
		dispute: (request, opts) => dispute(r, request, opts ?? {}),
		register: (request) => register(r, request),
		getAccountStatus: (request) => getAccountStatus(r, request),
		fetch: (signedURL) => fetchVerb(r, signedURL),
	};
}

/**
 * createBrokerClient builds a client against a Broker's base URL.
 *
 * A SEPARATE constructor rather than a second surface on the exchange client because the
 * two speak to different parties. A Broker is not an Exchange: it fans a query out across
 * Exchanges it knows and relays back what they offered, so its address is the Broker's,
 * not any Exchange's. Hanging both off one base URL would mean one of the two was always
 * pointed at the wrong party.
 *
 * It takes the same options, but only the ones a discovery call has any use for do
 * anything, and two need care. A single pinned offer key is the wrong shape here: Broker
 * fan-out returns offers minted by different Exchanges, so inject a resolver that
 * resolves each issuing Exchange's own key. And `requester` is REQUIRED, not optional: a
 * Broker resolves the calling agent from it and declines a request naming none, so
 * resolve and execute refuse locally rather than spending a round trip to be told.
 * execute also needs `signer` and `signatureAgent`: a relayed purchase carries
 * acceptances signed with the agent's key, and a Broker refuses a requester.domain that
 * does not name the directory the request is signed from.
 */
export function createBrokerClient(baseURL: string, options: ClientOptions = {}): BrokerClient {
	const r = resolve(options);
	return {
		resolve: (request) => brokerResolve(r, baseURL, request),
		execute: (offers, opts) => brokerExecute(r, baseURL, offers, opts ?? {}),
	};
}

// ---------------------------------------------------------------------------
// The verbs
// ---------------------------------------------------------------------------

/**
 * fetch retrieves the content a signed delivery URL names, presenting proof of possession
 * of the agent key that URL is bound to.
 *
 * This is the LOW-TIER fetch: follow one signed URL, present the key, return the bytes. It
 * does not discover, select, buy or report — that orchestration is a separate, higher
 * tier.
 *
 * The URL is taken as given. Verifying it is the delivery edge's job: the edge checks the
 * URL signature and, where it can, the agent binding against the proof presented here. An
 * edge that cannot check the binding (CloudFront with its pre-arranged RSA key pair)
 * checks its own signature and treats the URL as a bearer token. An edge refusal comes
 * back as a ForaCallError carrying a retrieval_auth_failure detail with the edge's reason.
 *
 * It takes no CallOptions: a fetch is a GET against an already-issued URL, so there is no
 * idempotency key to pin — nothing on this path mutates state.
 */
async function fetchVerb(r: Resolved, signedURL: string): Promise<Content> {
	const op = "fetch content";
	if (r.opts.signer === undefined) {
		throw new ForaCallError({
			kind: "not_signable",
			op,
			cause: new Error(
				"no signer configured; a bound fetch proves possession of the agent key — " +
					"the same key the request is signed with",
			),
		});
	}
	if (r.opts.agentPublicKey === undefined) {
		throw new ForaCallError({
			kind: "not_signable",
			op,
			cause: new Error(
				"no agent public key configured; a bound fetch presents it alongside the " +
					"proof, and a non-extractable signing key cannot yield it",
			),
		});
	}
	// Refused before the URL is read, as Go's Fetch refuses it: the client's configuration is at
	// fault, so the call is malformed, and the refusal carries the signer's token. A value that
	// names no key directory is the signer's to refuse, which mintProof answers the same way.
	if (r.opts.signatureAgent === undefined || r.opts.signatureAgent === "") {
		throw malformed(
			op,
			new WebBotAuthError(
				"signature_agent_required",
				"no signatureAgent configured; a bound fetch names the agent's key directory " +
					"as the proof's Signature-Agent member",
			),
		);
	}
	return r.fetchContent(signedURL, {
		// One private key, held by the signer. The public half rides alongside because
		// custody keeps the private one and a CryptoKey cannot be asked for its pair.
		keyPair: { privateKey: r.opts.signer.privKey, publicKey: r.opts.agentPublicKey },
		signatureAgent: r.opts.signatureAgent,
		// The proof window is the client's, not the signer's: core/sign.ts defaults to a Web
		// Bot Auth signature's five-minute limit, and a delivery proof, minted for one GET,
		// wants the short window, so the default is set here rather than inherited.
		window: r.opts.proofWindow ?? clockWindow(secondsClock(), DEFAULT_PROOF_WINDOW_SEC),
		...r.delivery,
	});
}

// ---------------------------------------------------------------------------
// Envelope stamping
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// The agent's account: ExchangeService
// ---------------------------------------------------------------------------

export { checkStrict, StrictViolation } from "../src/strict.ts";
export type {
	AdminClient,
	DomainVerificationChallenge,
	DomainVerificationConfirmation,
	DomainVerificationRequest,
	DomainVerificationResult,
	SetReportingPolicyRequest,
	SetReportingPolicyResponse,
	SetTenantFeeRateRequest,
	SetTenantFeeRateResponse,
} from "./admin.ts";
export { createAdminClient } from "./admin.ts";
export type { CatalogClient } from "./catalog.ts";
export { createCatalogClient } from "./catalog.ts";
export type { Content } from "./content.ts";
export {
	DEFAULT_CONTENT_TIMEOUT_MS,
	DEFAULT_MAX_CONTENT_BYTES,
} from "./content.ts";
export type { CallErrorInit, CallErrorKind } from "./errors.ts";
export { ForaCallError } from "./errors.ts";
export type {
	BrokerTransactionResponse,
	DiscoveryRequest,
	DisputeRequest,
	DisputeResponse,
	GetAccountStatusRequest,
	GetAccountStatusResponse,
	PushResourcesRequest,
	PushResourcesResponse,
	RefreshCatalogRequest,
	RefreshCatalogResponse,
	RegisterRequest,
	RegisterResponse,
	RemoveResourcesRequest,
	RemoveResourcesResponse,
	Request,
	ResourceQuery,
	TransactionResponse,
	UsageReport,
	UsageReportResponse,
} from "./messages.ts";
export type { CallOptions, ClientOptions, RegistrationRequirementsReader } from "./options.ts";
export type { EndpointResolver } from "./route.ts";
export type { UnaryRequest, UnaryResponse, UnarySend } from "./transport.ts";
export {
	DEFAULT_CALL_TIMEOUT_MS,
	DEFAULT_MAX_RPC_READ_BYTES,
	NOT_CANONICAL_WIRE_NAMING,
} from "./transport.ts";
